"""The calling side: an application that connects to services on devices."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Set, Union

from .api import GrantVerifier, PlatformApi, ReachableDevice, TokenResponse
from .direct.attempt import DirectAttempt, DirectFailureReasons, peer_reflexive_for
from .errors import ConnectivitizerError, ErrorCodes, code_of
from .grants import Capabilities, ConnectionModes, E2eMethods, Grant, Roles, e2e_method_of
from .noise import SharedKey, parse_shared_key
from .platform import Platform
from .reconnect import Backoff, retry_after_of
from .relay_path import RelayPath
from .session import ConnectionInfo, SessionParameters, TunnelSession
from .signaling import Envelope, ReportQueue, SignalingClient, library_hello
from .streams import fail, new_future, settle, settled_within, spawn, with_timeout

ANSWER_TIMEOUT = 15.0
DIRECT_BUDGET = 3.0
"""How long a direct path is looked for before the relay is used instead."""
FINAL_LOGIN_CODES = (ErrorCodes.UNAUTHENTICATED, ErrorCodes.CREDENTIAL_REVOKED, ErrorCodes.DEVICE_REVOKED)
"""Login refusals after which an application stops reconnecting (protocol section 8.1)."""

SharedKeys = Union[str, SharedKey, Sequence[SharedKey], None]


def to_keys(value: SharedKeys) -> List[SharedKey]:
    if value is None:
        return []
    if isinstance(value, str):
        return [parse_shared_key(value)]
    if isinstance(value, SharedKey):
        return [value]
    return list(value)


class ConnectivitizerClient:
    """The calling side.

    ``auth`` is one of: an API key (``api_key=...``), or ``get_token``, a coroutine function returning a
    :class:`TokenResponse` (for anything else). The shared key (or keys) is held by the devices too; with
    several, the one named like the device is used, else the only one, else the one named ``default``.

    ::

        async with ConnectivitizerClient(api_key="czk_...", shared_key="czs_...") as client:
            session = await client.connect("living-room-lamp", ["api"])
            response = await session.fetch("api", "/state")
            print(response.status, await response.json(), session.info.mode)
    """

    def __init__(
        self,
        api_url: Optional[str] = None,
        *,
        api_key: Optional[str] = None,
        get_token: Optional[Callable[[], Awaitable[TokenResponse]]] = None,
        shared_key: SharedKeys = None,
        disable_direct: bool = False,
        stun_servers: Optional[Sequence[str]] = None,
        platform: Optional[Platform] = None,
        _signaling: Optional[Callable[[], Awaitable[SignalingClient]]] = None,
        _opened: Optional[Callable[[str], None]] = None,
        _log: Optional[Callable[[str], None]] = None,
        _now_seconds: Optional[Callable[[], int]] = None,
        _grants: Optional[GrantVerifier] = None,
        _random: Optional[Callable[[], float]] = None,
        _sleep: Optional[Callable[[float], Awaitable[None]]] = None,
    ) -> None:
        # The underscore parameters are set by a device that opens sessions itself (ConnectivitizerAgent):
        # ``_signaling`` returns the device's own signaling connection once it is connected, and the client
        # then logs in nowhere and does not own that connection; ``_opened`` is called with the session id
        # when the opening of a session is over, whether it succeeded or not; ``_log`` receives one line per
        # noteworthy event; ``_now_seconds`` is the device's reading of the control plane's clock; ``_grants`` the
        # device's verifier of grants, which knows the keys its welcome named. For tests:
        # ``_random`` is the random source of the retry waits (never of keys), ``_sleep`` how a wait is waited.
        if _signaling is None and (api_key is None) == (get_token is None):
            raise ConnectivitizerError(ErrorCodes.INVALID_REQUEST, "An application authenticates with api_key or with get_token.")
        self._keys = to_keys(shared_key)
        if not self._keys:
            raise ConnectivitizerError(ErrorCodes.INVALID_REQUEST, "An application needs a shared key: without one there is nothing to encrypt end to end with.")
        self._api_key = api_key
        self._get_token = get_token
        self._disable_direct = disable_direct
        self._stun_servers = list(stun_servers) if stun_servers is not None else None
        self._platform = platform or Platform()
        self._api = PlatformApi(api_url, self._platform)
        self._grants = _grants or GrantVerifier(self._api, self._now_seconds)
        self._answers: Dict[str, asyncio.Future] = {}
        self._candidates: Dict[str, asyncio.Future] = {}
        self._sessions: Dict[str, TunnelSession] = {}
        self._signaling: Optional[SignalingClient] = None
        self._connecting: Optional[asyncio.Future] = None
        self._welcomed: asyncio.Event = asyncio.Event()
        """Set and cleared again whenever a signaling connection is welcomed: wakes renewals that wait to try again."""
        self._reconnecting: Optional[asyncio.Future] = None
        """Running while the connection is lost and sessions (or reports about them) still need it."""
        self._login_refusal: Optional[str] = None
        """The code of the last failed login, when it was the login itself that failed."""
        self._reports = ReportQueue(lambda: self._signaling)
        """``session.update`` messages, also those waiting for a connection or for the end of a ``RATE_LIMITED`` wait."""
        self._stopping = asyncio.Event()
        self._attached = _signaling
        self._opened = _opened
        self._log_sink = _log
        self._device_clock = _now_seconds
        self._own: Set[str] = set()
        """The sessions this client asked for, from the moment the platform granted them until they have ended."""
        self._requesting = 0
        """How many connection requests wait for the platform's reply; their session ids are unknown until then."""
        self._clock_offset = 0
        self._closed = False
        self._random = _random
        self._sleep = _sleep

    async def __aenter__(self) -> "ConnectivitizerClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _now_seconds(self) -> int:
        """The current time by the control plane's clock, which is what grants are judged against."""
        if self._device_clock is not None:
            return self._device_clock()
        return int(time.time()) + self._clock_offset

    async def connect(self, device: str, services: List[str]) -> TunnelSession:
        """Opens a session to ``device`` (its name or id) for the named services. Raises
        :class:`ConnectivitizerError`; there is no silent fallback to a weaker mode.

        ``RATE_LIMITED`` is never final: the error's ``retry_after`` says in how many seconds to ask again. Until then a
        new request is refused the same way without being sent.

        A session belongs to this client, not to its connection to the platform: when that connection is lost the
        session keeps running, and the client reconnects and renews the session's lease over the new connection."""
        if self._closed:
            raise ConnectivitizerError(ErrorCodes.SESSION_CLOSED, "The client is closed.")
        shared_key = self._select_shared_key(device)
        if shared_key is None:
            raise ConnectivitizerError(ErrorCodes.E2E_NO_COMMON_METHOD, f"No shared key is configured for '{device}' (name one after the device, or 'default').")
        signaling = await self._ensure_signaling()

        self._requesting += 1
        try:
            reply = await signaling.request("connect.request", {"device": device, "services": services, "e2e": [E2eMethods.SHARED_KEY]}, ANSWER_TIMEOUT)
            granted = reply.get("d") or {}
            if reply.get("t") != "connect.grant" or not granted.get("sid") or not granted.get("grant") or not isinstance(granted.get("peer"), dict):
                raise ConnectivitizerError(ErrorCodes.INVALID_REQUEST, "The control plane sent an unexpected answer.")
            session_id: str = granted["sid"]
            grant_token: str = granted["grant"]
            peer: Dict[str, Any] = granted["peer"]
            self._own.add(session_id)
        finally:
            self._requesting -= 1
            if self._requesting == 0 and self._attached is not None:
                # On a device's connection, candidates of sessions opened to it pass by as well. Those kept while
                # the session id of this request was unknown are dropped.
                for other in [known for known in self._candidates if known not in self._own]:
                    del self._candidates[other]

        attempt: Optional[DirectAttempt] = None
        try:
            try:
                answer = await with_timeout(
                    asyncio.shield(self._waiter(self._answers, session_id)),
                    ANSWER_TIMEOUT,
                    lambda: ConnectivitizerError(ErrorCodes.SIGNALING_TIMEOUT, "The device did not answer the connection request in time."),
                )
            finally:
                self._answers.pop(session_id, None)
            if not answer.get("accept"):
                code = answer.get("error") or ErrorCodes.DEVICE_REJECTED
                raise ConnectivitizerError(code, f"The device refused the connection ({code}).")

            grant, error = await self._grants.validate(grant_token, True)
            if grant is None or grant["jti"] != session_id:
                raise ConnectivitizerError(error or ErrorCodes.GRANT_INVALID, "The session grant could not be verified.")
            if ConnectionModes.COMPATIBILITY in grant["modes"]:
                raise ConnectivitizerError(ErrorCodes.NO_PERMITTED_MODE, "The session grant offers a mode this endpoint does not take part in.")
            # The grant names the end-to-end layer; this endpoint must be able to run exactly that one.
            method = e2e_method_of(grant)
            if method != E2eMethods.SHARED_KEY:
                raise ConnectivitizerError(ErrorCodes.E2E_NO_COMMON_METHOD, f"The session was granted with the end-to-end layer '{method}', which this application is not set up for.")

            peer_label = peer.get("name") or device

            def parameters(**path: Any) -> SessionParameters:
                return SessionParameters(
                    platform=self._platform,
                    role=Roles.INITIATOR,
                    grant_token=grant_token,
                    grant=grant,
                    peer_label=peer_label,
                    now_seconds=self._now_seconds,
                    shared_keys=[shared_key],
                    **path,
                )

            relay_permitted = ConnectionModes.E2E_RELAY in grant["modes"] and bool(grant.get("relay"))
            can_direct = not self._disable_direct and self._platform.supports_udp
            peer_supports_direct = Capabilities.PATH_UDP_KCP in (peer.get("caps") or [])
            direct_permitted = ConnectionModes.DIRECT in grant["modes"] and can_direct and peer_supports_direct
            direct_failure: Optional[str] = (
                None if direct_permitted else DirectFailureReasons.PEER_NO_DIRECT_SUPPORT if not can_direct or not peer_supports_direct else DirectFailureReasons.POLICY_RELAY_ONLY
            )

            session: Optional[TunnelSession] = None
            if direct_permitted:
                stun = self._stun_servers if self._stun_servers is not None else (signaling.welcome.get("stunServers") or [])
                attempt = DirectAttempt(
                    self._platform,
                    Roles.INITIATOR,
                    session_id,
                    grant_token,
                    stun,
                    peer_reflexive=peer_reflexive_for(method),
                    log=(lambda message: self._log(f"session {session_id}: direct: {message}")) if self._log_sink is not None else None,
                )
                current = attempt
                spawn(self._apply_candidates(session_id, current))
                blob = await attempt.gather()
                signaling.send("path.candidates", {"sid": session_id, "blob": base64.b64encode(blob).decode("ascii")})
                path = await attempt.open(DIRECT_BUDGET)
                if path is None:
                    direct_failure = attempt.failure_reason()
                    if relay_permitted:
                        signaling.send("path.fallback", {"sid": session_id, "reason": direct_failure})
                else:
                    # A path exists. From here on a failure is a failure of the session - falling back to the
                    # relay would not make the peer more trustworthy.
                    session = await TunnelSession.establish(
                        parameters(
                            path=path.stream,
                            mode=ConnectionModes.DIRECT,
                            transport="udp-kcp",
                            peer_address=path.peer_address,
                            local_candidates_hash=attempt.local_candidates_hash,
                            remote_candidates_hash=attempt.remote_candidates_hash,
                        )
                    )

            if session is None:
                if not relay_permitted:
                    # Nothing else is allowed for this session: say so instead of using a path that was not asked for.
                    raise ConnectivitizerError(ErrorCodes.DIRECT_UNAVAILABLE, f"A direct connection could not be established ({direct_failure}) and relaying is not permitted for this session.")
                relay = await RelayPath.connect(self._platform, grant["relay"], grant_token, Roles.INITIATOR)
                session = await TunnelSession.establish(parameters(path=relay, relay=relay, mode=ConnectionModes.E2E_RELAY, transport="relay-ws", direct_failure_reason=direct_failure))

            self._sessions[session_id] = session
            info = session.info
            where = f", peer at {info.peer_address}" if info.peer_address else ""
            self._log(f"session {session_id} opened to {peer_label} ({info.mode}, {info.trust}{where})")
            self._report({"sid": session_id, "state": "established", "mode": info.mode, "trust": info.trust, "directFailureReason": info.direct_failure_reason, "transport": info.transport})
            spawn(self._watch(session))
            spawn(self._renew_leases(session))
            return session
        except BaseException as error:
            self._own.discard(session_id)
            self._report({"sid": session_id, "state": "failed", "error": code_of(error)})
            raise
        finally:
            waiting = self._candidates.pop(session_id, None)
            if waiting is not None:
                fail(waiting, ConnectivitizerError(ErrorCodes.SESSION_CLOSED, "The path negotiation is over."))
            if attempt is not None:
                attempt.close()
            if self._opened is not None:
                self._opened(session_id)

    async def list_devices(self) -> List[ReachableDevice]:
        """The devices this application may open sessions to: names, whether they are online, and the
        services it may use - what an app shows its user to choose from."""
        token = await self._token()
        return await self._api.reachable_devices(token.access_token)

    async def close(self) -> None:
        """Ends every session and the connection to the platform."""
        if self._closed:
            return
        self._closed = True
        self._stopping.set()
        await asyncio.gather(*(session.close() for session in list(self._sessions.values())), return_exceptions=True)
        self._reports.stop()
        # Give the end-of-session reports a moment to leave before the channel closes.
        await asyncio.sleep(0.05)
        if self._signaling is not None and self._attached is None:
            await self._signaling.close()

    @property
    def _open_sessions(self) -> List[ConnectionInfo]:
        """The sessions this client opened that are still running."""
        return [session.info for session in self._sessions.values()]

    def _owns(self, session_id: str) -> bool:
        """True for a session this client asked for, from the moment the platform granted it until it has ended."""
        return session_id in self._own

    async def _end_all(self, reason: str) -> None:
        """Ends every session this client opened."""
        await asyncio.gather(*(session.end(reason) for session in list(self._sessions.values())), return_exceptions=True)

    def _connection_established(self) -> None:
        """A device's connection was welcomed: what could not be reported before goes out now."""
        self._reports.flush()

    def _log(self, message: str) -> None:
        if self._log_sink is not None:
            self._log_sink(message)

    def _select_shared_key(self, device: str) -> Optional[SharedKey]:
        lower = device.lower()
        for key in self._keys:
            if key.name.lower() == lower:
                return key
        if len(self._keys) == 1:
            return self._keys[0]
        return next((key for key in self._keys if key.name.lower() == "default"), None)

    def _waiter(self, table: Dict[str, asyncio.Future], session_id: str) -> asyncio.Future:
        if session_id not in table:
            table[session_id] = new_future()
        return table[session_id]

    async def _apply_candidates(self, session_id: str, attempt: DirectAttempt) -> None:
        blob = await asyncio.shield(self._waiter(self._candidates, session_id))
        attempt.set_remote_candidates(blob)

    async def _token(self) -> TokenResponse:
        if self._api_key is not None:
            return await self._api.credential_token(self._api_key)
        return await self._get_token()  # type: ignore[misc]

    async def _ensure_signaling(self) -> SignalingClient:
        if self._attached is not None:
            # The device's connection: the one that is open at this moment, also after the device reconnected.
            current = await self._attached()
            self._signaling = current
            return current
        if self._signaling is not None and self._signaling.is_open:
            return self._signaling
        if self._connecting is None:
            self._connecting = asyncio.ensure_future(self._open_signaling())
        try:
            return await asyncio.shield(self._connecting)
        finally:
            if self._connecting is not None and self._connecting.done():
                self._connecting = None

    async def _open_signaling(self) -> SignalingClient:
        self._login_refusal = None
        try:
            token = await self._token()
        except Exception as error:
            self._login_refusal = code_of(error, "")
            raise
        if token.server_time is not None:
            self._clock_offset = int(token.server_time) - int(time.time())
        caps = [Capabilities.MUX_YAMUX, Capabilities.PATH_RELAY_WS, Capabilities.E2E_SHARED_KEY]
        if not self._disable_direct and self._platform.supports_udp:
            caps.append(Capabilities.PATH_UDP_KCP)
        signaling = await SignalingClient.connect(self._platform, self._api.signal_url, token.access_token, {"caps": caps, "platform": self._platform.description, **library_hello()})
        if isinstance(signaling.welcome.get("serverTime"), (int, float)):
            self._clock_offset = int(signaling.welcome["serverTime"]) - int(time.time())
        if self._closed:
            await signaling.close()
            raise ConnectivitizerError(ErrorCodes.SESSION_CLOSED, "The client is closed.")
        self._grants.apply_welcome(signaling.welcome.get("grantKeys"))
        signaling.on_message = self._on_signal
        self._signaling = signaling
        signaling.closed.add_done_callback(lambda closed, s=signaling: self._connection_lost(s, closed.result()))
        self._welcomed.set()
        self._welcomed.clear()
        self._reports.flush()
        return signaling

    def _connection_lost(self, signaling: SignalingClient, reason: str) -> None:
        """The application's connection to the platform is over. Its sessions are not: they run on until their leases
        run out, they are closed or revoked. While any of them (or a report about one) needs the platform, the client
        reconnects as protocol section 8.1 says - first after a random 1 to 5 s, then with the back-off."""
        if self._closed or self._signaling is not signaling:
            return
        if reason == ErrorCodes.CREDENTIAL_REVOKED:
            # Revocation ends the sessions at once; whether the application may still log in, the next login says.
            spawn(self._end_all(reason))
        if self._reconnecting is not None or not self._needs_connection():
            return
        self._reconnecting = spawn(self._reconnect())

    def _needs_connection(self) -> bool:
        return not self._closed and (bool(self._sessions) or self._reports.pending > 0)

    async def _reconnect(self) -> None:
        stopping = asyncio.ensure_future(self._stopping.wait())
        try:
            backoff = Backoff(self._random)
            wait = backoff.dropped()
            while True:
                if await self._pause(stopping, wait):
                    return
                if not self._needs_connection():
                    return
                try:
                    await self._ensure_signaling()
                    return
                except Exception as error:
                    if self._login_refusal in FINAL_LOGIN_CODES:
                        # The login itself refused: retrying cannot help. Revocation ends the sessions; otherwise they
                        # run on until their leases run out.
                        if self._login_refusal != ErrorCodes.UNAUTHENTICATED:
                            await self._end_all(self._login_refusal)  # type: ignore[arg-type]
                        return
                    wait = backoff.failed(retry_after_of(error))
        finally:
            stopping.cancel()
            self._reconnecting = None

    def _on_signal(self, message: Envelope) -> None:
        """Takes a message from the signaling connection. A device passes on what concerns the sessions it opened."""
        data = message.get("d") or {}
        session_id = data.get("sid") if isinstance(data.get("sid"), str) else None
        kind = message.get("t")
        if kind == "connect.answer" and session_id:
            settle(self._waiter(self._answers, session_id), {"accept": data.get("accept") is True, "error": data.get("error") if isinstance(data.get("error"), str) else None})
        elif kind == "path.candidates" and session_id and isinstance(data.get("blob"), str):
            if self._attached is not None and session_id not in self._own and self._requesting == 0:
                return  # the candidates of a session opened to the device
            try:
                settle(self._waiter(self._candidates, session_id), base64.b64decode(data["blob"], validate=True))
            except ValueError:
                pass  # not base64: as good as no candidates
        elif kind == "revoke":
            sids = data.get("sids") if isinstance(data.get("sids"), list) else None
            reason = data.get("reason") if isinstance(data.get("reason"), str) else ErrorCodes.SESSION_REVOKED
            for session in list(self._sessions.values()):
                if sids is None or session.info.session_id in sids:
                    spawn(session.end(reason))

    async def _watch(self, session: TunnelSession) -> None:
        """Tells the control plane when and why the session ended, with this endpoint's own traffic count."""
        reason = await session.completion
        self._sessions.pop(session.info.session_id, None)
        self._own.discard(session.info.session_id)
        self._log(f"session {session.info.session_id} ended ({reason})")
        self._report({"sid": session.info.session_id, "state": "ended", "error": reason, "bytesSent": session.bytes_sent, "bytesReceived": session.bytes_received})

    async def _renew_leases(self, session: TunnelSession) -> None:
        """Keeps a running session authorised by fetching a new grant well before the lease ends. While the control
        plane cannot be reached it tries again with the back-off of protocol section 8.1 (each attempt may log in
        anew), not every second."""
        backoff = Backoff(self._random)
        retry_in: Optional[float] = None
        while not session.is_ended and not self._closed:
            remaining = session.lease_expires - self._now_seconds()
            wait = retry_in if retry_in is not None else max(remaining / 2, 1)
            # A renewal that failed tries again as soon as a new connection is welcomed (an application's own
            # connection; a device's calling half waits for the device's connection anyway).
            wake_up = self._welcomed if retry_in is not None and self._attached is None else None
            if await self._pause(session.completion, wait, wake_up) or self._closed:
                return
            try:
                signaling = await self._ensure_signaling()
                reply = await signaling.request("lease.request", {"sid": session.info.session_id}, ANSWER_TIMEOUT)
                token = (reply.get("d") or {}).get("grant")
                renewed = None
                if reply.get("t") == "lease.grant" and isinstance(token, str):
                    renewed = self._grants.validate_known(token, False)[0] or (await self._grants.validate(token, False))[0]
                if renewed is None:
                    raise ConnectivitizerError(ErrorCodes.GRANT_INVALID, "The renewed grant could not be verified.")
                await session.renew_lease(token, renewed)
                backoff.reset()
                retry_in = None
            except Exception as error:
                code = code_of(error, "")
                gone = (ErrorCodes.CREDENTIAL_REVOKED, ErrorCodes.DEVICE_REVOKED, ErrorCodes.FORBIDDEN, ErrorCodes.SERVICE_DISABLED, ErrorCodes.SERVICE_NOT_EXPOSED, ErrorCodes.SESSION_CLOSED, ErrorCodes.NOT_FOUND)
                if code in gone:
                    # Authorisation is gone: end the session now instead of letting it run to the end of its lease.
                    await session.end(ErrorCodes.SESSION_REVOKED if code in (ErrorCodes.NOT_FOUND, ErrorCodes.SESSION_CLOSED) else code)
                    return
                # Control plane unreachable, the connection lost, or RATE_LIMITED: keep trying - never before the delay
                # the control plane named - until the lease runs out by itself.
                retry_in = backoff.failed(retry_after_of(error))

    async def _pause(self, ended: asyncio.Future, seconds: float, wake_up: Optional[asyncio.Event] = None) -> bool:
        """Waits ``seconds``, or until ``ended`` settles first: then True. ``wake_up`` ends the wait early too."""
        sleeping = asyncio.ensure_future(self._sleep(seconds) if self._sleep is not None else asyncio.sleep(seconds))
        waits = {sleeping, ended}
        woken = asyncio.ensure_future(wake_up.wait()) if wake_up is not None else None
        if woken is not None:
            waits.add(woken)
        try:
            await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
        finally:
            sleeping.cancel()
            if woken is not None:
                woken.cancel()
        return ended.done()

    def _report(self, update: Dict[str, Any]) -> None:
        """Reports to the control plane; what cannot be sent now waits for the next connection (see :class:`ReportQueue`)."""
        self._reports.add(update)
        if self._reports.pending > 0 and self._attached is None and self._signaling is not None and not self._signaling.is_open:
            # Lost while nothing else needed the connection: a report about a session is reason enough to come back.
            self._connection_lost(self._signaling, ErrorCodes.SIGNALING_UNAVAILABLE)
