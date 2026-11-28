"""Key rotation (protocol section 11.6), RATE_LIMITED (sections 8 and 9) and sessions that outlive their signaling
connection (section 8), against a scripted control plane. Nothing here reaches a network."""

from __future__ import annotations

import asyncio
import base64
import json
import time
import unittest
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from connectivitizer import Agent, Client
from connectivitizer.api import GrantVerifier, PlatformApi
from connectivitizer.errors import ConnectivitizerError, ErrorCodes
from connectivitizer.link import link_app
from connectivitizer.noise import generate_shared_key
from connectivitizer.platform import Platform


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def now_seconds() -> int:
    return int(time.time())


async def turns(count: int = 10) -> None:
    """Lets the tasks that are ready run."""
    for _ in range(count):
        await asyncio.sleep(0)


class SigningKey:
    """A signing key of the control plane, and grants signed with it."""

    def __init__(self, kid: str) -> None:
        self.kid = kid
        self._key = ec.generate_private_key(ec.SECP256R1())
        numbers = self._key.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256", "x": b64url(numbers.x.to_bytes(32, "big")), "y": b64url(numbers.y.to_bytes(32, "big"))}

    def grant(self, sid: str) -> str:
        iat = now_seconds()
        payload = {"iss": "cz", "aud": ["cz-agent", "cz-relay"], "jti": sid, "ws": "ws-1", "ini": {"type": "credential", "id": "app-1"}, "dev": {"type": "device", "id": "dev-lamp"},
                   "svc": ["api"], "modes": ["e2e-relay"], "e2e": "shared-key", "relay": "wss://relay.example/relay/v1/session", "iat": iat, "exp": iat + 60, "lease": 120}
        signing_input = f"{b64url(json.dumps({'alg': 'ES256', 'typ': 'JWT', 'kid': self.kid}).encode())}.{b64url(json.dumps(payload).encode())}"
        r, s = decode_dss_signature(self._key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
        return f"{signing_input}.{b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


class _KeysPlatform(Platform):
    """Serves the keys document, or refuses it with 429."""

    def __init__(self) -> None:
        super().__init__()
        self.document: Any = {"keys": []}
        self.refuse: Optional[int] = None
        self.fetches = 0

    async def fetch(self, url: str, method: str, headers: Dict[str, str], body: Optional[str]):  # type: ignore[override]
        assert url.endswith(".well-known/jwks.json")
        self.fetches += 1
        if self.refuse is not None:
            return 429, "", {"retry-after": str(self.refuse)}
        return 200, json.dumps(self.document)


class GrantKeys(unittest.IsolatedAsyncioTestCase):
    async def test_a_welcome_withdraws_keys_names_new_ones_and_fetched_documents_replace_what_is_cached(self) -> None:
        k1, k2, k3, k4 = SigningKey("k1"), SigningKey("k2"), SigningKey("k3"), SigningKey("k4")
        platform = _KeysPlatform()
        clock = [0.0]
        verifier = GrantVerifier(PlatformApi("https://api.example", platform), now_seconds, lambda: clock[0])

        async def valid(token: str) -> bool:
            return (await verifier.validate(token, False))[0] is not None

        platform.document = {"keys": [k1.jwk]}
        self.assertTrue(await valid(k1.grant("s1")))
        self.assertEqual(platform.fetches, 1)

        # A welcome names a key not known yet: fetched, but not twice within 30 s.
        platform.document = {"keys": [k1.jwk, k2.jwk]}
        clock[0] = 1
        verifier.apply_welcome(["k1", "k2"])
        await turns()
        self.assertEqual(platform.fetches, 1)
        self.assertFalse(await valid(k2.grant("s2")))
        self.assertEqual(platform.fetches, 1)
        clock[0] = 31
        verifier.apply_welcome(["k1", "k2"])
        await turns()
        self.assertEqual(platform.fetches, 2)
        self.assertEqual(sorted(verifier.key_ids), ["k1", "k2"])

        # The next welcome no longer names k1: a renewal signed with it is refused, also after the document (which still
        # lists k1) was fetched again.
        verifier.apply_welcome(["k2"])
        self.assertEqual(verifier.validate_known(k1.grant("s1"), False)[1], ErrorCodes.GRANT_INVALID)
        clock[0] = 62
        self.assertFalse(await valid(k1.grant("s1")))
        self.assertEqual(platform.fetches, 3)
        self.assertEqual(verifier.key_ids, ["k2"])

        # A document without a usable key changes nothing.
        platform.document = {"keys": [{"kty": "EC", "crv": "P-256", "kid": "broken", "x": "AAAA", "y": "AAAA"}]}
        clock[0] = 93
        self.assertFalse(await valid(k3.grant("s3")))
        self.assertEqual(platform.fetches, 4)
        self.assertTrue(await valid(k2.grant("s2")))

        # A key published after the welcome is taken; the one the document no longer lists is forgotten.
        platform.document = {"keys": [k3.jwk]}
        clock[0] = 124
        self.assertTrue(await valid(k3.grant("s3")))
        self.assertEqual(platform.fetches, 5)
        self.assertFalse(await valid(k2.grant("s2")))
        self.assertEqual(verifier.key_ids, ["k3"])

        # 429 on the document: not asked for again before Retry-After, even when 30 s have passed.
        platform.refuse = 120
        clock[0] = 155
        self.assertFalse(await valid(k4.grant("s4")))
        self.assertEqual(platform.fetches, 6)
        platform.refuse = None
        platform.document = {"keys": [k3.jwk, k4.jwk]}
        clock[0] = 190
        self.assertFalse(await valid(k4.grant("s4")))
        self.assertEqual(platform.fetches, 6)
        clock[0] = 276
        self.assertTrue(await valid(k4.grant("s4")))
        self.assertEqual(platform.fetches, 7)

    async def test_a_fresh_endpoint_takes_only_the_keys_its_welcome_named(self) -> None:
        k1, k2 = SigningKey("k1"), SigningKey("k2")
        platform = _KeysPlatform()
        platform.document = {"keys": [k1.jwk, k2.jwk]}
        verifier = GrantVerifier(PlatformApi("https://api.example", platform), now_seconds, lambda: 0.0)
        verifier.apply_welcome(["k2"])
        await turns()
        self.assertEqual(verifier.key_ids, ["k2"])


class _Signal:
    """One scripted signaling connection: welcomes the endpoint, keeps what it sends, and lets the test answer or drop it."""

    def __init__(self, welcome: Dict[str, Any]) -> None:
        self._welcome = welcome
        self._incoming: asyncio.Queue = asyncio.Queue()
        self.received: List[Dict[str, Any]] = []
        self._arrived = asyncio.Event()
        self.is_open = True
        self.close_reason = ""

    async def send(self, data: Any) -> None:
        envelope = json.loads(data)
        if envelope.get("t") == "hello":
            self._incoming.put_nowait(json.dumps({"t": "welcome", "re": envelope["id"], "d": self._welcome}))
            return
        if envelope.get("t") == "ping":
            return
        self.received.append(envelope)
        self._arrived.set()

    async def receive(self) -> Optional[str]:
        message = await self._incoming.get()
        if message is None:
            self.is_open = False
        return message

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.is_open = False
        self._incoming.put_nowait(None)

    def push(self, envelope: Dict[str, Any]) -> None:
        self._incoming.put_nowait(json.dumps(envelope))

    def drop(self, reason: str = "") -> None:
        """The connection is lost (or closed by the control plane with ``reason``)."""
        self.close_reason = reason
        self._incoming.put_nowait(None)

    def sent(self, kind: str) -> List[Dict[str, Any]]:
        return [envelope for envelope in self.received if envelope.get("t") == kind]

    async def next(self, kind: str) -> Dict[str, Any]:
        while True:
            for index, envelope in enumerate(self.received):
                if envelope.get("t") == kind:
                    return self.received.pop(index)
            self._arrived.clear()
            await asyncio.wait_for(self._arrived.wait(), 5)


class _ControlPlane(Platform):
    """Logins, the keys document and signaling connections of an application or a device."""

    def __init__(self, keys: List[SigningKey], grant_keys: List[str], endpoint: str = "credential") -> None:
        super().__init__()
        self.supports_udp = False
        self.keys = keys
        self.grant_keys = grant_keys
        self.endpoint = endpoint
        self.sockets: List[_Signal] = []

    @property
    def latest(self) -> _Signal:
        return self.sockets[-1]

    async def socket(self, count: int) -> _Signal:
        for _ in range(500):
            if len(self.sockets) >= count:
                await turns()
                return self.sockets[count - 1]
            await asyncio.sleep(0.01)
        raise AssertionError("no new signaling connection")

    async def fetch(self, url: str, method: str, headers: Dict[str, str], body: Optional[str]):  # type: ignore[override]
        if url.endswith("/token"):
            return 200, json.dumps({"accessToken": f"token-{len(self.sockets)}", "expiresIn": 600, "endpointType": self.endpoint, "endpointId": "id-1", "workspaceId": "ws-1", "serverTime": now_seconds(), "slug": "bell"})
        if url.endswith(".well-known/jwks.json"):
            return 200, json.dumps({"keys": [key.jwk for key in self.keys]})
        return 404, '{"error":"NOT_FOUND"}'

    async def connect_websocket(self, url: str, headers: Dict[str, str]):  # type: ignore[override]
        socket = _Signal({"endpointType": self.endpoint, "endpointId": "id-1", "workspaceId": "ws-1", "serverTime": now_seconds(), "grantKeys": self.grant_keys})
        self.sockets.append(socket)
        return socket


class _Waits:
    """Waits the SDK asks for, released by the test."""

    def __init__(self) -> None:
        self.asked: List[float] = []
        self._pending: List[Any] = []

    async def sleep(self, seconds: float) -> None:
        self.asked.append(seconds)
        released = asyncio.get_running_loop().create_future()
        self._pending.append((seconds, released))
        await released

    async def release(self, seconds: float) -> None:
        """Ends the oldest pending wait of ``seconds`` (give or take one), once the SDK asked for it."""
        for _ in range(500):
            for entry in self._pending:
                if abs(entry[0] - seconds) <= 1 and not entry[1].done():
                    self._pending.remove(entry)
                    entry[1].set_result(None)
                    await turns()
                    return
            await asyncio.sleep(0.01)
        raise AssertionError(f"nobody waits {seconds} s")


class _Session:
    """As much of a running session as its owner touches; the lease and the end are the test's."""

    def __init__(self, session_id: str, lease: int = 120) -> None:
        self._lease = lease
        self.info = SimpleNamespace(session_id=session_id, mode="e2e-relay", transport="relay-ws", trust="shared-key")
        self.lease_expires = now_seconds() + lease
        self.completion: asyncio.Future = asyncio.get_running_loop().create_future()
        self.renewals: List[str] = []
        self.bytes_sent = 3
        self.bytes_received = 4

    @property
    def is_ended(self) -> bool:
        return self.completion.done()

    @property
    def end_reason(self) -> Optional[str]:
        return self.completion.result() if self.completion.done() else None

    async def renew_lease(self, token: str, grant: Any) -> None:
        self.renewals.append(token)
        self.lease_expires = now_seconds() + self._lease

    async def end(self, reason: str = ErrorCodes.SESSION_CLOSED) -> None:
        if not self.completion.done():
            self.completion.set_result(reason)

    async def close(self) -> None:
        await self.end(ErrorCodes.SESSION_CLOSED)


def application(platform: Platform, sleep: Callable[[float], Any]) -> Client:
    return Client("https://api.example", api_key="czk_x", shared_key=generate_shared_key(), platform=platform, _random=lambda: 0.0, _sleep=sleep)


def adopt(client: Client, session: _Session) -> None:
    """Hands a running session to a client, as connect() does once the session is established."""
    client._sessions[session.info.session_id] = session  # type: ignore[assignment]
    client._own.add(session.info.session_id)
    asyncio.ensure_future(client._watch(session))  # type: ignore[arg-type]
    asyncio.ensure_future(client._renew_leases(session))  # type: ignore[arg-type]


class ApplicationSessions(unittest.IsolatedAsyncioTestCase):
    async def test_it_keeps_its_session_when_the_connection_drops_reconnects_and_renews_over_the_new_one(self) -> None:
        k1 = SigningKey("k1")
        server = _ControlPlane([k1], ["k1"])
        waits = _Waits()
        client = application(server, waits.sleep)
        await client._ensure_signaling()
        first = server.latest
        session = _Session("s-1")
        adopt(client, session)
        await turns()
        self.assertEqual(len(waits.asked), 1)
        self.assertAlmostEqual(waits.asked[0], 60, delta=1)  # the renewal waits for half the lease

        # The connection drops: the session stays, the client comes back after 1 to 5 s (1 s with this random source).
        first.drop()
        await turns()
        self.assertFalse(session.is_ended)
        await waits.release(1)
        second = await server.socket(2)
        self.assertFalse(session.is_ended)

        # The renewal goes over the new connection, and its grant is verified with the keys the welcome named.
        await waits.release(60)
        request = await second.next("lease.request")
        self.assertEqual(request["d"], {"sid": "s-1"})
        second.push({"t": "lease.grant", "re": request["id"], "d": {"sid": "s-1", "grant": k1.grant("s-1")}})
        await turns()
        self.assertEqual(len(session.renewals), 1)
        self.assertEqual(first.sent("lease.request"), [])

        # The session ends while the connection is lost: the report goes out over the next connection.
        second.drop()
        await turns()
        await session.end(ErrorCodes.SESSION_CLOSED)
        await turns()
        await waits.release(1)
        third = await server.socket(3)
        report = await third.next("session.update")
        self.assertEqual(report["d"], {"sid": "s-1", "state": "ended", "error": ErrorCodes.SESSION_CLOSED, "bytesSent": 3, "bytesReceived": 4})
        self.assertEqual(second.sent("session.update"), [])
        await client.close()

    async def test_a_renewal_signed_with_a_key_the_latest_welcome_left_out_is_refused(self) -> None:
        k1, k2 = SigningKey("k1"), SigningKey("k2")
        server = _ControlPlane([k1, k2], ["k2"])  # the document still lists k1; the welcome names only k2
        waits = _Waits()
        client = application(server, waits.sleep)
        await client._ensure_signaling()
        await turns()
        self.assertEqual(client._grants.key_ids, ["k2"])
        session = _Session("s-1")
        adopt(client, session)
        await waits.release(60)
        request = await server.latest.next("lease.request")
        server.latest.push({"t": "lease.grant", "re": request["id"], "d": {"sid": "s-1", "grant": k1.grant("s-1")}})
        await turns()
        self.assertEqual(session.renewals, [])
        self.assertFalse(session.is_ended)  # refused, and tried again with the back-off until the lease runs out
        await client.close()

    async def test_rate_limited_on_lease_request_is_sent_again_after_the_delay_not_before(self) -> None:
        k1 = SigningKey("k1")
        server = _ControlPlane([k1], ["k1"])
        asked: List[float] = []

        async def sleep(seconds: float) -> None:
            asked.append(seconds)
            if len(asked) == 2:
                await asyncio.sleep(seconds + 0.005)  # the retry waits for real, so that the delay really passes
            elif len(asked) > 2:
                await asyncio.get_running_loop().create_future()

        client = application(server, sleep)
        await client._ensure_signaling()
        session = _Session("s-1")
        adopt(client, session)
        request = await server.latest.next("lease.request")
        refused_at = time.monotonic()
        server.latest.push({"t": "error", "re": request["id"], "d": {"code": ErrorCodes.RATE_LIMITED, "message": "slow down", "retryAfter": 1}})
        again = await server.latest.next("lease.request")
        self.assertGreaterEqual(time.monotonic() - refused_at, 1.0)
        self.assertEqual(asked[1], 1.0)  # retryAfter in seconds; no random part with this random source
        server.latest.push({"t": "lease.grant", "re": again["id"], "d": {"sid": "s-1", "grant": k1.grant("s-1")}})
        await turns()
        self.assertEqual(len(session.renewals), 1)
        await client.close()

    async def test_rate_limited_on_connect_request_reaches_the_application_with_the_delay_and_is_not_sent_again_before_it(self) -> None:
        server = _ControlPlane([], [])

        async def no_wait(seconds: float) -> None:
            return None

        client = application(server, no_wait)
        connecting = asyncio.ensure_future(client.connect("lamp", ["api"]))
        request = await (await server.socket(1)).next("connect.request")
        server.latest.push({"t": "error", "re": request["id"], "d": {"code": ErrorCodes.RATE_LIMITED, "message": "slow down", "retryAfter": 30}})
        with self.assertRaises(ConnectivitizerError) as refused:
            await connecting
        self.assertEqual((refused.exception.code, refused.exception.retry_after), (ErrorCodes.RATE_LIMITED, 30))
        with self.assertRaises(ConnectivitizerError) as again:
            await client.connect("lamp", ["api"])
        self.assertEqual(again.exception.code, ErrorCodes.RATE_LIMITED)
        self.assertTrue(0 < (again.exception.retry_after or 0) <= 30)
        self.assertEqual(server.latest.sent("connect.request"), [])
        await client.close()

    async def test_rate_limited_reports_are_held_back_for_the_delay_and_then_sent_once(self) -> None:
        server = _ControlPlane([], [])
        waits = _Waits()
        client = application(server, waits.sleep)
        await client._ensure_signaling()
        session = _Session("s-1")
        adopt(client, session)
        server.latest.push({"t": "error", "d": {"code": ErrorCodes.RATE_LIMITED, "retryAfter": 0.3}})
        await turns()
        await session.end(ErrorCodes.SESSION_CLOSED)
        await turns()
        self.assertEqual(server.latest.sent("session.update"), [])
        await asyncio.sleep(0.4)
        self.assertEqual([update["d"]["state"] for update in server.latest.sent("session.update")], ["ended"])
        await asyncio.sleep(0.05)
        self.assertEqual(len(server.latest.sent("session.update")), 1)
        await client.close()

    async def test_rate_limited_names_the_type_it_holds_back_and_other_messages_go_on(self) -> None:
        server = _ControlPlane([], [])
        waits = _Waits()
        client = application(server, waits.sleep)
        signaling = await client._ensure_signaling()
        session = _Session("s-1")
        adopt(client, session)
        server.latest.push({"t": "error", "d": {"code": ErrorCodes.RATE_LIMITED, "retryAfter": 30, "type": "lease.request"}})
        await turns()
        self.assertGreater(signaling.held_back_for("lease.request"), 29)
        self.assertEqual(signaling.held_back_for("session.update"), 0)
        await session.end(ErrorCodes.SESSION_CLOSED)
        await turns()
        self.assertEqual([update["d"]["state"] for update in server.latest.sent("session.update")], ["ended"])
        await client.close()

    async def test_a_revocation_still_ends_its_sessions_at_once(self) -> None:
        server = _ControlPlane([], [])
        waits = _Waits()
        client = application(server, waits.sleep)
        await client._ensure_signaling()
        revoked, kept = _Session("s-1"), _Session("s-2")
        adopt(client, revoked)
        adopt(client, kept)
        server.latest.push({"t": "revoke", "d": {"reason": ErrorCodes.SESSION_REVOKED, "sids": ["s-1"]}})
        await turns()
        self.assertEqual(revoked.end_reason, ErrorCodes.SESSION_REVOKED)
        self.assertFalse(kept.is_ended)
        # Closed because the credential was revoked: every session ends.
        server.latest.drop(ErrorCodes.CREDENTIAL_REVOKED)
        await turns()
        self.assertEqual(kept.end_reason, ErrorCodes.CREDENTIAL_REVOKED)
        await client.close()


class DeviceSessions(unittest.IsolatedAsyncioTestCase):
    async def test_it_keeps_its_sessions_when_the_connection_drops_reports_over_the_new_one_and_shares_its_keys(self) -> None:
        k1 = SigningKey("k1")
        server = _ControlPlane([k1], ["k1"], "device")
        waits = _Waits()
        agent = Agent("https://api.example", device_key="czd_x", name="bell", shared_key=generate_shared_key(), services={"api": "127.0.0.1:8080"},
                      platform=server, _random=lambda: 0.0, _sleep=waits.sleep)
        self.assertIs(agent._caller._grants, agent._grants)
        running = asyncio.ensure_future(agent.run())
        await asyncio.wait_for(agent.wait_until_connected(), 5)
        await turns()
        self.assertEqual(agent._grants.key_ids, ["k1"])  # the welcome named a key it did not know: fetched

        session = _Session("in-1")
        agent._sessions["in-1"] = session  # type: ignore[assignment]
        asyncio.ensure_future(agent._watch(session))  # type: ignore[arg-type]
        server.latest.drop()
        await turns()
        self.assertFalse(session.is_ended)
        self.assertEqual(len(agent.open_sessions), 1)
        await session.end(ErrorCodes.LEASE_EXPIRED)
        await turns()
        await waits.release(1)  # after a connection that had been welcomed: 1 to 5 s
        second = await server.socket(2)
        report = await second.next("session.update")
        self.assertEqual((report["d"]["sid"], report["d"]["state"]), ("in-1", "ended"))

        # A connection closed because the credential was revoked ends the sessions at once.
        other = _Session("in-2")
        agent._sessions["in-2"] = other  # type: ignore[assignment]
        asyncio.ensure_future(agent._watch(other))  # type: ignore[arg-type]
        second.drop(ErrorCodes.CREDENTIAL_REVOKED)
        await turns()
        self.assertEqual(other.end_reason, ErrorCodes.CREDENTIAL_REVOKED)
        await agent.stop()
        await running


class _LinkPlatform(Platform):
    def __init__(self) -> None:
        super().__init__()
        self.polls: List[float] = []

    async def fetch(self, url: str, method: str, headers: Dict[str, str], body: Optional[str]):  # type: ignore[override]
        if url.endswith("v1/auth/link"):
            return 200, json.dumps({"userCode": "KQTR-7MPL", "deviceCode": "secret", "verificationUrl": "https://web/link", "verificationUrlComplete": "https://web/link?code=KQTR-7MPL", "expiresIn": 60, "interval": 1})
        self.polls.append(time.monotonic())
        if len(self.polls) == 1:
            return 429, "", {"retry-after": "2"}
        return 200, json.dumps({"status": "approved", "apiKey": "czk_linked", "workspaceId": "ws-1", "workspaceName": "Home", "credentialId": "c-1", "client": "Lamp app"})


class RateLimitedApi(unittest.IsolatedAsyncioTestCase):
    async def test_linking_waits_as_long_as_the_api_said_and_goes_on(self) -> None:
        platform = _LinkPlatform()
        linked = await link_app("Lamp app", lambda prompt: None, platform=platform, api_url="https://api.example")
        self.assertEqual(linked.api_key, "czk_linked")
        self.assertEqual(len(platform.polls), 2)
        self.assertGreaterEqual(platform.polls[1] - platform.polls[0], 1.99)

    async def test_429_without_a_code_of_its_own_is_rate_limited_with_the_delay(self) -> None:
        class Refusing(Platform):
            async def fetch(self, url: str, method: str, headers: Dict[str, str], body: Optional[str]):  # type: ignore[override]
                return 429, "", {"retry-after": "7"}

        with self.assertRaises(ConnectivitizerError) as refused:
            await PlatformApi("https://api.example", Refusing()).credential_token("czk_x")
        self.assertEqual((refused.exception.code, refused.exception.retry_after), (ErrorCodes.RATE_LIMITED, 7))
