"""The signaling channel (protocol section 8): one WebSocket to the control plane that says who wants to talk
to whom and how to reach them. It never carries application data."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from typing import Any, Callable, Dict, List, Optional

from .errors import ConnectivitizerError, ErrorCodes
from .platform import Platform
from .streams import new_future, settle, spawn, with_timeout
from .websocket import StreamWebSocket

HELLO_TIMEOUT = 10.0
"""An endpoint that is not welcomed within this time counts the attempt as failed (protocol section 8.1)."""
PING_INTERVAL = 25.0
SILENCE_LIMIT = 70.0
"""A connection on which nothing arrived for this long is treated as dead."""
DEFAULT_RETRY_AFTER = 1.0
"""The wait after ``RATE_LIMITED`` when the control plane named none."""
MAX_QUEUED_REPORTS = 32
"""Reports kept while they cannot be sent; when there are more, the oldest are dropped."""

Envelope = Dict[str, Any]

PROTOCOL_REVISION = 1
"""The revision of the wire protocol (docs/protocol) this library implements."""


def sdk_version() -> str:
    """This package's version, as the release stamps it into ``connectivitizer.__version__``, in the form the other
    libraries announce: PEP 440's ``1.0.42.dev0`` as ``1.0.42-dev``."""
    from . import __version__  # here, not at the top: the package imports this module before it defines the version

    return re.sub(r"\.dev\d*$", "-dev", __version__)


def library_hello() -> Dict[str, Any]:
    """What every ``hello`` of this library says about the library itself (protocol section 8)."""
    return {"sdk": "python", "sdkVersion": sdk_version(), "protocol": PROTOCOL_REVISION}


def _rate_limited(message_type: str, retry_after: float) -> ConnectivitizerError:
    """The ``RATE_LIMITED`` refusal of a message that is held back for another ``retry_after`` seconds."""
    return ConnectivitizerError(ErrorCodes.RATE_LIMITED, f"The control plane asked not to send '{message_type}' again for {retry_after:g} s.", retry_after)


class SignalingClient:
    def __init__(self, socket: StreamWebSocket) -> None:
        self._socket = socket
        self.welcome: Dict[str, Any] = {}
        """What the control plane answered to ``hello``."""
        self.on_message: Optional[Callable[[Envelope], None]] = None
        """Called for every message that is not the reply to a request."""
        self._pending: Dict[str, asyncio.Future] = {}
        self._not_before: Dict[str, float] = {}
        """Message types the control plane refused with ``RATE_LIMITED``: not sent again before then (monotonic seconds)."""
        self._next_id = 1
        self._last_received = time.monotonic()
        self.closed: asyncio.Future = new_future()
        """Resolves with the reason once the connection is over."""
        self._tasks: list = []

    @property
    def is_open(self) -> bool:
        return not self.closed.done()

    @classmethod
    async def connect(cls, platform: Platform, url: str, access_token: str, hello: Dict[str, Any]) -> "SignalingClient":
        try:
            socket = await platform.connect_websocket(url, {"Authorization": f"Bearer {access_token}"})
        except ConnectivitizerError as error:
            # A refusal the adapter could read (the token is not accepted) is passed on as it is.
            if error.code in (ErrorCodes.UNAUTHENTICATED, ErrorCodes.FORBIDDEN):
                raise
            # A control plane that is full says when to come back (503 with Retry-After).
            raise ConnectivitizerError(ErrorCodes.SIGNALING_UNAVAILABLE, "The signaling channel could not be opened.", error.retry_after) from error
        except Exception as error:
            raise ConnectivitizerError(ErrorCodes.SIGNALING_UNAVAILABLE, "The signaling channel could not be opened.") from error

        client = cls(socket)
        client._tasks.append(spawn(client._receive_loop()))
        try:
            reply = await client.request("hello", {k: v for k, v in hello.items() if v is not None}, HELLO_TIMEOUT)
            if reply.get("t") != "welcome" or not isinstance(reply.get("d"), dict):
                raise ConnectivitizerError(ErrorCodes.SIGNALING_UNAVAILABLE, "The control plane did not welcome this endpoint.")
            client.welcome = reply["d"]
        except BaseException:
            await client.close()
            raise
        # Some runtimes hide WebSocket pings from the application, so liveness is checked with messages.
        client._tasks.append(spawn(client._keep_alive()))
        return client

    def send(self, message_type: str, data: Dict[str, Any]) -> None:
        """Sends a message that expects no reply. Raises ``RATE_LIMITED`` while the control plane asked not to send
        this type of message again yet."""
        self._hold_back(message_type)
        self._write({"t": message_type, "d": data})

    async def request(self, message_type: str, data: Dict[str, Any], timeout: float) -> Envelope:
        """Sends a request and waits for its reply. An ``error`` reply raises with the platform's code. After
        ``RATE_LIMITED`` the same type of request is not sent again before its ``retryAfter`` has passed: until then it
        raises at once with ``RATE_LIMITED`` and the time still to wait."""
        self._hold_back(message_type)
        request_id = str(self._next_id)
        self._next_id += 1
        reply: asyncio.Future = new_future()
        self._pending[request_id] = reply
        try:
            self._write({"t": message_type, "id": request_id, "d": data})
            envelope = await with_timeout(
                asyncio.shield(reply), timeout, lambda: ConnectivitizerError(ErrorCodes.SIGNALING_TIMEOUT, f"The control plane did not answer '{message_type}' in time.")
            )
            if envelope.get("t") == "error":
                detail = envelope.get("d") or {}
                code = detail.get("code") if isinstance(detail.get("code"), str) else ErrorCodes.INVALID_REQUEST
                message = detail.get("message") if isinstance(detail.get("message"), str) else f"The control plane refused '{message_type}' ({code})."
                retry_after = detail.get("retryAfter")
                if code == ErrorCodes.RATE_LIMITED:
                    # The refusal names the type it holds back; it is the type of this request unless it says otherwise.
                    held = detail.get("type") if isinstance(detail.get("type"), str) else message_type
                    retry_after = self._limit(held, retry_after)
                raise ConnectivitizerError(code, message, retry_after, detail.get("minProtocol"))
            return envelope
        finally:
            self._pending.pop(request_id, None)

    def held_back_for(self, message_type: str) -> float:
        """Seconds until a message of this type may be sent again after ``RATE_LIMITED``; 0 when it may be sent now."""
        return max(0.0, self._not_before.get(message_type, 0.0) - time.monotonic())

    def _hold_back(self, message_type: str) -> None:
        wait = self.held_back_for(message_type)
        if wait > 0:
            raise _rate_limited(message_type, max(1, math.ceil(wait)))

    def _limit(self, message_type: str, retry_after: Any) -> float:
        """Records a ``RATE_LIMITED`` refusal of one type of message; returns the wait in seconds."""
        valid = isinstance(retry_after, (int, float)) and not isinstance(retry_after, bool) and retry_after > 0
        seconds = float(retry_after) if valid else DEFAULT_RETRY_AFTER
        self._not_before[message_type] = max(self._not_before.get(message_type, 0.0), time.monotonic() + seconds)
        return seconds

    async def close(self) -> None:
        self._finish(ErrorCodes.SESSION_CLOSED)
        await self._socket.close(1000, "")

    def _write(self, envelope: Envelope) -> None:
        if not self.is_open or not self._socket.is_open:
            raise ConnectivitizerError(ErrorCodes.SIGNALING_UNAVAILABLE, "The signaling channel is closed.")
        spawn(self._socket.send(json.dumps(envelope, separators=(",", ":"))))

    async def _receive_loop(self) -> None:
        try:
            while True:
                data = await self._socket.receive()
                if data is None:
                    break
                self._last_received = time.monotonic()
                try:
                    envelope = json.loads(data if isinstance(data, str) else data.decode("utf-8"))
                except ValueError:
                    continue
                if not isinstance(envelope, dict) or not isinstance(envelope.get("t"), str):
                    continue
                re_id = envelope.get("re")
                if re_id is not None and re_id in self._pending:
                    settle(self._pending[re_id], envelope)
                    continue
                if envelope["t"] == "pong":
                    continue
                detail = envelope.get("d")
                if envelope["t"] == "error" and isinstance(detail, dict) and detail.get("code") == ErrorCodes.RATE_LIMITED:
                    # A refusal that answers no request refers to a message sent without an id; ``type`` names which. A
                    # control plane that leaves it out means the reports (session.update), the only such message that
                    # comes often enough. Held back for that long, never repeated.
                    held = detail.get("type") if isinstance(detail.get("type"), str) else "session.update"
                    self._limit(held, detail.get("retryAfter"))
                    continue
                if self.on_message is not None:
                    try:
                        self.on_message(envelope)
                    except Exception:
                        pass  # a handler that throws must not take the channel down with it
        finally:
            self._finish(self._socket.close_reason or ErrorCodes.SIGNALING_UNAVAILABLE)

    async def _keep_alive(self) -> None:
        while self.is_open:
            await asyncio.sleep(PING_INTERVAL)
            if not self.is_open:
                return
            if time.monotonic() - self._last_received > SILENCE_LIMIT:
                self._finish(ErrorCodes.SIGNALING_UNAVAILABLE)
                await self._socket.close(1001, "")
                return
            try:
                self._write({"t": "ping", "id": f"k{self._next_id}"})
                self._next_id += 1
            except ConnectivitizerError:
                pass  # the receive loop takes care of the rest

    def _finish(self, reason: str) -> None:
        if self.closed.done():
            return
        settle(self.closed, reason)
        error = ConnectivitizerError(ErrorCodes.SIGNALING_UNAVAILABLE if reason == ErrorCodes.SESSION_CLOSED else reason, f"The signaling channel closed ({reason}).")
        for waiter in self._pending.values():
            if not waiter.done():
                waiter.set_exception(error)
        self._pending.clear()
        for task in self._tasks:
            if task is not asyncio.current_task():
                task.cancel()


class ReportQueue:
    """The ``session.update`` reports of one endpoint. A report is sent at once when it can be; one that cannot - no
    connection, or reports held back after ``RATE_LIMITED`` - waits for the next connection or for the end of that
    wait. Each report is sent once and never repeated."""

    def __init__(self, connection: Callable[[], Optional["SignalingClient"]]) -> None:
        # ``connection``: the signaling connection of this moment, if any.
        self._connection = connection
        self._queue: List[Dict[str, Any]] = []
        self._timer: Optional[asyncio.TimerHandle] = None
        self._stopped = False

    @property
    def pending(self) -> int:
        """Reports not sent yet."""
        return len(self._queue)

    def add(self, update: Dict[str, Any]) -> None:
        self._queue.append({k: v for k, v in update.items() if v is not None})
        if len(self._queue) > MAX_QUEUED_REPORTS:
            self._queue.pop(0)
        self.flush()

    def flush(self) -> None:
        """Sends what waits, as far as the connection of this moment allows."""
        signaling = self._connection()
        if signaling is None or not signaling.is_open:
            return
        held_back = signaling.held_back_for("session.update")
        if held_back > 0:
            if not self._stopped and self._timer is None:
                self._timer = asyncio.get_event_loop().call_later(held_back, self._wake)
            return
        while self._queue:
            try:
                signaling.send("session.update", self._queue[0])
            except Exception:
                return  # closed or held back meanwhile: the rest waits
            self._queue.pop(0)

    def stop(self) -> None:
        """No more waiting for the end of a ``RATE_LIMITED`` wait (the endpoint is shutting down)."""
        self._stopped = True
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _wake(self) -> None:
        self._timer = None
        self.flush()
