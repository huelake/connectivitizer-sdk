"""Reconnecting (protocol section 8.1), against a scripted control plane: what a device waits after each outcome.
Nothing here reaches a network."""

from __future__ import annotations

import asyncio
import json
import time
import unittest
from email.utils import formatdate
from typing import Any, Dict, List, Optional

from connectivitizer import Agent
from connectivitizer.errors import ConnectivitizerError, ErrorCodes
from connectivitizer.noise import generate_shared_key
from connectivitizer.platform import Platform
from connectivitizer.reconnect import Backoff, parse_retry_after
from connectivitizer.signaling import sdk_version


class BackoffRules(unittest.TestCase):
    def test_it_doubles_up_to_5_minutes_waits_half_to_whole_and_takes_a_longer_delay_of_the_control_plane(self) -> None:
        low = Backoff(lambda: 0.0)
        self.assertEqual(
            [low.failed() for _ in range(11)], [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 150.0, 150.0]
        )
        high = Backoff(lambda: 0.999999)
        self.assertAlmostEqual(high.failed(), 1.0, places=3)
        # retryAfter in seconds, plus up to 25 %; the back-off doubles as well.
        self.assertAlmostEqual(high.failed(20), 25.0, places=3)
        self.assertEqual(high.value, 4.0)
        self.assertEqual(Backoff(lambda: 0.0).failed(0.1), 0.5)  # a shorter delay changes nothing
        high.reset()
        self.assertEqual(high.value, 1.0)
        self.assertAlmostEqual(high.dropped(), 5.0, places=3)
        self.assertAlmostEqual(high.conflict(), 30.0, places=3)
        self.assertEqual(Backoff(lambda: 0.0).conflict(), 15.0)
        self.assertEqual(Backoff(lambda: 0.0).dropped(), 1.0)
        # A lost connection doubles the back-off too, up to 5 minutes like every other failure.
        lost = Backoff(lambda: 0.0)
        for _ in range(10):
            lost.dropped()
        self.assertEqual(lost.value, 300.0)

    def test_retry_after_is_read_as_seconds_or_a_date(self) -> None:
        self.assertEqual(parse_retry_after("42"), 42.0)
        self.assertIsNotNone(parse_retry_after(formatdate(time.time() + 30, usegmt=True)))
        self.assertIsNone(parse_retry_after("soon"))
        self.assertIsNone(parse_retry_after(None))


class _Socket:
    """The device's end of a scripted signaling connection: answers hello as the step says."""

    def __init__(self, step: Dict[str, Any], hellos: List[Dict[str, Any]]) -> None:
        self._step = step
        self._hellos = hellos
        self._incoming: asyncio.Queue = asyncio.Queue()
        self.is_open = True
        self.close_reason = ""

    async def send(self, data: Any) -> None:
        envelope = json.loads(data)
        if envelope.get("t") != "hello":
            return
        self._hellos.append(envelope.get("d") or {})
        if self._step.get("hello") == "error":
            detail = {"code": self._step["code"], "message": "no"}
            if "retryAfter" in self._step:
                detail["retryAfter"] = self._step["retryAfter"]
            if "minProtocol" in self._step:
                detail["minProtocol"] = self._step["minProtocol"]
            self._incoming.put_nowait(json.dumps({"t": "error", "re": envelope["id"], "d": detail}))
            self._end(self._step["code"])
            return
        self._incoming.put_nowait(json.dumps({"t": "welcome", "re": envelope["id"], "d": {"endpointType": "device", "endpointId": "dev-1", "workspaceId": "ws-1"}}))
        if self._step.get("then_close"):
            self._end(self._step["then_close"])

    def _end(self, reason: str) -> None:
        self.close_reason = reason
        self._incoming.put_nowait(None)

    async def receive(self) -> Optional[str]:
        message = await self._incoming.get()
        if message is None:
            self.is_open = False
        return message

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.is_open = False
        self._incoming.put_nowait(None)


class _ScriptedPlatform(Platform):
    def __init__(self, steps: List[Dict[str, Any]]) -> None:
        super().__init__()
        self.steps = steps
        self.attempt = -1
        self.logins = 0
        self.bearers: List[str] = []
        self.hellos: List[Dict[str, Any]] = []

    async def fetch(self, url: str, method: str, headers: Dict[str, str], body: Optional[str]):  # type: ignore[override]
        assert url.endswith("v1/auth/device-key/token")
        self.attempt += 1
        self.logins += 1
        step = self.steps[self.attempt] if self.attempt < len(self.steps) else {}
        if "login" in step:
            return step["login"], step["body"]
        return 200, json.dumps({"accessToken": f"token-{self.attempt}", "expiresIn": 600, "endpointType": "device", "endpointId": "dev-1", "workspaceId": "ws-1", "slug": "bell"})

    async def connect_websocket(self, url: str, headers: Dict[str, str]):  # type: ignore[override]
        self.bearers.append(headers["Authorization"])
        step = self.steps[self.attempt]
        if "refused" in step:
            raise ConnectivitizerError(step["refused"], "refused")
        return _Socket(step, self.hellos)


def _agent(platform: Platform, waits: List[float], random_value: float = 0.0, **extra: Any) -> Agent:
    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    return Agent(
        "https://api.example",
        device_key="czd_x",
        name="bell",
        shared_key=generate_shared_key(),
        services={},
        platform=platform,
        _random=lambda: random_value,
        _sleep=sleep,
        **extra,
    )


class DeviceReconnects(unittest.IsolatedAsyncioTestCase):
    async def test_it_backs_off_on_every_attempt_that_is_not_welcomed_and_gives_up_only_when_the_login_refuses_it(self) -> None:
        platform = _ScriptedPlatform(
            [
                {"hello": "error", "code": ErrorCodes.SIGNALING_UNAVAILABLE},  # back-off 1 s: waits 0.5 s
                {"hello": "error", "code": ErrorCodes.SIGNALING_UNAVAILABLE, "retryAfter": 20},  # back-off 2 s, but the control plane says 20 s
                {"refused": ErrorCodes.UNAUTHENTICATED},  # the token is not taken: log in again, back-off 4 s
                {"hello": "error", "code": ErrorCodes.UNAUTHENTICATED},  # the same in reply to hello, back-off 8 s
                {"hello": "welcome", "then_close": ErrorCodes.CONFLICT},  # welcomed (back-off 1 s again), then taken over: 15 to 30 s
                {"hello": "welcome", "then_close": ErrorCodes.SIGNALING_UNAVAILABLE},  # dropped after welcome: 1 to 5 s
                {"login": 401, "body": '{"error":"UNAUTHENTICATED"}'},  # the login itself refuses the key: over
            ]
        )
        waits: List[float] = []
        log: List[str] = []
        agent = _agent(platform, waits, agent_version="7.1.0", log=log.append)
        with self.assertRaises(ConnectivitizerError) as refused:
            await asyncio.wait_for(agent.run(), 10)
        self.assertEqual(refused.exception.code, ErrorCodes.UNAUTHENTICATED)
        # The start wait of a device (0 to 1 s) is 0 here, so it is not waited at all.
        self.assertEqual(waits, [0.5, 20.0, 2.0, 4.0, 15.0, 1.0])
        self.assertEqual(platform.logins, 7)
        # Every attempt used the token of its own login: the refused one was not offered again.
        self.assertEqual(platform.bearers, [f"Bearer token-{n}" for n in range(6)])
        self.assertTrue(any("the platform does not accept this device (UNAUTHENTICATED)" in line for line in log))

        hello = platform.hellos[0]
        self.assertEqual(hello["sdk"], "python")
        self.assertEqual(hello["sdkVersion"], sdk_version())
        self.assertEqual(hello["protocol"], 1)
        self.assertEqual(hello["agentVersion"], "7.1.0")

    async def test_a_device_whose_library_is_too_old_stops_for_good_and_says_which_revision_is_needed(self) -> None:
        platform = _ScriptedPlatform([{"hello": "error", "code": ErrorCodes.PROTOCOL_UNSUPPORTED, "minProtocol": 2}])
        waits: List[float] = []
        log: List[str] = []
        with self.assertRaises(ConnectivitizerError) as refused:
            await asyncio.wait_for(_agent(platform, waits, log=log.append).run(), 10)
        self.assertEqual(refused.exception.code, ErrorCodes.PROTOCOL_UNSUPPORTED)
        self.assertEqual(refused.exception.min_protocol, 2)
        self.assertEqual(platform.logins, 1)
        self.assertTrue(any("needs a newer library (protocol revision 2)" in line for line in log))

    async def test_a_device_closed_with_device_revoked_stops_reconnecting(self) -> None:
        platform = _ScriptedPlatform([{"hello": "welcome", "then_close": ErrorCodes.DEVICE_REVOKED}])
        waits: List[float] = []
        with self.assertRaises(ConnectivitizerError) as refused:
            await asyncio.wait_for(_agent(platform, waits, random_value=0.5).run(), 10)
        self.assertEqual(refused.exception.code, ErrorCodes.DEVICE_REVOKED)
        self.assertEqual(waits, [0.5])  # only the start wait of a device
        self.assertEqual(platform.logins, 1)

    async def test_a_login_answer_without_a_token_is_a_passing_failure(self) -> None:
        platform = _ScriptedPlatform([{"login": 200, "body": '{"expiresIn":600}'}, {"login": 401, "body": '{"error":"DEVICE_REVOKED"}'}])
        waits: List[float] = []
        with self.assertRaises(ConnectivitizerError) as refused:
            await asyncio.wait_for(_agent(platform, waits).run(), 10)
        self.assertEqual(refused.exception.code, ErrorCodes.DEVICE_REVOKED)
        self.assertEqual(waits, [0.5])
        self.assertEqual(platform.logins, 2)

    def test_the_version_is_announced_in_the_form_of_the_other_libraries(self) -> None:
        import connectivitizer

        self.assertEqual(sdk_version(), connectivitizer.__version__.replace(".dev0", "-dev"))
