"""When to try again after a connection to the control plane failed or was lost (protocol section 8.1). Every wait
is random, so that a fleet refused or dropped together does not come back together."""

from __future__ import annotations

import random as _random
import time
from email.utils import parsedate_to_datetime
from typing import Callable, Optional

from .errors import ConnectivitizerError

START = 1.0
MAX = 300.0


class Backoff:
    """The back-off of one endpoint: it starts at 1 s and doubles up to 5 minutes with every attempt that does not
    reach ``welcome`` and with every loss of a connection; only ``welcome`` resets it. Each method returns the seconds to wait before the next attempt.
    ``random`` gives a number in [0, 1) (timing only; never key material)."""

    def __init__(self, random: Optional[Callable[[], float]] = None) -> None:
        self._random = random or _random.random
        self._current = START

    @property
    def value(self) -> float:
        """The back-off at this moment, in seconds."""
        return self._current

    def reset(self) -> None:
        """``welcome``: back to 1 s."""
        self._current = START

    def failed(self, retry_after: Optional[float] = None) -> float:
        """After an attempt that did not reach ``welcome``: a random time between half and the whole back-off. When
        the control plane named a delay (in seconds), that delay plus a random 0 to 25 % of it, if that is longer."""
        wait = self._current / 2 + self._random() * self._current / 2
        if retry_after is not None and retry_after > 0:
            wait = max(wait, retry_after * (1 + 0.25 * self._random()))
        self._double()
        return wait

    def dropped(self) -> float:
        """After losing a connection that had reached ``welcome``: a random 1 to 5 s; the back-off continues from there."""
        self._double()
        return START + self._random() * 4.0

    def conflict(self) -> float:
        """Closed with ``CONFLICT``, another connection of the same device took over: a random 15 to 30 s."""
        self._double()
        return 15.0 + self._random() * 15.0

    def _double(self) -> None:
        self._current = min(self._current * 2, MAX)


def device_start_delay(random: Optional[Callable[[], float]] = None) -> float:
    """The wait of a device before its first login, a random 0 to 1 s, so that devices powered on together do not log
    in in the same instant."""
    return (random or _random.random)() * START


def retry_after_of(error: BaseException) -> Optional[float]:
    """The delay the control plane asked for with a refusal, in seconds, if it named one."""
    return error.retry_after if isinstance(error, ConnectivitizerError) else None


def parse_retry_after(value: Optional[str]) -> Optional[float]:
    """Reads a ``Retry-After`` header: seconds, or an HTTP date."""
    if not value:
        return None
    text = value.strip()
    if text.isdigit():
        seconds = int(text)
        return float(seconds) if seconds > 0 else None
    try:
        at = parsedate_to_datetime(text).timestamp()
    except (TypeError, ValueError, IndexError):
        return None
    remaining = at - time.time()
    return float(int(remaining) + 1) if remaining > 0 else None
