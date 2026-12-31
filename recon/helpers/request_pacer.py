"""One request clock for the whole recon process: the RoE ceiling (decision D3).

``ROE_GLOBAL_MAX_RPS`` is the request rate agreed with the client for the
engagement, across everything recon sends. The external tools get it through
their own rate flags (``apply_roe_rate_cap``); this pacer holds it for the
requests recon makes itself, in-process. Every such requester takes a slot
before each request::

    from recon.helpers import request_pacer
    request_pacer.acquire()          # or: with request_pacer.pacer(): ...
    response = session.get(url, ...)

The slots are shared by every thread and every module, so N workers together
never exceed the ceiling, and a Domain batch's groups (run one after another in
one process) never reset it. With RoE off or no ceiling the pacer is inert:
``acquire`` returns at once, without taking a lock or reading the clock.

A target's 429 slows every requester down, not just the one it answered::

    request_pacer.back_off_on_429(response)    # or back_off_retry_after(value)

An external tool holds the ceiling with a clock of its own, so the second in
which one sender stops and the next starts could hold both their shares. Whoever
runs a tool that reaches the target leaves a second without requests around it::

    with request_pacer.tool_turn():
        subprocess.run([...])

The process configures it once from the run's settings (``configure``). A
module that holds the settings may pass them to ``pacer(settings)``, which
configures it only when nothing did yet. Import it as
``recon.helpers.request_pacer`` only: loaded a second time under another name
(``helpers.request_pacer``) it would be a second clock and the ceiling would
double.
"""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from contextlib import contextmanager
from typing import Any, Callable, Mapping, Optional


def ceiling_rps(settings: Optional[Mapping[str, Any]]) -> float:
    """The RoE ceiling in requests per second, or 0.0 when there is none.

    The capper's own rule (``apply_roe_rate_cap``): RoE on and a rate above 0.
    Anything else, a missing, non-numeric or non-finite value included, is no
    ceiling, as it is for the tool rates.
    """
    if not settings or not settings.get("ROE_ENABLED", False):
        return 0.0
    raw = settings.get("ROE_GLOBAL_MAX_RPS")
    if isinstance(raw, bool):
        return 0.0
    try:
        rps = float(raw or 0)
    except (TypeError, ValueError):
        return 0.0
    return rps if math.isfinite(rps) and rps > 0 else 0.0


#: "Never more than N in one second" is asked of every second, not of the clock's
#: own. At exactly N per second the request after the Nth leaves one second after
#: the first, and a delay on the way makes N + 1 of them arrive within one: the
#: tenth of a second covers it.
WINDOW_S = 1.1


class RequestPacer:
    """A locked request clock: one slot every ``1 / rps`` seconds. With a ``window``,
    any ``rps`` + 1 slots in a row also span at least that many seconds.

    ``acquire`` reserves the next free slot under the lock and sleeps outside
    it, so the waits of concurrent callers queue up instead of colliding.
    It never raises and never gives up: the time spent waiting is the
    ceiling's, not the target's, so a caller with a deadline should extend it
    by the returned wait rather than fail on it.
    """

    def __init__(self, rps: float = 0, *, clock: Optional[Callable[[], float]] = None,
                 sleep: Optional[Callable[[float], None]] = None, window: float = 0.0):
        # None: look time.monotonic / time.sleep up at each call, so a test
        # that patches the time module drives every pacer at once.
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._interval = 0.0
        self._next = 0.0
        self._last = -math.inf              # the latest request known, a tool's included
        self._window = window
        self._recent: deque = deque(maxlen=0)
        self.set_rate(rps)

    @property
    def rps(self) -> float:
        return 1.0 / self._interval if self._interval else 0.0

    @property
    def active(self) -> bool:
        return bool(self._interval)

    def set_rate(self, rps: float) -> None:
        """0 makes the pacer inert. Slots already handed out stay where they are."""
        rate = float(rps or 0)
        if not math.isfinite(rate) or rate < 0:
            raise ValueError("request rate must be a finite number >= 0")
        with self._lock:
            self._interval = 1.0 / rate if rate else 0.0
            self._recent = deque(self._recent, maxlen=int(rate) if self._window else 0)

    def _now(self) -> float:
        return (self._clock or time.monotonic)()

    def acquire(self) -> float:
        """Wait for this request's slot; returns the seconds waited."""
        if not self._interval:
            return 0.0
        with self._lock:
            interval = self._interval
            if not interval:
                return 0.0
            now = self._now()
            slot = max(now, self._next)
            recent = self._recent
            if recent.maxlen and len(recent) == recent.maxlen:
                slot = max(slot, recent[0] + self._window)
            recent.append(slot)
            self._last = slot
            self._next = slot + interval
        delay = slot - now
        if delay > 0:
            (self._sleep or time.sleep)(delay)
            return delay
        return 0.0

    def back_off(self, seconds: float) -> None:
        """Push every caller's next slot back (a 429, a Retry-After). Inert pacers ignore it."""
        if not self._interval:
            return
        with self._lock:
            self._next = max(self._next, self._now() + max(0.0, float(seconds or 0)))

    @contextmanager
    def tool_turn(self):
        """Around one run of an external tool: it starts a full second after the
        latest request (longer when the ceiling is below 1), and the next request
        waits as long after its end. Nothing at all when the pacer is inert."""
        gap = WINDOW_S * max(1.0, self._interval)
        if self._interval:
            with self._lock:
                wait = self._last + gap - self._now()
            if wait > 0:
                (self._sleep or time.sleep)(wait)
        try:
            yield
        finally:
            if self._interval:
                with self._lock:
                    self._last = max(self._last, self._now())
                    self._next = max(self._next, self._last + gap)

    def _reset(self) -> None:
        with self._lock:
            self._interval = 0.0
            self._next = 0.0
            self._last = -math.inf
            self._recent = deque(maxlen=0)

    def __enter__(self) -> "RequestPacer":
        self.acquire()
        return self

    def __exit__(self, *exc) -> bool:
        return False


_PACER = RequestPacer(0, window=WINDOW_S)
_CONFIGURED = False
_CONFIG_LOCK = threading.Lock()


def _configure_locked(settings: Optional[Mapping[str, Any]]) -> None:
    global _CONFIGURED
    _PACER.set_rate(ceiling_rps(settings))
    _CONFIGURED = True
    if _PACER.rps:
        print(f"[*][RoE] In-process requests paced to the {_PACER.rps:g} rps ceiling, across every module")


def configure(settings: Optional[Mapping[str, Any]]) -> RequestPacer:
    """Set the process-wide ceiling from the run's settings. Call once at process start."""
    with _CONFIG_LOCK:
        _configure_locked(settings)
    return _PACER


def pacer(settings: Optional[Mapping[str, Any]] = None) -> RequestPacer:
    """The process-wide pacer; ``settings`` configure it only when nothing has yet."""
    if settings is not None and not _CONFIGURED:
        with _CONFIG_LOCK:
            if not _CONFIGURED:
                _configure_locked(settings)
    return _PACER


def acquire() -> float:
    """Take one slot of the process-wide pacer before a request; returns the seconds waited."""
    return _PACER.acquire()


def tool_turn():
    """``with request_pacer.tool_turn():`` around a tool that reaches the target."""
    return _PACER.tool_turn()


def tool_delay_s() -> float:
    """Seconds between two requests of an external tool under the ceiling, 0.0 with none.

    A tool's own rate flag does not hold the ceiling: it counts in windows of its
    own and may send a whole one at its start. Measured at a ceiling of 2, told
    2 per second: Katana and nuclei sent 4 requests within one second, ffuf 3,
    Arjun 5. Told to wait this long between two requests, one at a time: 2.
    """
    return WINDOW_S / _PACER.rps if _PACER.rps else 0.0


def window_per_request_s() -> float:
    """The window for a tool that is allowed one request per fixed window (nuclei),
    0.0 with no ceiling. A request at the end of a window and one at the start of
    the next leave together, so one second may hold one more than it has windows.
    Two together cannot be ruled out: a ceiling below 2 can see that pair."""
    rps = _PACER.rps
    return WINDOW_S / (rps - 1 if rps > 2 else min(rps, 1)) if rps else 0.0


def windowed_rate(rate: int) -> int:
    """``rate`` for a tool that takes nothing but a number per one-second window:
    half the ceiling, since two windows' worth can leave within one second."""
    return max(1, min(int(rate) or 1, math.floor(_PACER.rps / 2))) if _PACER.rps else rate


def paced_httpx(cmd: list) -> list:
    """An httpx argv with ``-t`` and ``-rl``, held to the ceiling the way
    ``http_probe.httpx_ceiling_pacing`` holds the main probe. As it is with none."""
    if not _PACER.rps:
        return cmd
    cmd = list(cmd)
    cmd[cmd.index("-t") + 1] = "1"
    cmd[cmd.index("-rl") + 1] = str(windowed_rate(int(cmd[cmd.index("-rl") + 1])))
    return cmd + ["-retries", "0", "-delay", f"{math.ceil(2000 / _PACER.rps)}ms"]


def paced_budget(seconds: int, urls: int) -> int:
    """A time budget with the waits ``paced_httpx`` adds for ``urls`` URLs."""
    return seconds + math.ceil(2 * urls / _PACER.rps) if _PACER.rps else seconds


def ceiling() -> float:
    """The process-wide ceiling in force, 0.0 when requests are not paced."""
    return _PACER.rps


# Retry-After is the target's to set: one answer holds every in-process
# requester back this long at most.
BACK_OFF_MAX_S = 30.0


def back_off_retry_after(retry_after: Any = None) -> None:
    """A 429 pushes every in-process requester's next slot back by its
    Retry-After seconds (1 s when absent or not a number), at most
    ``BACK_OFF_MAX_S``. Inert with no ceiling."""
    try:
        seconds = float(retry_after)
    except (TypeError, ValueError):
        seconds = 1.0
    _PACER.back_off(min(BACK_OFF_MAX_S, max(1.0, seconds)))


def back_off_on_429(response: Any) -> None:
    """``back_off_retry_after`` when ``response`` (requests, urllib3 or httpx) is a 429."""
    status = getattr(response, "status_code", None)
    if status is None:
        status = getattr(response, "status", None)
    if status == 429:
        headers = getattr(response, "headers", None) or {}
        back_off_retry_after(headers.get("Retry-After"))


def reset() -> None:
    """Tests only (a new scan is a new process): an inert, unconfigured pacer.

    Reset in place, so a module holding the pacer object sees the change.
    """
    global _CONFIGURED
    with _CONFIG_LOCK:
        _PACER._reset()
        _CONFIGURED = False
