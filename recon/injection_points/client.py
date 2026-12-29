"""One page's requests: the normal one, and the one with our value in one place.

Built on the route exposure prober (guard, breaker, stop flag, pacers, capped
read, capture routing). Every request that leaves is charged first, the prober's
second try after a 429 included, so no limit is ever passed on the wire.
"""

from __future__ import annotations

import base64
import binascii
import json
import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Callable, Optional
from urllib.parse import quote, urlencode

from recon.injection_points.collect import BODY, QUERY, Field, Target
from recon.injection_points.core.compare import Reply
from recon.injection_points.core.tester import Slot, SlotEnded
from recon.route_exposure import prober

TOOL = "injection_point_scan"

#: The record of posted pages is never cut: a page that would not fit gets no POST.
MAX_POSTED = 5000

#: Where nothing was seen and nothing is declared. Reserved names only.
_BY_TYPE = {"integer": "1", "number": "1", "boolean": "true", "email": "user@site.example",
            "datetime": "2026-01-01", "date": "2026-01-01", "url": "https://site.example/"}


class SteadyPacer(prober._Pacer):
    """Counts from when a request really left, not from when it was due: after the machine
    stalled, slots handed out ahead would all be due, and their workers would leave together."""

    #: At exactly N per second the request after the Nth leaves one second after the first,
    #: and what a busy machine or network delays makes N + 1 arrive in one second. A tenth of a
    #: second covers it.
    MARGIN = 1.1

    def __init__(self, rps: float, **kwargs):
        super().__init__(rps, **kwargs)
        self.rps = rps
        self.interval *= self.MARGIN
        self._turn = threading.Lock()

    def wait(self) -> None:
        if not self.interval:
            return
        with self._turn:
            while True:
                with self._lock:
                    now = self._clock()
                    if now >= self._next:
                        self._next = now + self.interval
                        return
                    delay = self._next - now
                # Outside the lock, and asked again after it: a 429 meanwhile moves the slot.
                self._sleep(delay)


_PACER: Optional[SteadyPacer] = None
_PACER_LOCK = threading.Lock()


def pacer(rps: float) -> SteadyPacer:
    """One clock for the process: a Domain batch runs its groups one after the
    other, and the rate must not start again between them."""
    global _PACER
    with _PACER_LOCK:
        if _PACER is None or _PACER.rps != rps:
            _PACER = SteadyPacer(rps)
        return _PACER


def login_values(url: str, settings: dict) -> set:
    """Every piece of the login a request to this address carries: whole, without its scheme,
    decoded, and each cookie alone. A page that prints its request may show any of them."""
    pieces: set = set()
    for value in prober._auth_headers_for(url, settings).values():
        pieces |= {value, *(p.partition("=")[2].strip() for p in value.split(";"))}
        scheme, _, token = value.partition(" ")
        pieces.add(token.strip())
        if scheme.lower() == "basic":
            try:
                plain = base64.b64decode(token, validate=True).decode()
            except (binascii.Error, UnicodeDecodeError):
                continue
            pieces |= {plain, *plain.split(":", 1)}
    return {p for p in pieces if len(p) > 2}


def start_value(field: Field) -> str:
    return field.value or _BY_TYPE.get(field.type, "test")


class Budget:
    """The run's own request limit, shared by its workers."""

    def __init__(self, total: int):
        self.total = total
        self.sent = 0
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            if self.sent >= self.total:
                return False
            self.sent += 1
            return True

    @property
    def spent(self) -> bool:
        with self._lock:
            return self.sent >= self.total


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Posts:
    """Every page that received a POST from this run, for the target's owner to clean
    up. Shared by the workers, and kept when the run stops or fails half way."""

    def __init__(self):
        self._pages: dict = {}
        self._lock = threading.Lock()

    def room_for(self, page: tuple) -> bool:
        with self._lock:
            return page in self._pages or len(self._pages) < MAX_POSTED

    def note(self, page: tuple) -> None:
        """One POST leaves now."""
        with self._lock:
            entry = self._pages.setdefault(page, {"posts_sent": 0, "first_at": now()})
            entry["posts_sent"] += 1
            entry["last_at"] = now()

    def rows(self) -> list:
        with self._lock:
            return [{"baseurl": baseurl, "path": path, **entry}
                    for (baseurl, path), entry in sorted(self._pages.items())]


class GatedProber(prober.Prober):
    """Asks ``gate`` (set per thread) when a request is about to leave. After the wait for
    its turn: a stop, a closed time window or a spent budget meanwhile keeps it back."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._thread = threading.local()

    def gate(self, gate: Callable[[], None]) -> None:
        self._thread.gate = gate

    def _pace(self) -> None:
        super()._pace()
        self._thread.gate()


def fetch(probe: GatedProber, budget: Budget, url: str, *, login: bool,
          open_now: Callable[[], bool]) -> Optional[prober.Answer]:
    """One GET that belongs to no field's tests; None when no answer came or it may not leave."""
    def gate() -> None:
        if prober._stop_requested() or not open_now():
            raise SlotEnded("stopped")
        if not budget.take():
            raise SlotEnded("budget")

    if budget.spent:
        return None
    probe.gate(gate)
    try:
        answer = probe.send("GET", url, auth=(probe.auth_headers(url) or None) if login else None)
    except SlotEnded:
        return None
    return answer if answer is not None and answer.ok and not answer.error else None


class PageClient:
    """``send(slot, value)`` for one Target. Used by one thread."""

    def __init__(self, target: Target, probe: GatedProber, budget: Budget, posts: Posts, *, per_field: int, login: bool,
                 open_now: Callable[[], bool] = lambda: True):
        self._target = target
        self._probe = probe
        self._budget = budget
        self._posts = posts
        self._per_field = per_field
        self._open_now = open_now       # is the engagement's time window still open?
        self._auth = probe.auth_headers(target.url) if login else {}
        self._spent: Counter = Counter()
        self.requests = 0

    # -- building ---------------------------------------------------------------

    def _pairs(self, position: str, slot: Optional[Slot], value) -> list:
        """[(name, value)] of one position, in the page's own order. A JSON body
        keeps an operator as an object; a URL and a form spell it `name[$ne]`."""
        out = []
        for field in self._target.fields.values():
            if field.position != position:
                continue
            if slot is None or (field.name, field.position) != (slot.field, slot.position):
                out.append((field.name, self._typed(field)))
            elif slot.where == "name":
                out.append((value, self._typed(field)))
            elif isinstance(value, dict) and not self._is_json(position):
                out += [(f"{field.name}[{op}]", operand) for op, operand in value.items()]
            else:
                out.append((field.name, value))
        return out

    def _is_json(self, position: str) -> bool:
        return position == BODY and self._target.body_format == "json"

    def _typed(self, field: Field):
        text = start_value(field)
        if not self._is_json(field.position):
            return text
        try:
            if field.type in ("integer", "number"):
                return int(text) if text.lstrip("-").isdigit() else float(text)
        except ValueError:
            return text
        if field.type == "boolean":
            return text.lower() == "true"
        if field.type == "array":
            return [text] if field.value else []
        if field.type == "object" and not field.value:
            return {}
        return text

    def build(self, slot: Optional[Slot], value) -> tuple:
        """(url, body, content type) of one request."""
        target = self._target
        url = target.baseurl.rstrip("/") + quote(target.path, safe="/%:@!$&'()*+,;=~-._")
        query = self._pairs(QUERY, slot, value)
        if target.method == "GET" and target.buttons:
            query += target.buttons
        if query:
            url += "?" + urlencode(query)
        if target.method == "GET":
            return url, None, ""
        fields = self._pairs(BODY, slot, value)
        if target.body_format == "json":
            return url, json.dumps(dict(fields)).encode(), "application/json"
        return url, urlencode(fields + target.buttons).encode(), "application/x-www-form-urlencoded"

    # -- sending ----------------------------------------------------------------

    def _charge(self, field: Optional[tuple]) -> bool:
        if field is not None and self._spent[field] >= self._per_field:
            return False
        if not self._budget.take():
            return False
        if field is not None:
            self._spent[field] += 1
        self.requests += 1
        return True

    def send(self, slot: Optional[Slot], value) -> Reply:
        field = (slot.field, slot.position) if slot else None
        page = (self._target.baseurl, self._target.path)
        post = self._target.method == "POST"

        def gate() -> None:
            if prober._stop_requested() or not self._open_now():
                raise SlotEnded("stopped")
            if post and not self._posts.room_for(page) or not self._charge(field):
                raise SlotEnded("budget")
            if post:
                self._posts.note(page)

        # Asked before the wait as well: a host's one trial request after a pause must
        # not be given to a field that may not send any more.
        if self._budget.spent or (field and self._spent[field] >= self._per_field) \
                or (post and not self._posts.room_for(page)):
            raise SlotEnded("budget")
        url, body, content_type = self.build(slot, value)
        self._probe.gate(gate)
        answer = self._probe.send(self._target.method, url, auth=self._auth or None,
                                  body=body, content_type=content_type or None)
        if answer is None:
            raise SlotEnded("stopped" if prober._stop_requested() else "unreachable")
        if answer.status_code is None or answer.error:
            # Half a page would read as another page.
            return Reply(0)
        return Reply(answer.status_code, answer.text, answer.header("location"),
                     answer.header("content-type"), truncated=answer.truncated)
