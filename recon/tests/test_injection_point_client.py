"""One request of the Injection Point Scan: where the value goes, how it is spelled, what is charged."""
from __future__ import annotations

import json
import threading
import time
from urllib.parse import parse_qsl, urlsplit

import pytest

from recon.injection_points import client
from recon.injection_points.collect import BODY, OBSERVED, QUERY, Field, Target
from recon.injection_points.core.tester import Slot, SlotEnded
from recon.route_exposure import prober

HOST = "http://shop.example"


def field(name, value="", position=QUERY, kind="string"):
    return Field(name, position, value=value, value_from=OBSERVED if value else "type", type=kind)


def target(*fields, path="/search", method="GET", fmt="", buttons=()):
    one = Target(HOST, path, method, fmt, {(f.name, f.position): f for f in fields})
    one.buttons = list(buttons)
    return one


class Wire:
    """A transport that answers from a list, else 200."""

    def __init__(self, *statuses):
        self.statuses, self.sent = list(statuses), []

    def __call__(self, method, url, headers, **kwargs):
        self.sent.append((method, url, kwargs.get("data"), headers))
        return prober_answer(self.statuses.pop(0) if self.statuses else 200)


def prober_answer(status):
    class Raw:
        status_code, headers, encoding = status, {"Content-Type": "text/html", "Retry-After": "0"}, "utf-8"
        url = HOST

        def iter_content(self, _size):
            yield b"<html>ok</html>"

        def close(self):
            pass
    return Raw()


def page_client(one, wire=None, *, total=100, per_field=50, posts=None, **over):
    probe = client.GatedProber({}, guard=lambda url: True, timeout=5, rps=0, transport=wire or Wire())
    return client.PageClient(one, probe, client.Budget(total), posts or client.Posts(), per_field=per_field, login=False, **over)


def query_of(url):
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)


def test_only_the_tested_field_changes_and_the_order_stays():
    one = target(field("a", "1"), field("q", "shoes"), field("z", "last"), buttons=[("go", "Search")])
    page = page_client(one)
    assert query_of(page.build(None, None)[0]) == [("a", "1"), ("q", "shoes"), ("z", "last"), ("go", "Search")]
    url, body, kind = page.build(Slot("q", "shoes", position=QUERY), "shoes'")
    assert query_of(url) == [("a", "1"), ("q", "shoes'"), ("z", "last"), ("go", "Search")]
    assert (body, kind) == (None, "")


def test_a_changed_name_keeps_its_own_value():
    page = page_client(target(field("q", "shoes"), field("sort", "price")))
    url = page.build(Slot("q", "q", where="name", position=QUERY), "q'\"")[0]
    assert query_of(url) == [("q'\"", "shoes"), ("sort", "price")]


def test_the_same_name_in_two_positions_is_two_fields():
    one = target(field("id", "7"), field("id", "8", BODY), method="POST", fmt="form")
    url, body, kind = page_client(one).build(Slot("id", "8", position=BODY), "8'")
    assert query_of(url) == [("id", "7")]
    assert (body, kind) == (b"id=8%27", "application/x-www-form-urlencoded")


def test_a_json_body_keeps_its_types_and_an_operator_is_an_object():
    one = target(field("brand", "acme", BODY), field("price", "10", BODY, "integer"),
                 field("rate", "1.5", BODY, "number"), field("sale", "true", BODY, "boolean"),
                 field("tags", "", BODY, "array"), field("extra", "", BODY, "object"), method="POST", fmt="json")
    page = page_client(one)
    url, body, kind = page.build(Slot("brand", "acme", position=BODY), {"$ne": "x"})
    assert json.loads(body) == {"brand": {"$ne": "x"}, "price": 10, "rate": 1.5, "sale": True, "tags": [], "extra": {}}
    assert (url, kind) == (HOST + "/search", "application/json")


def test_an_operator_in_a_url_and_in_a_form_goes_into_the_name():
    url = page_client(target(field("brand", "acme"))).build(Slot("brand", "acme", position=QUERY), {"$ne": "x"})[0]
    assert query_of(url) == [("brand[$ne]", "x")]
    one = target(field("brand", "acme", BODY), method="POST", fmt="form")
    body = page_client(one).build(Slot("brand", "acme", position=BODY), {"$ne": "x"})[1]
    assert parse_qsl(body.decode()) == [("brand[$ne]", "x")]


@pytest.mark.parametrize("kind, value", [("string", "test"), ("integer", "1"), ("boolean", "true"),
                                         ("email", "user@site.example"), ("url", "https://site.example/")])
def test_a_field_with_no_known_value_starts_from_a_harmless_one(kind, value):
    assert client.start_value(field("x", kind=kind)) == value
    assert client.start_value(field("x", "seen", kind=kind)) == "seen"


def test_a_path_cannot_leave_its_host_or_add_a_query():
    url = page_client(target(field("q", "a"), path="/a b?x=1#y")).build(None, None)[0]
    assert url == HOST + "/a%20b%3Fx=1%23y?q=a"


# --- what is charged ---------------------------------------------------------------

def test_every_request_on_the_wire_is_charged_the_second_try_too():
    wire = Wire(429, 200)
    page = page_client(target(field("q", "a")), wire)
    page.send(None, None)
    assert page.requests == len(wire.sent) == 2


def test_the_run_never_sends_one_more_than_its_limit():
    wire = Wire()
    page = page_client(target(field("q", "a")), wire, total=3)
    with pytest.raises(SlotEnded) as ended:
        for _ in range(10):
            page.send(None, None)
    assert (str(ended.value), len(wire.sent)) == ("budget", 3)


def test_the_limit_of_one_field_does_not_touch_the_next_one():
    wire = Wire()
    page = page_client(target(field("a", "1"), field("b", "2")), wire, per_field=2)
    a, b = Slot("a", "1", position=QUERY), Slot("b", "2", position=QUERY)
    page.send(None, None)               # a normal request belongs to the page
    page.send(a, "1'")
    page.send(a, "1''")
    with pytest.raises(SlotEnded):
        page.send(a, "1x")
    page.send(b, "2'")
    assert len(wire.sent) == 4


# --- the record of what was posted ---------------------------------------------------

def test_every_post_on_the_wire_is_recorded_the_second_try_too_and_a_get_is_not():
    posts, wire = client.Posts(), Wire(200, 429, 200)
    form = page_client(target(field("note", "hi", BODY), path="/contact", method="POST", fmt="form"), wire, posts=posts)
    form.send(None, None)
    form.send(Slot("note", "hi", position=BODY), "hi'")
    page_client(target(field("q", "a")), wire, posts=posts).send(None, None)
    [row] = posts.rows()
    assert (row["baseurl"], row["path"], row["posts_sent"]) == (HOST, "/contact", 3)
    assert row["first_at"] <= row["last_at"]
    # No value and no field name: the owner of the target gets this list.
    assert set(row) == {"baseurl", "path", "posts_sent", "first_at", "last_at"}


def test_a_page_that_has_no_place_in_the_record_gets_no_post(monkeypatch):
    monkeypatch.setattr(client, "MAX_POSTED", 1)
    posts, wire = client.Posts(), Wire()
    def one(path):
        return page_client(target(field("note", "hi", BODY), path=path, method="POST", fmt="json"), wire, posts=posts)
    one("/a").send(None, None)
    with pytest.raises(SlotEnded) as ended:
        one("/b").send(None, None)
    one("/a").send(None, None)
    assert (str(ended.value), [urlsplit(url).path for _, url, *_ in wire.sent]) == ("budget", ["/a", "/a"])


def test_a_stop_during_the_wait_keeps_the_request_back(monkeypatch):
    wire = Wire(200, 429)
    page = page_client(target(field("q", "a")), wire)
    stopped = []
    monkeypatch.setattr(prober, "_stop_requested", lambda: bool(stopped))
    page.send(None, None)
    # The wait for a turn, and the one a 429 asks for, end after the stop.
    monkeypatch.setattr(prober._Pacer, "wait", lambda self: stopped.append(1))
    with pytest.raises(SlotEnded) as ended:
        page.send(None, None)
    assert (str(ended.value), len(wire.sent), page.requests) == ("stopped", 1, 1)


def test_a_closed_window_stops_before_the_next_request():
    answers = iter([True, True, False])
    wire = Wire()
    page = page_client(target(field("q", "a")), wire, open_now=lambda: next(answers))
    page.send(None, None)
    page.send(None, None)
    with pytest.raises(SlotEnded) as ended:
        page.send(None, None)
    assert (str(ended.value), len(wire.sent)) == ("stopped", 2)


class StallingClock:
    """Sleeps as long as asked, and now and then longer: a machine under load."""

    def __init__(self, stalls):
        self.now, self.stalls = 100.0, list(stalls)

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds + (self.stalls.pop(0) if self.stalls else 0)


def test_after_a_stall_the_requests_do_not_leave_together():
    clock, left = StallingClock([0, 0, 0.5, 0, 0]), []
    pace = client.SteadyPacer(10, clock=clock, sleep=clock.sleep)
    for _ in range(8):
        pace.wait()
        left.append(clock.now)
    assert min(b - a for a, b in zip(left, left[1:])) >= 0.1 - 1e-9


@pytest.mark.parametrize("rps", [1, 2, 5, 25, 50])
def test_no_second_holds_more_requests_than_the_limit_even_when_some_arrive_late(rps):
    """The first of a second may be 30 ms late on the network and the last one not."""
    clock = StallingClock([])
    pace, left = client.SteadyPacer(rps, clock=clock, sleep=clock.sleep), []
    for _ in range(120):
        pace.wait()
        left.append(clock.now)
    arrived = [t + (0.03 if i % 2 else 0) for i, t in enumerate(left)]
    assert max(sum(1 for b in arrived if a <= b < a + 1) for a in arrived) <= rps


def test_workers_that_wait_at_the_same_time_leave_one_interval_apart():
    left, lock = [], threading.Lock()
    # The first sleep is a stall: every other worker's turn is overdue by then.
    stalls = [0.3]

    def sleep(seconds):
        time.sleep(seconds + (stalls.pop() if stalls else 0))
    pace = client.SteadyPacer(50, sleep=sleep)

    def work():
        for _ in range(3):
            pace.wait()
            with lock:
                left.append(time.monotonic())
    threads = [threading.Thread(target=work) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    left.sort()
    # Taken a moment after the turn, so a pair may look closer; a burst of three cannot.
    assert len(left) == 18 and min(c - a for a, c in zip(left, left[2:])) >= 0.02


def test_a_429_during_the_wait_moves_the_slot():
    clock = StallingClock([])
    pace = client.SteadyPacer(10, clock=clock, sleep=lambda s: (clock.sleep(s), pushed or (pushed.append(1), pace.back_off(5))))
    pushed: list = []
    pace.wait()
    pace.wait()
    assert clock.now >= 105


def test_the_pace_is_one_for_the_process_and_follows_the_setting():
    one = client.pacer(5)
    assert client.pacer(5) is one
    assert client.pacer(10) is not one
