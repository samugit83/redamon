"""Jev helper 2 of the injection point scan: what an unexplained break looks like.

What it locks in:
- nothing is asked unless AI in Pipeline, the scan and its own switch are on;
- the text that leaves has no value of the request, no header, e-mail, number or key,
  and at most 1,500 characters;
- a text with nothing to read is not sent;
- one item per distinct text, 4 per call, 100 and 60 seconds at most;
- several breaks of one field give one note, an interpreter error first;
- the text is in no log line and no decision record.
"""
from __future__ import annotations

import json

import pytest

from recon.helpers.ai_planner import injection_error_read as er
from recon.injection_points.core.tester import Break
from recon.tests.injection_jev_fake import AI, DRAWER, FAILURES, HOSTILE, MODEL, Agent, reply

ON = {**AI, "INJECTION_POINT_SCAN_JEV_ERRORS": True}
TEXT = "The list could not be read from the storage engine"


def broken(text=TEXT, trigger="quote", status=500, content_type="text/html; charset=utf-8"):
    return Break(trigger, text, status, 200, content_type)


def labels(kind="database_error", confidence=80):
    def answer(route, body):
        given = [(kind(e), confidence) if callable(kind) else (kind, confidence) for e in body["errors"]]
        return reply(200, {"labels": [{"kind": k, "confidence": c} for k, c in given], "model": MODEL})
    return answer


@pytest.mark.parametrize("missing", list(ON))
def test_nothing_is_asked_unless_every_switch_is_on(missing):
    with Agent(labels()) as agent:
        assert er.run_for_breaks([([broken()], set())], {**ON, missing: False}, {}) == [None]
    assert agent.calls == []


def test_an_item_is_the_text_and_closed_words():
    with Agent(labels()) as agent:
        assert er.run_for_breaks([([broken(trigger="template", content_type="application/problem+json")], set())],
                                 ON, {}) == [("database_error", 80)]
    (route, body), = agent.calls
    assert route == "injection-error-read"
    assert body["errors"] == [{"text": TEXT, "status": 500, "normal_status": 200, "content_class": "json",
                               "trigger": "template"}]


def test_what_belongs_to_a_person_or_to_the_request_stays_here():
    text = ("The statement for Rossi-Anna could not be run, order 7 of anna.rossi@site.example\n"
            "card 4000123412341234 key eyJhbGciOiJIUzI1NiJ9abcdef\n"
            "Cookie: sid=abc; theme=dark\n"
            '"authorization": "Basic dXNlcjpwYXNz"\n'
            "please try again   later")
    shown = er.shown_text(text, {"Rossi-Anna", "7", ""})
    assert shown == ("The statement for <value> could not be run, order <value> of <email> card <n> key <tok> "
                     "Cookie: <hidden> \"authorization: <hidden> please try again later")


@pytest.mark.parametrize("lines", [
    "HTTP_COOKIE = sid=ab12cd34",                                   # CGI, WSGI
    "HTTP_AUTHORIZATION = Basic YWxpY2U6czNj",
    "[HTTP_COOKIE] => sid=ab12cd34",                                # PHP's print_r
    "['PHP_AUTH_PW'] => ab12cd34",
    "'REDIRECT_HTTP_AUTHORIZATION': 'Bearer ab12cd34', 'x': 'y'",
    "Cookie\nsid=ab12cd34",                                         # a table: one cell per line
    "HTTP_COOKIE\n'sid=ab12cd34'",
    "Authorization:\nBearer ab12cd34",
    "Cookie\tsid=ab12cd34",
    "session_id=ab12cd34 user=7", "JSESSIONID: ab12cd34", "db_password = ab12cd34", "X-Api-Key: ab12cd34",
])
def test_a_secret_a_debug_page_names_is_cut_at_its_name(lines):
    shown = er.shown_text(f"The lookup failed.\n{lines}\nNo row came back.", set())
    assert "ab12cd34" not in shown and "YWxpY2U6czNj" not in shown
    assert shown.startswith("The lookup failed.") and shown.endswith("No row came back.")


@pytest.mark.parametrize("sentence", [
    "The password must have eight characters or more.", "Your session has ended, the database did not answer.",
    "The cookie jar table is missing in the database.", "Unknown token near the end of the query.",
    "This secret query could not be parsed.",
])
def test_a_sentence_about_such_a_thing_stays_whole(sentence):
    assert er.shown_text(sentence, set()) == sentence


@pytest.mark.parametrize("number", ["4111 1111 1111 1111", "4111-1111-1111-1111", "123-45-6789", "+39 333 123 4567",
                                    "(555) 010-9999"])
def test_a_number_written_in_groups_is_masked(number):
    shown = er.shown_text(f"No customer for {number} in the table", set())
    assert "<n>" in shown and not any(c.isdigit() for c in shown)


def test_our_own_login_goes_by_value_whatever_the_page_calls_it():
    from recon.injection_points import client
    url = "http://site.example/list"
    settings = {"IP_MODE": True, "TARGET_IPS": ["site.example"]}
    for kind, value, pieces in (
            ("bearer", "k7-token", {"k7-token", "Bearer k7-token"}),
            ("basic", "alice:s3cret", {"alice", "s3cret", "alice:s3cret", "YWxpY2U6czNjcmV0"}),
            ("cookie", "sid=ab12cd; theme=dark", {"ab12cd", "dark", "sid=ab12cd; theme=dark"})):
        profile = {"authType": kind, "authValue": value}
        known = client.login_values(url, {**settings, "AUTH_PROFILE": profile})
        assert pieces <= known, kind
        shown = er.shown_text("Seen by the server: " + " / ".join(sorted(pieces)), known)
        assert not any(p in shown for p in pieces), kind
    assert client.login_values(url, settings) == set()


def test_a_long_text_is_cut_after_the_masks():
    shown = er.shown_text("word " * 400 + "anna@site.example", set())
    assert len(shown) == er.MAX_TEXT_CHARS


@pytest.mark.parametrize("text,status,read", [
    ("Internal Server Error", 500, False),
    ("500 Internal Server Error\nInternal Server Error", 500, False),
    ("HTTP Error 500: Internal Server Error", 500, False),
    ("Bad Request", 400, False),
    ("", 500, False),
    ("Error 1064", 500, False),
    ("<value> <value> <value> <value>", 200, False),
    ("Internal Server Error", 200, True),           # a page that says so with a normal status
    ("Internal Server Error: the filter is not valid", 500, True),
    ("This name is not allowed", 200, True),
    ("La requête a échoué", 799, True),
])
def test_a_text_with_nothing_to_read_is_not_sent(text, status, read):
    with Agent(labels()) as agent:
        er.run_for_breaks([([broken(text, status=status)], set())], ON, {})
    assert bool(agent.calls) is read


def test_alike_texts_are_asked_once_four_per_call_and_a_hundred_at_most():
    def word(i):
        return f"The part {chr(97 + i // 26)}{chr(97 + i % 26)} could not be read"
    fields = [([broken(word(i))], set()) for i in range(er.MAX_TEXTS_PER_SCAN + 5)]
    with Agent(labels()) as agent:
        out = er.run_for_breaks(fields + fields[:1], ON, {})
    assert [len(body["errors"]) for _, body in agent.calls] == [er.BATCH_SIZE] * (er.MAX_TEXTS_PER_SCAN // er.BATCH_SIZE)
    assert out == [("database_error", 80)] * er.MAX_TEXTS_PER_SCAN + [None] * 5 + [("database_error", 80)]


def test_the_time_limit_leaves_the_rest_unasked():
    ticks = iter([0, 61, 62])
    fields = [([broken(f"The {w} could not be read at all")], set()) for w in "abcdefghij"]
    with Agent(labels()) as agent:
        out = er.run_for_breaks(fields, ON, {}, clock=lambda: next(ticks))
    assert len(agent.calls) == 1 and [bool(n) for n in out] == [True] * 4 + [False] * 6


@pytest.mark.parametrize("answers,note", [
    ([("validation", 95), ("database_error", 40)], ("database_error", 40)),
    ([("template_error", 60), ("directory_error", 75)], ("directory_error", 75)),
    ([("blocked", 55), ("other", 90)], ("other", 90)),
    ([], None),
])
def test_one_note_per_field(answers, note):
    assert er.best(answers) == note


def test_the_breaks_of_one_field_become_one_note():
    kinds = {"The door is closed for now": "validation", TEXT: "database_error"}
    with Agent(labels(lambda e: kinds[e["text"]])):
        out = er.run_for_breaks([([broken("The door is closed for now"), broken()], set())], ON, {})
    assert out == [("database_error", 80)]


WRONG = {
    "short": lambda r, b: reply(200, {"labels": []}),
    "unknown word": labels("sql_injection"),
    "a list": labels(lambda e: ["database_error"]),
    "over a hundred": labels(confidence=101),
    "a bool": labels(confidence=True),
    "a fraction": labels(confidence=0.8),
    "not a label": lambda r, b: reply(200, {"labels": ["database_error"] * len(b["errors"])}),
}


@pytest.mark.parametrize("answer", [*FAILURES.values(), *WRONG.values()], ids=[*FAILURES, *WRONG])
def test_no_usable_answer_means_no_note(answer, capsys):
    recon = {}
    with Agent(answer):
        assert er.run_for_breaks([([broken()], set())], ON, recon) == [None]
    assert recon["jev_shadow"][er.HOOK]["summary"]["decisions"] == 0
    assert HOSTILE not in capsys.readouterr().out


def test_an_open_breaker_ends_the_batches():
    fields = [([broken(f"The {w} could not be read at all")], set()) for w in "abcdefghij"]
    with Agent(FAILURES["402"]) as agent:
        assert er.run_for_breaks(fields, ON, {}) == [None] * 10
    assert len(agent.calls) == 1


def test_the_text_is_in_no_log_line_and_no_record(capsys):
    recon = {}
    with Agent(labels()):
        er.run_for_breaks([([broken(f"{HOSTILE} could not be read")], set())], ON, recon)
    out = capsys.readouterr().out
    assert HOSTILE not in out and HOSTILE not in json.dumps(recon)
    assert not any(DRAWER.search(line) for line in out.splitlines())
