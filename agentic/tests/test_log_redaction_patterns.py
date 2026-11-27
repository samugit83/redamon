"""The redaction patterns for what scan output carries (logs management plan §5.4).

Cookie and Set-Cookie values, an Authorization header inside a quoted argv token,
a bare Basic credential, and GMP's <password>/<login>. Each case asserts the exact output: the secret goes,
and the header name, the quotes, the XML tags and the text after the secret stay,
so a reader still sees what was removed and the command still reads. Every value
here is a placeholder.
"""
import json
import logging
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import log_redaction as lr  # noqa: E402

M = "[REDACTED]"

CASES = [
    ("bare cookie",
     "Cookie: sid=FAKE-SESSION-0001; theme=dark",
     f"Cookie: {M}"),
    ("bare set-cookie with an Expires holding a comma",
     "Set-Cookie: sid=FAKE-SESSION-0001; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly",
     f"Set-Cookie: {M}"),
    ("raw request keeps the headers around the cookie",
     "GET / HTTP/1.1\r\nHost: app.example.com\r\nCookie: sid=FAKE-SESSION-0001\r\nAccept: */*\r\n",
     f"GET / HTTP/1.1\r\nHost: app.example.com\r\nCookie: {M}\r\nAccept: */*\r\n"),
    ("curl verbose lines",
     "> Cookie: sid=FAKE-SESSION-0001\n< Set-Cookie: sid=FAKE-SESSION-0002; Path=/\n< Server: nginx",
     f"> Cookie: {M}\n< Set-Cookie: {M}\n< Server: nginx"),
    ("cookie value carrying a token shape is removed whole",
     "Cookie: token=FAKETOKEN0001; sid=FAKE-SESSION-0001",
     f"Cookie: {M}"),
    ("quoted -H cookie keeps its quotes and the next argument",
     "curl -s -H 'Cookie: sid=FAKE-SESSION-0001; k=v' -H 'Accept: text/html' https://app.example.com/",
     f"curl -s -H 'Cookie: {M}' -H 'Accept: text/html' https://app.example.com/"),
    ("single-quoted -H Authorization Basic",
     "curl -H 'Authorization: Basic RkFLRTpGQUtF' https://app.example.com/",
     f"curl -H 'Authorization: {M}' https://app.example.com/"),
    ("double-quoted -H Authorization Bearer keeps its closing quote",
     'curl -H "Authorization: Bearer FAKETOKEN0123456789" -o out.json https://app.example.com/',
     f'curl -H "Authorization: {M}" -o out.json https://app.example.com/'),
    ("--header= Proxy-Authorization",
     'curl --header="Proxy-Authorization: Basic RkFLRQ==" https://app.example.com/',
     f'curl --header="Proxy-Authorization: {M}" https://app.example.com/'),
    ("escaped quotes inside a double-quoted Digest value",
     r'curl -H "Authorization: Digest username=\"u\", response=\"0f0f0f0f\"" https://app.example.com/',
     f'curl -H "Authorization: {M}" https://app.example.com/'),
    ("headers dict",
     "{'Cookie': 'sid=FAKE-SESSION-0001; k=v', 'User-Agent': 'agent/1.0'}",
     f"{{'Cookie': '{M}', 'User-Agent': 'agent/1.0'}}"),
    ("bare Basic keeps the header name and the scheme",
     "Authorization: Basic RkFLRTpGQUtF",
     f"Authorization: Basic {M}"),
    ("bare Basic on Proxy-Authorization with padding",
     "Proxy-Authorization: Basic RkFLRQ==",
     f"Proxy-Authorization: Basic {M}"),
    ("bare Basic in lowercase",
     "authorization: basic RkFLRQ==",
     f"authorization: basic {M}"),
    ("bare Basic keeps the text after the token",
     "Authorization: Basic RkFLRQ== then retried, status 401",
     f"Authorization: Basic {M} then retried, status 401"),
    ("bare Basic at a sentence end",
     "sent Authorization: Basic RkFLRQ==.",
     f"sent Authorization: Basic {M}."),
    ("bare Basic in a raw request keeps the next header",
     "GET / HTTP/1.1\r\nAuthorization: Basic RkFLRQ==\r\nAccept: */*\r\n",
     f"GET / HTTP/1.1\r\nAuthorization: Basic {M}\r\nAccept: */*\r\n"),
    ("Basic as a dict value",
     "{'Authorization': 'Basic RkFLRQ==', 'Accept': '*/*'}",
     f"{{'Authorization': '{M}', 'Accept': '*/*'}}"),
    ("Basic in a quoted -H Proxy-Authorization",
     "curl -H 'Proxy-Authorization: Basic RkFLRQ==' https://app.example.com/",
     f"curl -H 'Proxy-Authorization: {M}' https://app.example.com/"),
    ("GMP authenticate",
     "<authenticate><credentials><username>u</username><password>FAKE-PASS</password>"
     "</credentials></authenticate>",
     f"<authenticate><credentials><username>u</username><password>{M}</password>"
     "</credentials></authenticate>"),
    ("GMP create_credential login and password",
     "<create_credential><name>lab</name><login>FAKE-USER</login><password>FAKE PASS</password>"
     "</create_credential>",
     f"<create_credential><name>lab</name><login>{M}</login><password>{M}</password>"
     "</create_credential>"),
    ("python-gvm debug line with a bytes repr",
     "Sending b'<authenticate><credentials><password>FAKE-PASS</password></credentials></authenticate>'",
     f"Sending b'<authenticate><credentials><password>{M}</password></credentials></authenticate>'"),
]

UNCHANGED = [
    "scan of example.com complete",
    "Cookie policy accepted for app.example.com",
    "cookie_jar: /tmp/jar.txt",
    "curl -s -H 'Accept: application/json' https://app.example.com/api",
    "<name>lab target</name><comment>weekly</comment>",
    "<password></password>",
    "GET / HTTP/1.1\r\nHost: app.example.com\r\nAccept: */*\r\n",
    # A word after Basic that base64 cannot spell is not a credential.
    "Authorization: Basic <credentials-from-vault>",
    "Authorization: Basic ***",
    "authorization: basic auth-disabled",
    "Authorization: Basic",
]


@pytest.mark.parametrize("name,text,expected", CASES, ids=[c[0] for c in CASES])
def test_each_pattern_redacts_the_secret_and_keeps_its_surroundings(name, text, expected):
    assert lr.redact_text(text) == expected


@pytest.mark.parametrize("name,text,expected", CASES, ids=[c[0] for c in CASES])
def test_a_second_pass_changes_nothing(name, text, expected):
    # The agent can redact a record twice (redact_text on a field, then the
    # handler filter on the line), and the orchestrator may re-redact a file.
    assert lr.redact_text(expected) == expected


@pytest.mark.parametrize("text", UNCHANGED)
def test_a_line_with_no_secret_is_unchanged(text):
    assert lr.redact_text(text) == text


def test_json_stays_valid_and_keeps_the_neighbouring_keys():
    headers = json.dumps({"Set-Cookie": "sid=FAKE-SESSION-0001; Path=/", "Server": "nginx"})
    assert json.loads(lr.redact_text(headers)) == {"Set-Cookie": M, "Server": "nginx"}
    argv = json.dumps(["curl", "-H", "Authorization: Basic RkFLRQ==", "https://app.example.com/"])
    assert json.loads(lr.redact_text(argv)) == [
        "curl", "-H", f"Authorization: {M}", "https://app.example.com/"]


def test_a_cookie_after_a_json_escaped_line_break_is_redacted_up_to_the_next_one():
    dump = json.dumps({"request": "GET / HTTP/1.1\r\nCookie: sid=FAKE-SESSION-0001\r\n"
                                  "Host: app.example.com", "n": 1})
    assert json.loads(lr.redact_text(dump)) == {
        "request": f"GET / HTTP/1.1\r\nCookie: {M}\r\nHost: app.example.com", "n": 1}


def test_a_basic_credential_after_a_json_escaped_line_break_is_redacted():
    dump = json.dumps({"request": "GET / HTTP/1.1\r\nAuthorization: Basic RkFLRQ==\r\n"
                                  "Host: app.example.com", "n": 1})
    assert json.loads(lr.redact_text(dump)) == {
        "request": f"GET / HTTP/1.1\r\nAuthorization: Basic {M}\r\nHost: app.example.com",
        "n": 1}


def test_the_older_patterns_still_leave_the_text_after_the_secret():
    # A bare Bearer header is the older patterns' job; none of the new
    # line-bounded ones may take the rest of the line with it.
    out = lr.redact_text("authorization: Bearer FAKETOKEN0123456789 trailing")
    assert "FAKETOKEN0123456789" not in out
    assert out.endswith(" trailing")


@pytest.mark.parametrize("prefix", ['"Cookie: ', "Cookie: ", "'Authorization: ", '{"Cookie": "'])
def test_a_long_run_of_backslashes_costs_linear_time(prefix):
    # Every log record goes through these patterns: a value whose two
    # alternatives overlapped would backtrack exponentially and hang the agent.
    started = time.monotonic()
    lr.redact_text(prefix + "\\" * 20000)
    assert time.monotonic() - started < 2.0


def test_redaction_version_is_a_positive_int():
    assert type(lr.REDACTION_VERSION) is int
    assert lr.REDACTION_VERSION >= 1


def test_the_names_stay_importable_from_logging_config():
    import logging_config as lc
    from logging_config import (  # noqa: F401
        RedactingFilter, _REDACT_PATTERNS, _REDACTED, _redact_text, redact_text)
    assert lc._REDACT_PATTERNS is lr._REDACT_PATTERNS
    assert lc._redact_text is lr._redact_text
    assert lc.redact_text is lr.redact_text
    assert lc._REDACTED == M


def test_the_logging_filter_applies_the_new_patterns():
    from logging_config import RedactingFilter
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "ran %s", (
        "curl -H 'Cookie: sid=FAKE-SESSION-0001' https://app.example.com/",), None)
    RedactingFilter().filter(record)
    assert logging.Formatter("%(message)s").format(record) == (
        f"ran curl -H 'Cookie: {M}' https://app.example.com/")
