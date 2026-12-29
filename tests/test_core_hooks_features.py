"""core_hooks/features.py: what Python makes of the webapp's answer. Only a clear yes is a yes."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from core_hooks import features

CASES = json.loads((Path(__file__).parent / "fixtures/core_features/cases.json").read_text())["cases"]
KEY = "internal-key-for-test"


class Webapp:
    """A webapp that answers `status` and `body`, and remembers what it was asked."""

    def __init__(self):
        self.status, self.body, self.headers, self.asked = 200, b"", {}, []
        webapp = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                webapp.asked.append((self.path, self.headers.get("X-Internal-Key")))
                self.send_response(webapp.status)
                for name, value in webapp.headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(webapp.body)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def answer(self, body, status=200, **headers):
        self.status, self.headers = status, headers
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()


@pytest.fixture
def webapp(monkeypatch):
    fake = Webapp()
    monkeypatch.setenv("WEBAPP_API_URL", fake.url)
    monkeypatch.setenv("INTERNAL_API_KEY", KEY)
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_it_answers_what_the_webapp_decided(webapp, case):
    webapp.answer({"feature": case["feature"], "available": case["available"]})
    assert features.core_feature_available(case["feature"]) is case["available"]
    [(path, key)] = webapp.asked
    assert urlsplit(path).path == "/api/internal/core-hooks/features"
    assert parse_qs(urlsplit(path).query) == {"feature": [case["feature"]]}
    assert key == KEY


YES = {"feature": "example_feature", "available": True}


@pytest.mark.parametrize("body, status", [
    (YES, 500), (YES, 401), (YES, 404), (YES, 202),
    (b"", 200), (b"<html>", 200), ([YES], 200), (None, 200), ("yes", 200),
    ({"feature": "example_feature"}, 200),
    ({**YES, "available": "true"}, 200), ({**YES, "available": 1}, 200),
    ({**YES, "feature": "other_feature"}, 200),
    (b" " * 5000 + json.dumps(YES).encode(), 200),
])
def test_any_other_answer_is_no(webapp, body, status):
    webapp.answer(body, status)
    assert features.core_feature_available("example_feature") is False
    assert len(webapp.asked) == 1


def test_a_redirect_is_not_followed_with_the_key(webapp):
    webapp.answer(YES, 302, Location=f"{webapp.url}/elsewhere")
    assert features.core_feature_available("example_feature") is False
    assert len(webapp.asked) == 1


def test_an_unreachable_or_slow_webapp_is_no(webapp, monkeypatch):
    def never(*args, timeout, **kwargs):
        assert timeout == features._TIMEOUT_S
        raise TimeoutError
    monkeypatch.setattr(features._opener, "open", never)
    assert features.core_feature_available("example_feature") is False
    monkeypatch.undo()
    monkeypatch.setenv("INTERNAL_API_KEY", KEY)
    monkeypatch.setenv("WEBAPP_API_URL", "http://127.0.0.1:1")
    assert features.core_feature_available("example_feature") is False
    monkeypatch.setenv("WEBAPP_API_URL", "not a url")
    assert features.core_feature_available("example_feature") is False


def test_without_a_key_or_a_feature_name_nothing_is_asked(webapp, monkeypatch):
    webapp.answer(YES)
    for bad in ("", "Example", "example_feature&feature=x", "example_feature\n", "../x", None, 5):
        assert features.core_feature_available(bad) is False
    monkeypatch.delenv("INTERNAL_API_KEY")
    assert features.core_feature_available("example_feature") is False
    assert webapp.asked == []


@pytest.mark.parametrize("payload, available", [
    ({"coreFeatures": {"example_feature": True}}, True),
    ({"coreFeatures": {"example_feature": False}}, False),
    ({"coreFeatures": {"example_feature": "true"}}, False),
    ({"coreFeatures": {"other_feature": True}}, False),
    ({"coreFeatures": ["example_feature"]}, False),
    ({"coreFeatures": None}, False),
    ({}, False),
    ([], False),
])
def test_a_settings_payload_is_the_whole_answer(webapp, payload, available):
    webapp.answer(YES)
    assert features.core_feature_available("example_feature", payload=payload) is available
    assert webapp.asked == []


def test_a_proxy_of_the_environment_never_sees_the_key(webapp, monkeypatch):
    proxy = Webapp()
    proxy.answer(YES)
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy"):
        monkeypatch.setenv(name, proxy.url)
    webapp.answer({**YES, "available": False})
    assert features.core_feature_available("example_feature") is False
    assert (len(webapp.asked), proxy.asked) == (1, [])
    proxy.server.shutdown()
    proxy.server.server_close()
