"""The form fetch reads the pages behind the login as the crawlers do, and the login
goes nowhere else: not to another host, not down from TLS, not to a link that acts."""
from __future__ import annotations

import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from recon.helpers.resource_enum import katana_helpers, organize_endpoints
from recon.helpers.resource_enum.katana_helpers import _ContainedLogin, _LoginStaysHome, fetch_forms_from_urls

FORM = '<form method="post" action="/save"><input name="list"></form>'
SCRIPT = "<script>fetch('/find', {method: 'POST', body: JSON.stringify({city: 'Oslo'})})</script>"


@pytest.fixture
def site():
    """Answers on 127.0.0.1 and, as another host, on localhost."""
    seen: list = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            host = self.headers["Host"].split(":")[0]
            seen.append((host, self.path, self.headers.get("Authorization"), self.headers.get("X-Tenant")))
            inside = self.headers.get("Authorization") == "Bearer t0ken"
            if self.path.startswith("/go/"):
                self.send_response(302)
                where = {"home": "/account", "away": f"http://localhost:{self.server.server_port}/account"}
                self.send_header("Location", where[self.path[4:]])
                self.end_headers()
                return
            body = (FORM + SCRIPT if inside or self.path == "/open" else "sign in first").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.seen = seen
    server.url = lambda path, host="127.0.0.1": f"http://{host}:{server.server_port}{path}"
    yield server
    server.shutdown()


def login(**settings):
    return {"IP_MODE": True, "TARGET_IPS": ["127.0.0.1"], "AUTH_PROFILE": {
        "authType": "bearer", "authValue": "t0ken", "extraHeaders": {"X-Tenant": "t1"}}, **settings}


def test_a_form_behind_the_login_is_found(site):
    [form] = fetch_forms_from_urls([site.url("/account")], settings=login())
    assert form["inputs"][0]["name"] == "list"
    assert site.seen == [("127.0.0.1", "/account", "Bearer t0ken", "t1")]


@pytest.mark.parametrize("settings", [
    None, {}, {"IP_MODE": True, "TARGET_IPS": ["127.0.0.1"]},
    login(AUTH_PROFILE={"authType": "bearer", "authValue": "t0ken", "reconEnabled": False}),
    login(TARGET_IPS=["192.0.2.7"]),
    login(ROE_ENABLED=True, ROE_EXCLUDED_HOSTS=["127.0.0.1"]),
])
def test_without_a_login_for_this_host_nothing_changes(site, settings):
    assert fetch_forms_from_urls([site.url("/account"), site.url("/open")], settings=settings) != []
    assert [hit[1:] for hit in site.seen] == [("/account", None, None), ("/open", None, None)]


@pytest.mark.parametrize("path", [
    "/logout", "/account/delete?id=4", "/login", "/unsubscribe?u=77", "/reset-password?token=8f14e45fceea167a5a36dedd4bea2543",
])
def test_a_link_that_acts_is_not_opened_with_it(site, path):
    fetch_forms_from_urls([site.url(path), site.url("/account")], settings=login())
    assert [hit[2] for hit in site.seen] == [None, "Bearer t0ken"]


@pytest.mark.parametrize("contained", [False, True])
def test_a_redirect_keeps_it_at_home_and_loses_it_elsewhere(site, contained, monkeypatch):
    monkeypatch.setattr(katana_helpers, "redirects_contained", lambda *_: contained)
    forms = fetch_forms_from_urls([site.url("/go/home"), site.url("/go/away")], settings=login())
    assert len(forms) == 1
    after = [hit for hit in site.seen if hit[1] == "/account"]
    assert after[0] == ("127.0.0.1", "/account", "Bearer t0ken", "t1")
    assert after[1:] == ([] if contained else [("localhost", "/account", None, None)])


@pytest.mark.parametrize("handler", [_LoginStaysHome, _ContainedLogin])
def test_a_redirect_down_from_tls_loses_it(handler):
    asked = urllib.request.Request("https://shop.example/a", headers={"Authorization": "Bearer t0ken", "Accept": "*/*"})
    go = handler({"Authorization"}).redirect_request
    assert go(asked, None, 302, "", {}, "https://shop.example/b").has_header("Authorization")
    down = go(asked, None, 302, "", {}, "http://shop.example/b")
    assert not down.has_header("Authorization") and down.has_header("Accept")


def test_the_scripts_are_read_only_for_the_scan_that_uses_them(site):
    organized = organize_endpoints([site.url("/account")], settings=login())
    assert "script_pages" not in organized
    organized = organize_endpoints([site.url("/account")], settings=login(INJECTION_POINT_SCAN_ENABLED=True))
    assert [call["url"] for page in organized["script_pages"] for call in page["calls"]] == [site.url("/find")]
    # Not merged here: the tools that request what they find run first.
    assert "/find" not in organized["by_base_url"][site.url("")]["endpoints"]
