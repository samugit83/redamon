"""The form fetch reads a limited number of pages. The limit is per site and the sites take
turns: in a project with several of them, the first one must not use up the others' share."""
from __future__ import annotations

import io
from collections import Counter
from email.message import Message
from urllib.parse import urlsplit

import pytest

from recon.helpers.resource_enum import katana_helpers, organize_endpoints
from recon.helpers.resource_enum.katana_helpers import fetch_forms_from_urls


def pages(host: str, n: int) -> list:
    return [f"http://{host}/page/{i}" for i in range(n)]


@pytest.fixture
def fetched(monkeypatch):
    """The addresses the form fetch opens, in order. Every page has one form."""
    opened: list = []

    class Opener:
        def open(self, request, timeout):
            opened.append(request.full_url)
            reply = io.BytesIO(b'<form method="post" action="/save"><input name="list"></form>')
            reply.headers = Message()
            reply.headers["Content-Type"] = "text/html"
            return reply

    monkeypatch.setattr(katana_helpers.urllib.request, "build_opener", lambda *_: Opener())
    return opened


def test_every_site_gets_its_share(fetched):
    sites = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.3:8080"]
    urls = [url for site in sites for url in pages(site, 60)]
    forms = fetch_forms_from_urls(urls, max_urls=50)
    assert Counter(urlsplit(url).netloc for url in fetched) == dict.fromkeys(sites, 50)
    assert len(forms) == 200


def test_one_site_is_read_as_before(fetched):
    urls = pages("192.0.2.1", 130)
    fetch_forms_from_urls(urls, max_urls=100)
    assert fetched == urls[:100]


def test_a_file_takes_no_place(fetched):
    fetch_forms_from_urls([f"http://192.0.2.1/{i}.png" for i in range(9)] + pages("192.0.2.1", 3), max_urls=3)
    assert fetched == pages("192.0.2.1", 3)


def test_the_total_has_a_limit_and_the_sites_share_it(fetched, monkeypatch, capsys):
    monkeypatch.setattr(katana_helpers, "MAX_FORM_PAGES", 30)
    fetch_forms_from_urls(pages("192.0.2.1", 90) + pages("192.0.2.2", 4) + pages("192.0.2.3", 90), max_urls=100)
    assert Counter(urlsplit(url).netloc for url in fetched) == {"192.0.2.1": 13, "192.0.2.2": 4, "192.0.2.3": 13}
    assert "154 more page(s) not read for forms" in capsys.readouterr().out


def test_slow_sites_do_not_hold_up_the_scan(fetched, monkeypatch, capsys):
    """After the time limit only the pages of the first share are still read, however slow they are."""
    monkeypatch.setattr(katana_helpers.time, "monotonic", lambda: 100.0 * len(fetched))   # 100 s a page
    fetch_forms_from_urls(pages("192.0.2.1", 90) + pages("192.0.2.2", 90), max_urls=40)
    assert Counter(urlsplit(url).netloc for url in fetched) == {"192.0.2.1": 20, "192.0.2.2": 20}
    assert "40 page(s) not read for forms: the time for it is over" in capsys.readouterr().out


def test_the_endpoints_of_the_last_site_have_their_form_fields(fetched):
    urls = [url for n in range(1, 6) for url in pages(f"192.0.2.{n}", 80)]
    sites = organize_endpoints(urls)["by_base_url"]
    assert all("list" in str(site["endpoints"]) for site in sites.values()) and len(sites) == 5
