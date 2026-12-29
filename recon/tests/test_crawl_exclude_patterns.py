"""The crawlers' exclude patterns: they drop files, not pages whose field holds an address."""
import pytest

from recon.helpers.resource_enum import hakrawler_helpers
from recon.helpers.resource_enum.katana_helpers import matches_exclude
from recon.project_settings import DEFAULT_SETTINGS

SHIPPED = DEFAULT_SETTINGS["KATANA_EXCLUDE_PATTERNS"]


@pytest.mark.parametrize("url", [
    "http://a.test/account/avatar?avatar_url=http%3A%2F%2Fcdn.test%2Fme.png",
    "http://a.test/account/avatar?avatar_url=http://cdn.test/images/me.png",
    "http://a.test/export?page=2&url=https%3a%2f%2Fb.test%2Finvoice.pdf&size=a4",
    "http://a.test/fetch?src=//b.test/static/logo.svg",
])
def test_a_page_that_takes_an_address_is_kept(url):
    assert not matches_exclude(url, SHIPPED)


@pytest.mark.parametrize("url", [
    "http://a.test/logo.png", "http://a.test/logo.PNG?v=3", "http://a.test/files/report.pdf",
    "http://a.test/_next/image?url=http%3A%2F%2Fb.test%2Fphoto&w=64",
    "http://cdn.a.test/app?next=http://a.test/",
    # A value that is a file name, not an address: dropped as before.
    "http://a.test/show?file=me.png", "http://a.test/show?file=/me.png",
])
def test_everything_else_is_dropped_as_before(url):
    assert matches_exclude(url, SHIPPED)
    assert any(p.lower() in url.lower() for p in SHIPPED)


def test_a_persons_own_pattern_still_matches_the_query():
    assert matches_exclude("http://a.test/x?action=Logout&back=http://a.test/", ["action=logout"])
    assert not matches_exclude("http://a.test/x?action=list", ["action=logout"])
    assert not matches_exclude("http://a.test/x", [])


def test_hakrawler_uses_the_same_rule():
    assert hakrawler_helpers.matches_exclude is matches_exclude
