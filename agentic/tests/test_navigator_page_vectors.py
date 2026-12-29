"""The headings and anchors that the Navigator cites are the ones the plugin docs viewer gives a page:
its port runs the same vectors (webapp/src/lib/corePlugins/docs/parse.test.ts)."""
import json
from pathlib import Path

import pytest

from navigator.wiki_index import parse_page

VECTORS = Path(__file__).resolve().parents[2] / "tests/fixtures/core_plugin_docs/page_vectors.json"
PAGES = json.loads(VECTORS.read_text(encoding="utf-8"))["pages"]


@pytest.mark.parametrize("vector", PAGES, ids=[p["name"] for p in PAGES])
def test_page(vector):
    page = parse_page(vector["name"], vector["raw"])
    assert page.title == vector["title"]
    assert [{"level": s.level, "text": s.heading, "anchor": s.anchor} for s in page.sections if s.anchor] == vector["headings"]
