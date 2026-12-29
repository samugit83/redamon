"""tooling/core_plugins/docs_lint.py: a plugin's docs that pass are docs the viewer and the
Navigator can show whole."""
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from core_plugin_example_tree import EXAMPLE
from navigator.limits import PLUGIN_DOCS_MAX_BYTES, PLUGIN_DOCS_MAX_PAGES
from navigator.wiki_index import build_index

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("docs_lint", REPO / "tooling/core_plugins/docs_lint.py")
lint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lint)

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 16


@pytest.fixture
def plugin(tmp_path):
    folder = tmp_path / "plugin"
    shutil.copytree(EXAMPLE, folder, ignore=shutil.ignore_patterns("__pycache__"))
    return folder


def said(plugin, page=None, text=None):
    """The problems, after `text` is added to `page` when one is given."""
    if page:
        path = plugin / "docs" / f"{page}.md"
        path.write_text(path.read_text() + f"\n{text}\n")
    return "\n".join(lint.problems(plugin))


def write(plugin, path, data):
    target = plugin / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data if isinstance(data, bytes) else data.encode())


def test_the_example_s_docs_pass(plugin, capsys):
    assert lint.problems(plugin) == []
    assert lint.main([str(plugin)]) == 0 and capsys.readouterr().out == "docs: ok\n"


@pytest.mark.parametrize("text", [
    "Text with a < b, a <= b and x<3.", "`<div>` and ``<b>`x`</b>``", "```html\n<div>\n[a](Nowhere)\n```", "[same page](#first-steps)",
    "[out](https://example.com/a?b=c#d)", "[public](https://www.redamon.org/docs/ai-navigator#threads)", "<https://example.com>",
    '[titled](Home "The home page")', "[![A square](images/example.png)](Example-Feature#what-it-shows)", "- [ ] a task\n- [x] done", r"\<div>",
    "[the code](https://github.com/samugit83/redamon/issues/1)",
])
def test_what_a_page_may_hold(plugin, text):
    assert said(plugin, "Getting-Started", text) == ""


@pytest.mark.parametrize("text, why", [
    ("[a](Nowhere)", "links to Nowhere, which is not a page"), ("[a](home)", "links to home, which is not a page"),
    ("[a](Home#nowhere)", "Home has no such heading"), ("[a](#nowhere)", "Getting-Started has no such heading"), ("[a](Home#)", "no such heading"),
    ("[a](Home.md)", "links to Home.md"), ("[a](./Home)", "links to ./Home"), ("[a](../secret)", "links to ../secret"), ("[a](/plugins)", "links to /plugins"),
    ("[a](http://example.com)", "links to http://example.com"), ("[a](javascript:alert(1))", "links to javascript:alert(1"), ("[a]()", "links to nothing"),
    ("[a](other-plugin:Home)", "links to other-plugin:Home"),
    ("[[Home]]", "links with [[Home]]"), ("[a][b]\n\n[b]: Home", "links with"), ("[b]: https://example.com", "links with"),
    ("[a](https://redamon.org/docs/x)", "a page of RedAmon is"), ("[a](https://www.redamon.org/docs/X/y)", "a page of RedAmon is"),
    ("[a](https://github.com/samugit83/redamon/wiki/Logs)", "a page of RedAmon is"),
    ("<div>x</div>", "holds HTML (<div>x</div>"), ("a <br/> b", "holds HTML"), ("<!-- note -->", "holds HTML"), ("<img\nsrc=x>", "holds HTML"),
    ("<!-- canonical-banner -->\nx\n<!-- canonical-banner -->", "holds a canonical banner"),
    ("![a](images/none.png)", "shows images/none.png, which is not in images/"), ("![a](https://example.com/a.png)", "shows https://example.com/a.png"),
    ("![a]()", "shows an image with no address"), ("[![a](images/none.png)](Home)", "shows images/none.png"),
])
def test_what_it_may_not(plugin, text, why):
    problems = said(plugin, "Getting-Started", text)
    assert problems.startswith("Getting-Started.md: ") and why in problems


def test_front_matter(plugin):
    write(plugin, "docs/Home.md", "---\ntitle: x\n---\n# Home\n")
    assert "Home.md: starts with front matter" in said(plugin)
    write(plugin, "docs/Home.md", "---\n\nA rule at the top is no front matter.\n")
    assert said(plugin) == ""


@pytest.mark.parametrize("name", ["Home", "Getting-Started", "_Sidebar"])
def test_a_page_every_plugin_must_have(plugin, name):
    (plugin / "docs" / f"{name}.md").unlink()
    assert f"{name}.md: the " in said(plugin) and "is missing" in said(plugin)


def test_the_sidebar_names_pages_only(plugin):
    assert "_Sidebar.md: links to Gone" in said(plugin, "_Sidebar", "- [Gone](Gone)")


@pytest.mark.parametrize("path, data, why", [
    ("docs/My page.md", "# x", "is not a page"), ("docs/-x.md", "# x", "is not a page"), ("docs/notes.txt", "x", "is not a page"),
    ("docs/more/Page.md", "# x", "only images/ and dev/ may be folders"), ("docs/home.md", "# x", "but for its letters' case"),
    ("docs/Bad.md", b"\xff\xfe\xff", "is not UTF-8"), ("docs/Big.md", "a" * 262145, "is larger than 262144 bytes"),
    ("docs/images/a.gif", b"GIF89a", "an image is images/<name>"), ("docs/images/a.svg", "<svg/>", "an image is images/<name>"),
    ("docs/images/deep/a.png", PNG, "an image is images/<name>"), ("docs/images/a.png", b"\xff\xd8\xff" + b"0" * 9, "is not a png image"),
    ("docs/images/a.webp", b"RIFF1234WAVE", "is not a webp image"), ("docs/images/a.jpg", b"", "is not a jpg image"),
    ("docs/images/big.png", PNG + b"0" * 1048576, "is larger than 1048576 bytes"),
])
def test_a_file_that_does_not_belong(plugin, path, data, why):
    write(plugin, path, data)
    assert why in said(plugin)


@pytest.mark.parametrize("path, data", [
    ("docs/dev/notes.txt", "x"), ("docs/images/a.jpeg", b"\xff\xd8\xff\xe0"), ("docs/images/a.webp", b"RIFF\n\x00\x00\x00WEBP"),
])
def test_a_file_that_does(plugin, path, data):
    write(plugin, path, data)
    assert said(plugin) == ""


def test_a_link_in_the_folder_is_named_and_not_followed(plugin):
    (plugin / "docs/Secret.md").symlink_to("/etc/hostname")
    assert said(plugin) == "Secret.md: is a link"


def test_too_much_of_it(plugin, monkeypatch):
    monkeypatch.setitem(lint.CAPS, "pages", 2)
    monkeypatch.setitem(lint.CAPS, "totalBytes", 10)
    assert "3 pages, and at most 2 are read" in said(plugin) and "bytes in all" in said(plugin)


def test_the_navigator_reads_all_that_passes():
    assert lint.CAPS["pages"] <= PLUGIN_DOCS_MAX_PAGES and lint.CAPS["textBytes"] <= PLUGIN_DOCS_MAX_BYTES


def test_its_headings_are_the_navigator_s(plugin):
    write(plugin, "docs/Extra.md", "# Ünïcode & *more* `code`\n\n## Twice\n\n## Twice\n\n```\n# not one\n```\n\n#### Deep (4)\n")
    page = build_index(str(plugin / "docs")).pages["Extra"]
    links = "".join(f"[a](Extra#{s.anchor})\n" for s in page.sections)
    assert len(page.sections) == 4 and said(plugin, "Home", links) == ""
    assert "no such heading" in said(plugin, "Home", "[a](Extra#not-one)")


@pytest.mark.parametrize("table, why", [
    ("export const docTargets = {\n  // the tab\n  tab: { page: 'Example-Feature', anchor: 'what-it-shows' },\n  \"home\": { page: \"Home\" },\n} as const\n", ""),
    ("export const docTargets = {}", ""),
    ("export const docTargets = { tab: { page: 'Gone' } }", "names Gone"),
    ("export const docTargets = { tab: { page: 'Home', anchor: 'gone' } }", "Home has no such heading"),
    ("import { x } from './x'\nexport const docTargets = { tab: { page: x } }", "must be one table of plain texts"),
    ("export const docTargets = { tab: { page: `Home` } }", "must be one table of plain texts"),
    ("export const docTargets = { ...more }", "must be one table of plain texts"),
    ("export const docTargets = { tab: { page: 'Home' } }\nfetch('x')", "must be one table of plain texts"),
])
def test_the_pages_its_info_buttons_name(plugin, table, why):
    write(plugin, "webapp/docTargets.ts", table)
    assert why in said(plugin) if why else said(plugin) == ""


def test_the_page_a_screen_names_for_the_navigator(plugin):
    write(plugin, "webapp/more.ts", "export const a = { docsPage: 'Gone' }")
    assert said(plugin) == "webapp/more.ts: docsPage names Gone, which is not a page of these docs"


def test_a_plugin_without_docs_has_no_problem(plugin):
    manifest = json.loads((plugin / "core-plugin.json").read_text())
    del manifest["docs"]
    write(plugin, "core-plugin.json", json.dumps(manifest))
    assert said(plugin) == ""


def test_the_command(plugin, capsys):
    write(plugin, "docs/notes.txt", "x")
    assert lint.main([str(plugin)]) == 1 and "docs: 1 problem(s)" in capsys.readouterr().out
    assert lint.main([]) == 2 and lint.main([str(plugin / "gone")]) == 2
