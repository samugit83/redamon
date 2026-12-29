#!/usr/bin/env python3
"""Check a Core plugin's docs: that every page, heading, link and image they name is there, and that
they hold nothing the docs viewer or AI Navigator would drop.

    python3 tooling/core_plugins/docs_lint.py <plugin folder>

Prints one line per problem and exits 1. Reads files only: no plugin code runs. Headings are read by
the Navigator's own parser, so a page that passes is one the Navigator and the viewer agree on.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for folder in (REPO, REPO / "agentic"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from navigator.wiki_index import _FENCE_RE, _PAGE_NAME_RE, PUBLIC_DOCS_RE, Page, parse_page  # noqa: E402

CAPS = json.loads((REPO / "webapp/src/lib/corePlugins/docs/caps.json").read_text(encoding="utf-8"))
#: The first bytes of each kind of image, by its extension.
_IMAGES = {"png": re.compile(rb"\x89PNG\r\n\x1a\n"), "jpg": re.compile(rb"\xff\xd8\xff"), "jpeg": re.compile(rb"\xff\xd8\xff"),
           "webp": re.compile(rb"RIFF....WEBP", re.S)}
_IMAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.(png|jpe?g|webp)")
_INLINE_CODE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)", re.S)
_HTML = re.compile(r"(?<!\\)<(?:/?[A-Za-z][A-Za-z0-9-]*(?=[\s/>])|!--|!\[?[A-Za-z]|\?)")
_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?([^)\s>]*)>?[^)]*\)")
_LINK = re.compile(r"\[[^\]]*\]\(\s*<?([^)\s>]*)>?[^)]*\)")
_OTHER_LINK = re.compile(r"\[\[[^\]]+\]\]|^\s{0,3}\[[^\]]+\]:\s*\S+|\[[^\]]+\]\[[^\]]*\]", re.M)
# A page of RedAmon's own docs, wherever it is published.
_REDAMON_PAGE = re.compile(r"redamon\.org/docs|github\.com/samugit83/redamon/(?:wiki|blob/[^/]+/redamon\.wiki)", re.I)
_DOCS_PAGE = re.compile(r"\bdocsPage\s*:\s*(['\"`])(.*?)\1")
_TARGETS = re.compile(r"\s*export const docTargets(?:\s*:\s*[\w<>, ]+)?\s*=\s*\{(.*)\}\s*(?:as const)?\s*(?:satisfies [\w<>, ]+)?;?\s*", re.S)
_TARGET = re.compile(r"""\s*(?:\w+|'[\w.-]+'|"[\w.-]+")\s*:\s*\{\s*page:\s*(['"])([^'"\\]*)\1\s*(?:,\s*anchor:\s*(['"])([^'"\\]*)\3\s*)?,?\s*\}\s*(?:,|$)""")
_COMMENT = re.compile(r"^\s*//[^\n]*|/\*.*?\*/", re.M | re.S)


def _without_code(text: str) -> str:
    """The text without its code: what stands in code is shown as it is."""
    out, fenced = [], False
    for line in text.splitlines():
        if _FENCE_RE.match(line):
            fenced = not fenced
        elif not fenced:
            out.append(line)
    return _INLINE_CODE.sub("", "\n".join(out))


class Lint:
    def __init__(self, plugin: Path, manifest: dict) -> None:
        self.plugin, self.manifest = plugin, manifest
        self.problems: list[str] = []
        self.pages: dict[str, Page] = {}
        self.images: set[str] = set()

    def say(self, where: str, what: str) -> None:
        self.problems.append(f"{where}: {what}")

    def run(self) -> list[str]:
        docs = self.manifest.get("docs")
        if not docs:
            return []
        folder = self.plugin / docs["path"]
        if not folder.is_dir() or folder.is_symlink():
            return [f"{docs['path']}: there is no such folder"]
        texts = self._files(folder)
        for role, name in (("the home page", docs["home"]), ("the Getting Started page", docs.get("gettingStarted")), ("the sidebar", "_Sidebar")):
            if name and name not in texts:
                self.say(f"{name}.md", f"{role} is missing")
        for name, text in texts.items():
            if name != "_Footer":
                self._page(f"{name}.md", self.pages.get(name), text)
        self._code()
        return self.problems

    def _files(self, folder: Path) -> dict[str, str]:
        texts, total, text_bytes, seen = {}, 0, 0, {}
        for path in sorted(folder.rglob("*")):
            rel = path.relative_to(folder).as_posix()
            if rel == "dev" or rel.startswith("dev/"):
                continue
            if path.is_symlink():
                self.say(rel, "is a link")
                continue
            if path.is_dir():
                if rel != "images":
                    self.say(rel, "only images/ and dev/ may be folders")
                continue
            total += path.stat().st_size
            if rel.startswith("images/"):
                self._image(rel, path)
            elif path.suffix == ".md" and "/" not in rel and (_PAGE_NAME_RE.match(path.stem) or rel in ("_Sidebar.md", "_Footer.md")):
                if path.stat().st_size > CAPS["pageBytes"]:
                    self.say(rel, f"is larger than {CAPS['pageBytes']} bytes")
                    continue
                if other := seen.get(rel.lower()):
                    self.say(rel, f"is the same name as {other} but for its letters' case")
                seen[rel.lower()] = rel
                try:
                    texts[path.stem] = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    self.say(rel, "is not UTF-8 text")
                    continue
                text_bytes += path.stat().st_size
                if not rel.startswith("_"):
                    self.pages[path.stem] = parse_page(path.stem, texts[path.stem])
            else:
                self.say(rel, "is not a page: a page is <Name>.md with letters, digits and dashes, at the top of the folder")
        for count, cap, what in ((len(self.pages), CAPS["pages"], "pages"), (len(self.images), CAPS["images"], "images"),
                                 (text_bytes, CAPS["textBytes"], "bytes of text"), (total, CAPS["totalBytes"], "bytes in all")):
            if count > cap:
                self.say(folder.name, f"{count} {what}, and at most {cap} are read")
        return texts

    def _image(self, rel: str, path: Path) -> None:
        self.images.add(rel)
        named = _IMAGE_NAME.fullmatch(rel.removeprefix("images/"))
        if not named:
            self.say(rel, "an image is images/<name>.png, .jpg, .jpeg or .webp")
        elif path.stat().st_size > CAPS["imageBytes"]:
            self.say(rel, f"is larger than {CAPS['imageBytes']} bytes")
        elif not _IMAGES[named[1]].match(path.read_bytes()[:16]):
            self.say(rel, f"is not a {named[1]} image")

    def _page(self, where: str, page: Page | None, text: str) -> None:
        if re.match(r"\ufeff?---[ \t]*\r?\n", text) and re.search(r"^(?:---|\.\.\.)[ \t]*$", text.split("\n", 1)[1], re.M):
            self.say(where, "starts with front matter")
        text = _without_code(text)
        if "canonical-banner" in text:
            self.say(where, "holds a canonical banner")
        elif found := _HTML.search(text):
            self.say(where, f"holds HTML ({text[found.start():found.start() + 30].splitlines()[0]}…)")
        for target in _IMAGE.findall(text):
            if target not in self.images:
                self.say(where, f"shows {target or 'an image with no address'}, which is not in images/")
        text = _IMAGE.sub("", text)
        if found := _OTHER_LINK.search(text):
            self.say(where, f"links with {found[0].strip()}: write [text](Page) or [text](Page#heading)")
        for target in _LINK.findall(text):
            self._link(where, page, target)

    def _link(self, where: str, page: Page | None, target: str) -> None:
        name, _, anchor = target.partition("#")
        if target.startswith("https://"):
            if _REDAMON_PAGE.search(target) and not PUBLIC_DOCS_RE.match(target):
                self.say(where, f"links to {target}: a page of RedAmon is https://www.redamon.org/docs/<page>")
        elif target.startswith("#") and page is not None:
            self._heading(where, page, anchor, target)
        elif not _PAGE_NAME_RE.match(name):
            self.say(where, f"links to {target or 'nothing'}: a link is a page of these docs or an https address")
        elif name not in self.pages:
            self.say(where, f"links to {name}, which is not a page of these docs")
        elif "#" in target:
            self._heading(where, self.pages[name], anchor, target)

    def _heading(self, where: str, page: Page, anchor: str, target: str) -> None:
        if not anchor or anchor not in {s.anchor for s in page.sections}:
            self.say(where, f"links to {target}, and {page.name} has no such heading")

    def _code(self) -> None:
        """The pages that the plugin's own screens name."""
        webapp = self.plugin / self.manifest["webapp"] if self.manifest.get("webapp") else None
        if webapp is None:
            return
        for path in sorted(p for p in webapp.rglob("*.ts*") if not p.is_symlink() and p.is_file()):
            where = path.relative_to(self.plugin).as_posix()
            text = path.read_text(encoding="utf-8")
            for _, name in _DOCS_PAGE.findall(text):
                if name not in self.pages:
                    self.say(where, f"docsPage names {name}, which is not a page of these docs")
        targets = webapp / "docTargets.ts"
        if targets.is_file():
            self._targets(targets.relative_to(self.plugin).as_posix(), _COMMENT.sub("", targets.read_text(encoding="utf-8")))

    def _targets(self, where: str, text: str) -> None:
        table = _TARGETS.fullmatch(text)
        rest = table[1].strip() if table else None
        while rest:
            entry = _TARGET.match(rest)
            if entry is None:
                break
            rest, name, anchor = rest[entry.end():].strip(), entry[2], entry[4]
            if name not in self.pages:
                self.say(where, f"names {name}, which is not a page of these docs")
            elif anchor is not None:
                self._heading(where, self.pages[name], anchor, f"{name}#{anchor}")
        if table is None or rest:
            self.say(where, "must be one table of plain texts: export const docTargets = { key: { page: 'Page', anchor: 'heading' } } as const")


def problems(plugin: Path) -> list[str]:
    return Lint(plugin, json.loads((plugin / "core-plugin.json").read_text(encoding="utf-8"))).run()


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0].startswith("-"):
        print("usage: docs_lint.py <plugin folder>", file=sys.stderr)
        return 2
    try:
        found = problems(Path(os.path.realpath(argv[0])))
    except (OSError, ValueError, KeyError) as e:
        print(f"docs_lint: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    print(f"docs: {len(found)} problem(s)" if found else "docs: ok")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
