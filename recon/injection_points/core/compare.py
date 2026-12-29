"""Are two replies the same page? The decision everything else in the engine rests on.

``learn`` finds what changes between identical requests; ``same`` compares two
replies after taking those regions and our own value out. Equality is exact on
purpose: one row more in a table is the whole signal, and a similarity ratio
hides it.
"""

from __future__ import annotations

import difflib
import html
import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote, quote_plus

_SEGMENT = re.compile(r"<[^>]*>|[^<]+")
MAX_SEGMENTS = 5000
#: Learned expressions slower than this on the page they were learned from are not
#: worth running on every reply: the page counts as unstable.
_MAX_CLEAN_SECONDS = 0.25
#: Aligning is quadratic. Past this many segment pairs (after the common head
#: and tail are cut) the page counts as unstable instead.
_MAX_ALIGN_WORK = 1_000_000
#: A page that changes in more places than this cannot be compared.
MAX_CUTS = 200
_MAX_JSON_LEAVES = 20000
#: Two capped bodies differ in length by what our value added to each.
_TRUNCATION_SLACK = 4096
CHANGED = "~"
OURS = "§"


@dataclass(frozen=True)
class Reply:
    """What the engine needs of one HTTP answer. Status 0: no answer came."""
    status: int
    body: str = ""
    location: str = ""
    content_type: str = ""
    blocked: bool = False
    truncated: bool = False


@dataclass(frozen=True)
class Page:
    """The identity of a reply: its status and what is left of its content."""
    status: int
    content: object = ""
    truncated: bool = False


def same(a: Page, b: Page) -> bool:
    if a.status != b.status or type(a.content) is not type(b.content):
        return False
    if a.content == b.content:
        return True
    if not (a.truncated and b.truncated and isinstance(a.content, str)):
        return False
    # Both cut by the size cap: our value's length moved the cut, not the page.
    shorter = min(len(a.content), len(b.content))
    if max(len(a.content), len(b.content)) - shorter > _TRUNCATION_SLACK or shorter <= _TRUNCATION_SLACK:
        return False
    return a.content[:shorter - 256] == b.content[:shorter - 256]


def segments(text: str) -> list:
    """Tags, and the text between them. An unclosed ``<`` near the end is text: letting
    the expression look for its ``>`` would cost one full scan per ``<``."""
    end = text.rfind(">") + 1
    out = _SEGMENT.findall(text[:end])
    if text[end:]:
        out.append(text[end:])
    return out


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def _leaves(node, path: str, out: list) -> None:
    if len(out) >= _MAX_JSON_LEAVES:
        return
    if isinstance(node, dict):
        if not node:
            out.append((path, "{}"))
        for key, value in node.items():
            _leaves(value, f"{path}.{key}", out)
    elif isinstance(node, list):
        if not node:
            out.append((path, "[]"))
        for value in node:
            _leaves(value, f"{path}[]", out)
    else:
        # json.dumps keeps 1, "1", true and null apart.
        out.append((path, node if isinstance(node, str) else json.dumps(node)))
        if not isinstance(node, str):
            out[-1] = (path, "=" + out[-1][1])


def parse_json(reply: Reply) -> Optional[list]:
    """``[(path, scalar)]`` in document order, or None when the body is not a JSON
    document. An array's index is not part of the path: a shorter list is a
    different page, a changing column in every row is one changing path."""
    text = reply.body.lstrip()
    if "json" not in reply.content_type.lower() and text[:1] not in ("{", "["):
        return None
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, (dict, list)):
        return None
    out: list = []
    try:
        _leaves(document, "", out)
    except RecursionError:
        return None
    return out


def _by_path(leaves: list) -> dict:
    out: dict = {}
    for path, value in leaves:
        out.setdefault(path, []).append(value)
    return out


# ---------------------------------------------------------------------------
# Our own value
# ---------------------------------------------------------------------------

_ENCODERS = (
    lambda v: v, quote, lambda v: quote(v, safe=""), quote_plus, html.escape,
    lambda v: json.dumps(v)[1:-1], lambda v: json.dumps(v, ensure_ascii=False)[1:-1],
    lambda v: v.replace("'", "\\'").replace('"', '\\"'),
)


def value_forms(value: str, token: str = OURS) -> list:
    """``[(form, replacement)]``: every way a page may repeat a value, longest first.
    Bodies are entity-decoded before this, so the escaped forms are the ones a page
    escapes twice. A token of ours stays as it is; any other is encoded like the form."""
    forms: dict = {}
    for encode in _ENCODERS:
        form = encode(value)
        if len(form) >= 3:
            forms.setdefault(form, token if token == OURS else encode(token))
    return sorted(forms.items(), key=lambda f: (-len(f[0]), f[0]))


def _swap(text: str, forms: list) -> str:
    for form, replacement in forms:
        if form in text:
            text = text.replace(form, replacement)
    return text


# ---------------------------------------------------------------------------
# Changing regions
# ---------------------------------------------------------------------------

@dataclass
class Learned:
    """What changes between identical requests."""
    cuts: list = field(default_factory=list)          # compiled expressions
    gaps: list = field(default_factory=list)          # (segments before, segments after, longest)
    json_paths: frozenset = frozenset()
    unstable: bool = False

    def clean(self, text: str) -> str:
        for before, after, longest in self.gaps:
            text = _close_gaps(text, before, after, longest)
        for cut in self.cuts:
            text = cut.sub(lambda m: m.group(1) + CHANGED, text)
        return text


def _cut_piece(column: tuple) -> tuple:
    """(head, rest, fixed characters) of one changing segment. The head stays on the page:
    it is what tells this place from another."""
    head = os.path.commonprefix(column)
    if not head.endswith(">"):
        head = head[:max(head.rfind(" "), head.rfind("="), head.rfind('"')) + 1]
    tail = os.path.commonprefix([c[len(head):][::-1] for c in column])[::-1]
    if tail[:1] not in ("<", ">", "'", '"', "/"):
        tail = ""
    # Bounded by what was seen: a page of one endless run of text would otherwise be
    # scanned to its end from every place the head occurs.
    room = max(256, 2 * max(len(c) for c in column))
    return re.escape(head), "[^<>]{0,%d}" % room + re.escape(tail), len(head) + len(tail)


def _column_cuts(rows: list) -> list:
    """Expressions for the columns that differ between equally long segment lists."""
    found: list = []        # (links in the chain, expression)
    run, depth = "", 0
    for i, column in enumerate(zip(*rows)):
        if len(set(column)) == 1:
            run, depth = "", 0
            continue
        kept, rest, fixed = _cut_piece(column)
        if i > 0 and len({row[i - 1] for row in rows}) == 1:
            run, depth = f"({re.escape(rows[0][i - 1])}{kept}){rest}", 0
        elif i == 0:
            run, depth = rf"\A({kept}){rest}", 0
        elif fixed < 4:
            # Almost nothing fixed inside and a changing neighbour: alone it would match
            # any text on any page, so it hangs on the neighbour's expression.
            run, depth = run + kept + rest, depth + 1
        else:
            run, depth = f"({kept}){rest}", 0
        if (depth, run) not in found:
            found.append((depth, run))
    # The longest chain first: its first link alone would eat the text the rest hangs on.
    return [pattern for _, pattern in sorted(found, key=lambda f: -f[0])]


def _trim(a: list, b: list) -> tuple:
    head = 0
    while head < min(len(a), len(b)) and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < min(len(a), len(b)) - head and a[-1 - tail] == b[-1 - tail]:
        tail += 1
    return head, tail


def _align(rows: list) -> Optional[tuple]:
    """(column patterns, gaps) for lists of unequal length, or None when too costly."""
    patterns: list = []
    gaps: list = []
    first = rows[0]
    for other in rows[1:]:
        head, tail = _trim(first, other)
        a, b = first[head:len(first) - tail], other[head:len(other) - tail]
        if len(a) * len(b) > _MAX_ALIGN_WORK:
            return None
        changes = [op for op in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
                   if op[0] != "equal"]
        moving = {seg for _, i1, i2, j1, j2 in changes for seg in a[i1:i2] + b[j1:j2]}
        for tag, i1, i2, j1, j2 in changes:
            if tag == "replace" and i2 - i1 == j2 - j1:
                before = [first[head + i1 - 1]] if head + i1 else []
                patterns += [p for p in _column_cuts([before + a[i1:i2], before + b[j1:j2]])
                             if p not in patterns]
                continue
            # A list that is longer or shorter each time: the gap is the whole list, not
            # the items these three pages happened to differ by.
            start, end = head + i1, head + i2
            while start > 0 and first[start - 1] in moving:
                start -= 1
            while end < len(first) and first[end] in moving:
                end += 1
            before, after = tuple(first[max(0, start - 2):start]), tuple(first[end:end + 2])
            if not before or not after:
                return None
            gaps.append((before, after, 2 * (end - start + abs((j2 - j1) - (i2 - i1))) + 8))
    return patterns, list(dict.fromkeys(gaps))


def _close_gaps(text: str, before: tuple, after: tuple, longest: int) -> str:
    """Drop whatever stands between two known neighbours, at most ``longest`` segments."""
    parts = segments(text)
    out: list = []
    i, n = 0, len(parts)
    while i < n:
        out.append(parts[i])
        i += 1
        if i < len(before) or tuple(parts[i - len(before):i]) != before:
            continue
        for j in range(i, min(n - len(after), i + longest) + 1):
            if tuple(parts[j:j + len(after)]) == after:
                out.append(CHANGED)
                i = j
                break
    return "".join(out)


def _json_changes(documents: list) -> frozenset:
    maps = [_by_path(d) for d in documents]
    paths = set().union(*maps)
    return frozenset(p for p in paths if len({tuple(m.get(p, ())) for m in maps}) > 1)


def learn(replies: list) -> Learned:
    """Compare replies to the same normal request and keep what differs."""
    if not replies:
        return Learned(unstable=True)
    documents = [parse_json(r) for r in replies]
    if all(d is not None for d in documents):
        learned = Learned(json_paths=_json_changes(documents))
    else:
        rows = [segments(html.unescape(r.body)) for r in replies]
        learned = Learned()
        if any(len(r) != len(rows[0]) for r in rows):
            if max(len(r) for r in rows) > MAX_SEGMENTS:
                return Learned(unstable=True)
            aligned = _align(rows)
            if aligned is None:
                return Learned(unstable=True)
            patterns, learned.gaps = aligned
        else:
            patterns = _column_cuts(rows)
        if len(patterns) + len(learned.gaps) > MAX_CUTS:
            return Learned(unstable=True)
        learned.cuts = [re.compile(p) for p in patterns]
    started = time.perf_counter()
    first = identify(replies[0], learned)
    slow = time.perf_counter() - started > _MAX_CLEAN_SECONDS
    learned.unstable = (slow or any(not same(first, identify(r, learned)) for r in replies[1:])
                        or _blind(replies[0], learned, first))
    return learned


def _blind(reply: Reply, learned: Learned, page: Page) -> bool:
    """Everything a person reads on the page changes, so nothing is left to compare: such
    a page would answer every question with "the same" and be reported as quiet."""
    if isinstance(page.content, tuple):
        return bool(learned.json_paths) and not page.content
    if not (learned.cuts or learned.gaps):
        return False
    return not re.search(r"[^\W\d_]{3}", "".join(s for s in segments(page.content) if s[0] != "<"))


def identify(reply: Reply, learned: Learned, value: Optional[str] = None, token: str = OURS) -> Page:
    """The page's identity with ``value`` (ours) replaced by ``token``.

    A reply of 500 and above has no content: error pages carry request ids and
    times, and the status alone is the signal.
    """
    if reply.status >= 500 or reply.status == 0:
        return Page(reply.status)
    forms = value_forms(value, token) if value else []
    leaves = parse_json(reply)
    if leaves is not None:
        kept = tuple((_swap(p, forms), _swap(v, forms))
                     for p, v in leaves if p not in learned.json_paths)
        return Page(reply.status, kept, reply.truncated)
    text = _swap(html.unescape(reply.body), forms)
    return Page(reply.status, learned.clean(text), reply.truncated)


def _without(text: str, tag: str) -> str:
    """Drop ``<tag ...>...</tag>`` blocks, each end searched once."""
    lower = text.lower()
    if len(lower) != len(text):
        return text
    out, at = [], 0
    while True:
        start = lower.find("<" + tag, at)
        end = lower.find("</" + tag, start) if start >= 0 else -1
        if end < 0:
            out.append(text[at:])
            return " ".join(out)
        out.append(text[at:start])
        close = lower.find(">", end)
        at = close + 1 if close >= 0 else len(text)


def visible_text(reply: Reply) -> str:
    """The text a person would read: no tags, scripts or styles; 5xx pages included."""
    text = _without(_without(reply.body, "script"), "style")
    text = "\n".join(html.unescape(s) for s in segments(text) if not s.startswith("<") or not s.endswith(">"))
    lines = (" ".join(line.split()) for line in text.split("\n"))
    return "\n".join(line for line in lines if line)
