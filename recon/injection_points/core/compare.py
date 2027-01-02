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
from bisect import bisect_left
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote, quote_plus

_SEGMENT = re.compile(r"<[^>]*>|[^<]+")
MAX_SEGMENTS = 5000
#: Cleaning slower than this on the page it was learned from is not worth doing on
#: every reply: the page counts as unstable.
_MAX_CLEAN_SECONDS = 0.25
#: A reply with more places to look at than this is not cleaned: it is not the page
#: the cuts were learned from, and a hostile one would cost seconds each time.
_MAX_CLEAN_WORK = 2_000_000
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
    lambda v: v.replace("'", "\\'").replace('"', '\\"'), str.upper, str.capitalize, str.title,
)


def value_forms(value: str, token: str = OURS) -> list:
    """``[(form, replacement)]``: every way a page may repeat a value, longest first.
    Bodies are entity-decoded before this, so the escaped forms are the ones a page
    escapes twice. A token of ours stays as it is; any other is encoded like the form."""
    value = value.encode("utf-8", "replace").decode()       # half a surrogate pair cannot be quoted
    forms: dict = {}
    for encode in _ENCODERS:
        form = encode(value)
        if len(form) >= 3:
            forms.setdefault(form, token if token == OURS else encode(token))
    return sorted(forms.items(), key=lambda f: (-len(f[0]), f[0]))


#: Shorter pieces of a value are ordinary words.
_SHORTEST_PIECE = 8


def without(text: str, values, token: str) -> str:
    """``text`` with every one of ``values`` replaced. An error message may cut the query
    it repeats, so the start or the end of a long value goes too."""
    for value in sorted({v for v in values if v}, key=lambda v: (-len(v), v)):
        forms = [form for form, _ in value_forms(value)]
        for form in forms:
            text = text.replace(form, token)
        for form in dict.fromkeys(form.lower() for form in forms):
            if len(form) > _SHORTEST_PIECE:
                text = _without_starts(text, form, token)
                text = _without_starts(text[::-1], form[::-1], token[::-1])[::-1]
        if not forms:
            text = re.sub(rf"(?<!\w){re.escape(value)}(?!\w)", lambda _: token, text)
    return text


def _without_starts(text: str, form: str, token: str) -> str:
    """``form`` in lower case. Every place where the text begins like it, however far."""
    low = text.lower()
    if len(low) != len(text):           # a letter that grows in lower case moves every place
        low = text
    out, done = [], 0
    at = low.find(form[:_SHORTEST_PIECE])
    while at >= 0:
        size = _SHORTEST_PIECE
        while size < len(form) and low[at + size:at + size + 1] == form[size]:
            size += 1
        out += [text[done:at], token]
        done = at + size
        at = low.find(form[:_SHORTEST_PIECE], done)
    return "".join(out) + text[done:]


def _swap(text: str, forms: list) -> str:
    for form, replacement in forms:
        if form in text:
            text = text.replace(form, replacement)
    return text


# ---------------------------------------------------------------------------
# Changing regions
# ---------------------------------------------------------------------------

TAG, TEXT = "tag", "text"


@dataclass(frozen=True)
class Cut:
    """One place that changes: consecutive whole segments, each with the fixed text at
    its two ends. Matched segment by segment, never searched for inside one: a reply
    built to repeat a fixed text thousands of times then costs one look each."""
    pieces: tuple                       # ((kind, head, tail, most characters between), ...)
    before: Optional[str] = None        # the segment in front, "" the page's start, None any


def _fits(part: str, piece: tuple) -> bool:
    kind, head, tail, room = piece
    return (kind == (TAG if part[0] == "<" else TEXT) and part.startswith(head)
            and part.endswith(tail) and 0 <= len(part) - len(head) - len(tail) <= room)


@dataclass
class Learned:
    """What changes between identical requests."""
    cuts: list = field(default_factory=list)
    gaps: list = field(default_factory=list)          # (segments before, segments after, longest)
    json_paths: frozenset = frozenset()
    unstable: bool = False
    _for_value: dict = field(default_factory=dict, repr=False, compare=False)

    def around(self, original: str) -> "Learned":
        """These places on a page that repeats our value where the normal one repeats
        ``original``: `3 results for shoes in 0.12 s` is learned with `shoes` in it."""
        if not original or not (self.cuts or self.gaps):
            return self
        if original not in self._for_value:
            def ours(text):
                return text.replace(original, OURS) if text else text
            cuts = [Cut(tuple((k, ours(h), ours(t), n) for k, h, t, n in c.pieces), ours(c.before))
                    for c in self.cuts]
            gaps = [(tuple(map(ours, b)), tuple(map(ours, a)), n) for b, a, n in self.gaps]
            self._for_value[original] = Learned(
                list(dict.fromkeys(self.cuts + cuts)), list(dict.fromkeys(self.gaps + gaps)), self.json_paths)
        return self._for_value[original]

    def plus(self, other: "Learned") -> "Learned":
        """Both sets of places, for pages that show one part or the other."""
        both = Learned(list(dict.fromkeys(self.cuts + other.cuts)), list(dict.fromkeys(self.gaps + other.gaps)),
                       self.json_paths | other.json_paths)
        both.cuts.sort(key=lambda c: -len(c.pieces))
        both.unstable = self.unstable or other.unstable or len(both.cuts) + len(both.gaps) > MAX_CUTS
        return both

    def clean(self, text: str) -> str:
        if not (self.cuts or self.gaps):
            return text
        parts = segments(text)
        if len(parts) * (len(self.cuts) + len(self.gaps)) > _MAX_CLEAN_WORK:
            return text
        for before, after, longest in self.gaps:
            parts = _close_gaps(parts, before, after, longest)
        return "".join(self._cut(parts) if self.cuts else parts)

    def _cut(self, parts: list) -> list:
        behind: dict = {}
        for cut in self.cuts:
            behind.setdefault(cut.before, []).append(cut)
        anywhere = behind.get(None, [])
        out: list = []
        i = 0
        while i < len(parts):
            for cut in behind.get(parts[i - 1] if i else "", []) + anywhere:
                size = len(cut.pieces)
                if i + size <= len(parts) and all(map(_fits, parts[i:i + size], cut.pieces)):
                    out.append(cut.pieces[0][1] + CHANGED)
                    i += size
                    break
            else:
                out.append(parts[i])
                i += 1
        return out


def _cut_piece(column: tuple) -> Optional[tuple]:
    """What stays the same at both ends of one changing segment, or None when the
    segments are not of one kind. The head stays on the page: it is what tells this
    place from another."""
    kinds = {c[0] == "<" for c in column}
    head = os.path.commonprefix(column)
    if not head.endswith(">"):
        head = head[:max(head.rfind(" "), head.rfind("="), head.rfind('"')) + 1]
    if len(kinds) > 1 or (True in kinds and not head):
        return None
    tail = os.path.commonprefix([c[len(head):][::-1] for c in column])[::-1]
    if tail[:1] not in ("<", ">", "'", '"', "/"):
        tail = ""
    room = max(256, 2 * max(len(c) for c in column))
    return TAG if True in kinds else TEXT, head, tail, room


def _column_cuts(rows: list) -> Optional[list]:
    """The columns that differ between equally long segment lists; None when one of
    them has nothing to recognise it by."""
    found: list = []
    before, pieces = None, ()
    for i, column in enumerate(zip(*rows)):
        if len(set(column)) == 1:
            pieces = ()
            continue
        piece = _cut_piece(column)
        if piece is None:
            return None
        if i == 0 or len({row[i - 1] for row in rows}) == 1:
            before, pieces = rows[0][i - 1] if i else "", (piece,)
        elif len(piece[1]) + len(piece[2]) < 4:
            # Almost nothing fixed inside and a changing neighbour: alone it would match
            # any text on any page, so it hangs on its neighbour.
            pieces = pieces + (piece,)
        else:
            before, pieces = None, (piece,)
        cut = Cut(pieces, before)
        if cut not in found:
            found.append(cut)
    # The longest chain first: its first link alone would eat what the rest hangs on.
    return sorted(found, key=lambda c: -len(c.pieces))


def _trim(a: list, b: list) -> tuple:
    head = 0
    while head < min(len(a), len(b)) and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < min(len(a), len(b)) - head and a[-1 - tail] == b[-1 - tail]:
        tail += 1
    return head, tail


def _align(rows: list) -> Optional[tuple]:
    """(cuts, gaps) for lists of unequal length, or None when it cannot be done."""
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
                cuts = _column_cuts([before + a[i1:i2], before + b[j1:j2]])
                if cuts is None:
                    return None
                patterns += [c for c in cuts if c not in patterns]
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


def _close_gaps(parts: list, before: tuple, after: tuple, longest: int) -> list:
    """Drop whatever stands between two known neighbours, at most ``longest`` segments."""
    n = len(parts)
    ends = [j for j in range(n - len(after) + 1)
            if parts[j] == after[0] and tuple(parts[j:j + len(after)]) == after]
    out: list = []
    i = 0
    while i < n:
        out.append(parts[i])
        i += 1
        if parts[i - 1] != before[-1] or tuple(parts[max(0, i - len(before)):i]) != before:
            continue
        at = bisect_left(ends, i)
        if at < len(ends) and ends[at] <= i + longest:
            out.append(CHANGED)
            i = ends[at]
    return out


def _json_changes(documents: list) -> frozenset:
    maps = [_by_path(d) for d in documents]
    paths = set().union(*maps)
    return frozenset(p for p in paths if len({tuple(m.get(p, ())) for m in maps}) > 1)


def learn(replies: list, values: tuple = ()) -> Learned:
    """Compare replies to the same request and keep what differs. ``values``: one value
    of ours per reply, which the pages may repeat."""
    if not replies:
        return Learned(unstable=True)
    values = values or (None,) * len(replies)
    documents = [parse_json(r) for r in replies]
    if all(d is not None for d in documents):
        learned = Learned(json_paths=_json_changes(documents))
    else:
        rows = [segments(_swap(html.unescape(r.body), value_forms(v) if v else []))
                for r, v in zip(replies, values)]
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
            if patterns is None:
                return Learned(unstable=True)
        if len(patterns) + len(learned.gaps) > MAX_CUTS:
            return Learned(unstable=True)
        learned.cuts = patterns
    started = time.perf_counter()
    first = identify(replies[0], learned, values[0])
    slow = time.perf_counter() - started > _MAX_CLEAN_SECONDS
    learned.unstable = (slow or any(not same(first, identify(r, learned, v)) for r, v in zip(replies[1:], values[1:]))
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


def identify(reply: Reply, learned: Learned, value: Optional[str] = None, token: str = OURS,
             original: str = "") -> Page:
    """The page's identity with ``value`` (ours) replaced by ``token``. ``original`` is
    what the normal page shows in its place.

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
    return Page(reply.status, learned.around(original).clean(text), reply.truncated)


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
