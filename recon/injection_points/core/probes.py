"""Every value the module can send, its test group and its safety tier.

Nothing outside this file builds a value. What may never be in one: a statement
separator, a comment, a statement keyword, a delay, a host other than the marker,
a template expression other than integer multiplication
(recon/tests/test_injection_point_probes.py walks ``every`` and checks).
"""

from __future__ import annotations

import string
from dataclasses import dataclass
from typing import Iterator, Union

#: Can match no more rows than the original value did.
NARROW = "narrow"
#: Could match MORE rows. In an UPDATE or DELETE that changes them all, so
#: safety.py keeps these out of a POST unless its route only reads.
WIDENING = "widening"

QUERY = "query"
LDAP = "ldap"
TEMPLATE = "template"
NOSQL = "nosql"
REDIRECT = "redirect"
AND, OR = "and", "or"
#: (and, or, equals) in a query language, and in a condition written in JavaScript.
WORDS, SCRIPT = ("and", "or", "="), ("&&", "||", "==")
#: A search box puts `%` around the value: `'41'='41%'` is false, `'41' like '41%'` is true.
PATTERN = ("and", "or", " like ")
GROUPS = (QUERY, LDAP, TEMPLATE, NOSQL, REDIRECT)

# Published by TInjA (Hackmanit, Apache-2.0); import_injection_point_lists.py checks them.
#: Broke every engine tried.
TEMPLATE_ERROR = "<%'${{/#{@}}%>{{"
#: The same without its quote, for a field that a quote alone breaks. Ours, not published:
#: exam/coverage checks it against the same engines.
TEMPLATE_ERROR_PLAIN = TEMPLATE_ERROR.replace("'", "")
#: Break nothing, but every engine changes at least one.
TEMPLATE_CHANGED = ('p ">[[${{1}}]]', "<%=1%>@*#{1}", "{##}/*{{.}}*/")
WRAPPERS = ("{{%s}}", "${%s}", "<%%=%s%%>", "{%s}", "#{%s}", "[[${%s}]]", "{{=%s}}", "@(%s)", "#set($x=%s)${x}")
#: Which wrapper to try first, by a word of the technology the site was seen to run.
_FIRST_WRAPPER = (
    ("ruby", "<%%=%s%%>"), ("rails", "<%%=%s%%>"), ("asp.net", "@(%s)"), ("razor", "@(%s)"),
    ("velocity", "#set($x=%s)${x}"), ("thymeleaf", "[[${%s}]]"), ("spring", "${%s}"), ("java", "${%s}"),
    ("smarty", "{%s}"), ("express", "<%%=%s%%>"),
)
QUOTES = ("'", '"')
WILDCARD, CONTROL, WILDCARD_ESCAPED = "*", "~", "\\2a"
#: What the entries of a directory often begin with, the likely ones first.
STARTS = "asmjced1234567890btrlpkgfhnw"
MARKER_SUFFIX = ".example"       # reserved, never resolves


@dataclass(frozen=True)
class Probe:
    """One value. ``added`` is the part that is ours, with ``<random>`` for its letters:
    what a finding may store."""
    value: Union[str, dict]
    group: str
    tier: str = NARROW
    added: str = ""


def rnd(rng, length: int = 5) -> str:
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(length))


def harmless(value: str, rng) -> Probe:
    return Probe(value + rnd(rng), "", added="<random>")


def crude(value: str, rng, groups) -> Probe:
    """The marks of every enabled group at once: a page nothing here changes is quiet."""
    marks = ("'\"" if QUERY in groups else "") + ("(\\*" if LDAP in groups else "") + (
        TEMPLATE_ERROR if TEMPLATE in groups else "")
    return Probe(value + rnd(rng) + marks, "", added="<random>" + marks)


def still_valid(value: str) -> Probe:
    """Does a field that refuses text also refuse a number followed by a condition?"""
    return Probe(f"{value} and 7=7", QUERY, added=" and 7=7")


def quote(value: str, rng, mark: str, times: int = 1) -> Probe:
    return Probe(value + rnd(rng) + mark * times, QUERY, added="<random>" + mark * times)


def questions(value: str, rng, mark: str, form: str, words: tuple = WORDS) -> tuple:
    """(true, false) of one form. AND narrows the original value; OR widens a value
    that matches nothing. ``words``: how the language that reads it writes both."""
    x, y = rng.sample(range(11, 99), 2)
    start = value if form == AND else value + rnd(rng)
    shown = "" if form == AND else "<random>"
    tier = NARROW if form == AND else WIDENING
    join, equals = words[0 if form == AND else 1], words[2]

    def one(right: int, word: str) -> Probe:
        return Probe(f"{start}{mark} {join} {mark}{x}{mark}{equals}{mark}{right}", _asked_in(words), tier,
                     f"{shown}{mark} {join} {mark}<{word}>{mark}{equals}{mark}<{word if right == x else 'other'}>")
    return one(x, "number"), one(y, "number")


def _asked_in(words: tuple) -> str:
    return NOSQL if words == SCRIPT else QUERY


def lookalike(value: str, rng, mark: str, words: tuple = WORDS) -> Probe:
    """Reads like the true question of the OR form and is false: a filter that looks for
    `41=41` answers both alike, a database does not."""
    x = rng.randint(11, 98)
    _, either, equals = words
    return Probe(f"{value}{rnd(rng)}{mark} {either} {mark}{x}{mark}{equals}{mark}{x}{rnd(rng, 2)}", _asked_in(words), WIDENING,
                 f"<random>{mark} {either} {mark}<number>{mark}{equals}{mark}<number><random>")


def only_script(value: str, rng, mark: str, form: str) -> Probe:
    """Always true in JavaScript, an error in the other languages that write `&&` and `==`."""
    x = rng.randint(11, 98)
    start, join = (value, SCRIPT[0]) if form == AND else (value + rnd(rng), SCRIPT[1])
    kind = f"{mark}string" if mark else '"number"'
    return Probe(f"{start}{mark} {join} typeof {mark}{x}{mark}=={kind}", NOSQL, NARROW if form == AND else WIDENING,
                 f"{'' if form == AND else '<random>'}{mark} {join} typeof {mark}<number>{mark}=={kind}")


def parenthesis(value: str, rng, escaped: bool = False) -> Probe:
    mark = "\\28" if escaped else "("
    return Probe(value + rnd(rng) + mark, LDAP, added="<random>" + mark)


def bracket(value: str, rng) -> Probe:
    """Means nothing to a directory. A regular expression breaks on it as on `(`."""
    return Probe(value + rnd(rng) + "[", LDAP, added="<random>[")


def wildcard(mark: str) -> Probe:
    """`*`, its escaped spelling, the control symbol, or nothing: together they are one
    test that may match every entry."""
    return Probe(mark, LDAP, WIDENING, mark)


def starts_with(letter: str, escaped: bool = False) -> Probe:
    """Everything that begins with this letter; ``escaped``: the letter as only a directory
    filter spells it."""
    return wildcard((_spelled(letter) if escaped else letter) + WILDCARD)


def same_value(value: str) -> Probe:
    """The original value, its first letter spelled as only a directory filter reads it."""
    return Probe(_spelled(value[0]) + value[1:], LDAP, added="<value>")


def _spelled(letter: str) -> str:
    return "\\%02x" % ord(letter)


def template_error(value: str, quote: bool = True) -> Probe:
    marks = TEMPLATE_ERROR if quote else TEMPLATE_ERROR_PLAIN
    return Probe(value + marks, TEMPLATE, added=marks)


def template_changed(value: str) -> list:
    return [Probe(value + mark, TEMPLATE, added=mark) for mark in TEMPLATE_CHANGED]


def arithmetic(value: str, rng, wrapper: str, x: int, y: int) -> Probe:
    """Letters stand between the value and the wrapper: `5#{...}` would read as a value and
    a comment to MySQL, `5abcde#{...}` reads as nothing."""
    return Probe(value + rnd(rng) + wrapper % f"{x}*{y}", TEMPLATE,
                 added="<random>" + wrapper % "<number>*<number>")


def wrappers_for(technologies) -> list:
    """All of them, those of the site's own stack first."""
    known = " ".join(str(t) for t in technologies or ()).lower()
    first = [w for word, w in _FIRST_WRAPPER if word in known]
    return list(dict.fromkeys(first + list(WRAPPERS)))


def operator(name: str, rng) -> Probe:
    return Probe({name: rnd(rng)}, NOSQL, WIDENING, '{"%s": "<random>"}' % name)


def redirects(rng) -> list:
    """(probe, marker host) of both spellings of an address elsewhere."""
    out = []
    for form in ("https://%s/", "//%s/"):
        host = rnd(rng, 10) + MARKER_SUFFIX
        out.append((Probe(form % host, REDIRECT, added=form % ("<random>" + MARKER_SUFFIX)), host))
    return out


def every(value: str, rng) -> Iterator[Probe]:
    """One of each value the module can send for a field that holds ``value``."""
    yield harmless(value, rng)
    yield crude(value, rng, GROUPS)
    for group in GROUPS:
        yield crude(value, rng, (group,))
    yield still_valid(value)
    for mark in QUOTES:
        yield quote(value, rng, mark)
        yield quote(value, rng, mark, 2)
    for words in (WORDS, SCRIPT):
        for mark in QUOTES + ("",):
            for form in (AND, OR):
                yield from questions(value, rng, mark, form, words)
        for mark in QUOTES + ("",):
            yield lookalike(value, rng, mark, words)
    for form in (AND, OR):
        yield from questions(value, rng, QUOTES[0], form, PATTERN)
    yield lookalike(value, rng, QUOTES[0], PATTERN)
    for mark in QUOTES + ("",):
        for form in (AND, OR):
            yield only_script(value, rng, mark, form)
    yield parenthesis(value, rng)
    yield parenthesis(value, rng, escaped=True)
    yield bracket(value, rng)
    for mark in (WILDCARD, CONTROL, WILDCARD_ESCAPED, ""):
        yield wildcard(mark)
    yield starts_with(CONTROL)
    for letter in STARTS:
        yield starts_with(letter)
        yield starts_with(letter, escaped=True)
    if value and value[0].isascii():
        yield same_value(value)
    yield template_error(value)
    yield template_error(value, quote=False)
    yield from template_changed(value)
    for wrapper in WRAPPERS:
        yield arithmetic(value, rng, wrapper, rng.randint(1000, 9999), rng.randint(11, 99))
    for name in ("$ne", "$eq"):
        yield operator(name, rng)
    for probe, _host in redirects(rng):
        yield probe
