"""Does a field reach an interpreter? The decision procedure for one field.

It has no network and no settings: ``send`` puts a value in a slot and returns the
reply, so a scan, the exam and the unit tests run the same code.

A reply proves something only when the same question gets the same answer again. A
refusal (403, 406, 429) and a lost answer never prove anything: a firewall that
stops a quote looks exactly like a quote that breaks a query.
"""

from __future__ import annotations

import html
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import unquote, urlsplit

from . import probes
from .compare import Learned, Page, Reply, identify, learn, same, segments, value_forms, visible_text, without
from .messages import name as name_messages
from .probes import AND, LDAP, NARROW, NOSQL, OR, QUERY, REDIRECT, TEMPLATE, WIDENING, Probe

BLOCKED = frozenset({403, 406, 429})
MISSING = frozenset({404, 410})
#: After this many refusals on one slot a refusal is believed at once.
MAX_BLOCKED_REASKS = 3
#: This many lost answers in a row and the site is not there any more.
MAX_LOST = 2
ROUNDS = 3
#: The normal request is asked this often again before the first conclusion that rests on
#: a comparison, and the harmless one when two of its pages differ: a block that shows on
#: some loads only is often missed by the first three.
SETTLE = 5
#: After this many new things learned from one slot's harmless page it counts as unstable.
MAX_RELEARN = 2
MAX_BREAK_TEXT = 4096

CONFIDENCE = {"evaluated": 0.9, "redirected": 0.9, "error_page": 0.9, "error_message": 0.7,
              "boolean": 0.7, "operator": 0.7, "pair": 0.6, "wildcard": 0.6}
_COMPARED = frozenset({"boolean", "operator", "pair", "wildcard"})
_ONE_LOWER = {0.7: 0.6, 0.6: 0.5}
#: Family of a message -> (family of the lead, its class).
_CLASS = {"sql": (QUERY, "sql_injection"), "xpath": (QUERY, "xpath_injection"),
          "ldap": (LDAP, "ldap_injection"), "template": (TEMPLATE, "template_injection")}
ERROR = "error"


class SlotEnded(Exception):
    """Raised by ``send`` when no more requests may go out: ``budget``, ``stopped`` or
    ``unreachable``. What was found before it stays."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _Relearned(Exception):
    """The normal page turned out to change more than the first replies showed: what this
    slot was compared with is void."""


@dataclass(frozen=True)
class Slot:
    """One place to put a value: a field's value, or (``where="name"``) its name."""
    field: str
    value: str = ""
    where: str = "value"
    numeric: bool = False
    redirect: bool = False
    #: Where the caller finds the field; one name can stand in the URL and in the body.
    position: str = ""


@dataclass(frozen=True)
class Allow:
    groups: frozenset = frozenset(probes.GROUPS)
    tiers: frozenset = frozenset({NARROW})


@dataclass(frozen=True)
class Limits:
    per_field: int = 120        # value and name together


@dataclass(frozen=True)
class Lead:
    family: str                 # query, ldap, template, nosql, redirect, error
    injection_class: str
    proof: str
    payload: str                # the part that is ours, `<random>` for its letters
    engine: str = ""
    confidence: float = 0.0
    evidence: str = ""          # what the page said, `<value>` for our value; not masked


@dataclass(frozen=True)
class Break:
    """The page broke and nothing explains it. ``text`` stays in memory."""
    trigger: str                # quote, parenthesis, template
    text: str
    status: int
    normal_status: int
    content_type: str = ""


@dataclass
class Verdict:
    slot: Slot
    leads: list = field(default_factory=list)
    breaks: list = field(default_factory=list)
    blocked: int = 0
    lost: int = 0               # requests no answer came to
    requests: int = 0
    ended: str = ""             # why it was not tested to the end
    note: str = ""              # why a quiet one is quiet


@dataclass
class Baseline:
    replies: list
    learned: Learned
    page: Page
    ended: str = ""             # the endpoint cannot be tested at all, and why

    @property
    def unstable(self) -> bool:
        return self.learned.unstable

    @property
    def status(self) -> int:
        return self.replies[0].status if self.replies else 0


@dataclass(frozen=True)
class _Shot:
    probe: Probe
    reply: Reply
    page: Page                  # our value replaced by the sign for "ours"
    text: str                   # our value as the page would show it

    @property
    def usable(self) -> bool:
        return self.reply.status != 0 and not _refused(self.reply)


def may_redirect(slot: Slot) -> bool:
    """Asked for a redirect before the page is seen: named like one, or holding an address."""
    return slot.where == "value" and (slot.redirect or bool(re.match(r"(?i)(?:https?:)?//", slot.value)))


def _refused(reply: Reply) -> bool:
    return reply.blocked or reply.status in BLOCKED


def outcome(verdicts: list) -> tuple:
    """(injection_result, injection_reason) of a field from its slots."""
    if any(v.leads for v in verdicts):
        return "reacted", ""
    if any(v.breaks for v in verdicts):
        return "reacted", "unexplained_break"
    if any(v.blocked for v in verdicts):
        return "blocked", ""
    ended = [v.ended for v in verdicts if v.ended]
    if ended:
        return "skipped", ended[0]
    return "quiet", next((v.note for v in verdicts if v.note), "")


class FieldTester:
    """One endpoint: ``learn`` once, then ``test`` each slot, in one thread.

    ``send(slot, value)`` returns a Reply; ``slot`` is None for the normal request.
    ``error_page(reply)`` names the framework whose error page a reply is, or "".
    """

    def __init__(self, send: Callable, messages, *, allow: Allow, limits: Limits = Limits(), rng,
                 technologies=(), error_page: Optional[Callable] = None, hidden=()):
        """``hidden``: values of hidden form fields. They never leave the tester."""
        self._send = send
        self._hidden = tuple(hidden)
        self._messages = messages
        self._allow = allow
        self._limits = limits
        self._rng = rng
        self._technologies = technologies
        self._error_page = error_page
        self._spent: dict = {}
        self._lost = 0
        self._settled = False
        self._known: Optional[tuple] = None     # (segments, messages) of the normal replies
        self.baseline: Optional[Baseline] = None
        self._verdict: Optional[Verdict] = None

    # -- the page as it is ------------------------------------------------------

    def learn(self, archived: bool = False) -> Baseline:
        """Three normal requests, five when they disagree. ``archived``: the page is known from history only, and
        two answers that it is gone settle it."""
        try:
            replies = [self._once(None, "") if archived else self._normal()]
            if archived and replies[0].status in MISSING | {0}:
                replies = [self._once(None, "")]
                if replies[0].status in MISSING | {0}:
                    return self._no_baseline("gone", replies)
            while len(replies) < 3:
                if replies[-1].status == 0:
                    return self._no_baseline("unreachable", replies)
                replies.append(self._normal())
            learned = learn(replies)
            if learned.unstable:
                # One accident among three spoils the comparison: two more, and the odd
                # statuses are left out.
                replies += [self._normal(), self._normal()]
                usual = Counter(r.status for r in replies).most_common(1)[0][0]
                replies = [r for r in replies if r.status == usual]
                learned = learn(replies) if len(replies) >= 3 else learned
        except SlotEnded as stop:
            return self._no_baseline(stop.reason, [])
        ended = "blocked" if any(_refused(r) for r in replies) else ""
        self._remember(replies, learned, ended)
        return self.baseline

    def _remember(self, replies: list, learned: Learned, ended: str = "") -> None:
        self.baseline = Baseline(replies, learned, identify(replies[0], learned), ended)
        self._known = None

    def _settle(self) -> None:
        """Before a comparison may prove anything, once per endpoint: is the normal page
        still the one that was learned?"""
        if self._settled:
            return
        self._settled = True
        more = [r for r in (self._normal() for _ in range(SETTLE)) if r.status == self.baseline.status]
        if any(not same(identify(r, self.baseline.learned), self.baseline.page) for r in more):
            replies = self.baseline.replies + more
            self._remember(replies, learn(replies))
            raise _Relearned

    def _relearn_slot(self) -> None:
        """A page of this slot did not repeat itself. When the harmless one does not either,
        its changing places are learned as well: a page of no match has neighbours of its
        own around the block that comes and goes."""
        shots = [self._ask(probes.harmless(self._verdict.slot.value, self._rng)) for _ in range(SETTLE)]
        if all(self._like_harmless(s) for s in shots if s.usable):
            return
        self._relearned += 1
        shots = [s for s in [self._harmless] + shots if s.reply.status == self._harmless.reply.status]
        learned = self.baseline.learned.plus(learn([s.reply for s in shots], tuple(s.text for s in shots)))
        if learned.unstable or self._relearned > MAX_RELEARN:
            self._comparable = False
        else:
            self._remember(self.baseline.replies, learned)
        raise _Relearned

    def _normal(self) -> Reply:
        return self._majority(None, "", settled=False)

    def _no_baseline(self, reason: str, replies: list) -> Baseline:
        self.baseline = Baseline(replies, Learned(unstable=True), Page(0), reason)
        return self.baseline

    # -- one slot ---------------------------------------------------------------

    def test(self, slot: Slot) -> Verdict:
        if self.baseline is None:
            self.learn()
        verdict = self._verdict = Verdict(slot)
        if self.baseline.ended:
            if self.baseline.ended == "blocked":
                verdict.blocked = 1
            else:
                verdict.ended = self.baseline.ended
            return verdict
        self._relearned, self._comparable = 0, True
        try:
            while True:
                try:
                    self._run(slot)
                    break
                except _Relearned:      # at most once for the endpoint, then MAX_RELEARN + 1 times
                    verdict.leads = [l for l in verdict.leads if l.family == ERROR]
                    verdict.breaks = []
        except SlotEnded as stop:
            verdict.ended = stop.reason
        if not verdict.ended and self.baseline.status >= 400:
            # The page refuses its own normal request: no reaction says nothing.
            verdict.ended = "rejected"
        elif not verdict.ended and verdict.lost:
            verdict.ended = "unreachable"
        return verdict

    def _run(self, slot: Slot) -> None:
        self._shaky = False
        if self.baseline.unstable or not self._comparable:
            self._without_comparison(slot)
            return
        self._steps(slot)
        if self._shaky and not self._verdict.leads and not self._verdict.breaks:
            # Two harmless values never gave one page: nothing could be compared.
            raise SlotEnded("unstable")

    def _steps(self, slot: Slot) -> None:
        v, rng = slot.value, self._rng
        self._asked: set = set()
        self._harmless = harmless = self._ask(probes.harmless(v, rng))
        crude = self._ask(probes.crude(v, rng, self._allow.groups))
        if not harmless.usable:
            return              # blocked or lost, and nothing to compare with
        # Compared with our value put back to the original: a page that only repeats
        # the value is the normal page.
        ignores_text = self._as_normal(harmless)
        operator, widened = None, False
        if ignores_text and self._as_normal(crude):
            # A search whose value matches nothing, and that hides its errors, looks the
            # same: only a value that matches more shows the difference.
            if self._can(NOSQL, WIDENING) and slot.where == "value":
                operator = self._ask(probes.operator("$ne", rng))
            if self._can(QUERY, WIDENING) and slot.where == "value":
                widened = not self._as_normal(
                    self._ask(probes.questions(v, rng, probes.QUOTES[0], OR, probes.PATTERN)[0]))
            if not widened and (operator is None or self._as_normal(operator)):
                self._redirect(slot)
                return
        if slot.where == "value" and self._validated(slot, harmless, crude):
            self._verdict.note = "validated"
            return
        if QUERY in self._allow.groups:
            reactions = self._quotes(v)
            if not self._has(QUERY):
                if reactions or widened or not ignores_text:
                    self._booleans(v)
                if not self._has(QUERY) and not self._script(v, [mark for mark, *_ in reactions]):
                    self._explain_quotes(v, reactions)
        if LDAP in self._allow.groups:
            self._ldap(v)
        if TEMPLATE in self._allow.groups:
            self._templates(v)
        if slot.where == "value" and self._can(NOSQL, WIDENING) and not self._has(NOSQL):
            self._operators(operator)
        self._redirect(slot)

    def _without_comparison(self, slot: Slot) -> None:
        """The page differs from itself. Only what needs no comparison is left: a known
        message, arithmetic, and where a redirect points."""
        v, rng = slot.value, self._rng
        self._harmless = self._ask(probes.harmless(v, rng))
        if QUERY in self._allow.groups:
            for mark in probes.QUOTES:
                if self._message_twice("quote", lambda: probes.quote(v, rng, mark)):
                    break
        if LDAP in self._allow.groups and not self._has(LDAP):
            self._message_twice("parenthesis", lambda: probes.parenthesis(v, rng))
        if TEMPLATE in self._allow.groups:
            if not self._arithmetic(v):
                self._message_twice("template", lambda: probes.template_error(v))
        self._redirect(slot)
        if not self._verdict.leads and not self._verdict.breaks:
            raise SlotEnded("unstable")

    def _message_twice(self, trigger: str, build: Callable) -> bool:
        first = self._ask(build())
        return bool(self._messages_of(first)) and self._message_lead(trigger, build, first, self._ask(build()))

    # -- the steps --------------------------------------------------------------

    def _validated(self, slot: Slot, harmless: _Shot, crude: _Shot) -> bool:
        """A field that refuses anything but a number. A 404 is no refusal: a query that
        failed quietly answers "not found" as well."""
        def refused(shot):
            return 400 <= shot.reply.status < 500 and shot.reply.status not in MISSING and shot.usable
        if not (slot.numeric and refused(harmless) and same(crude.page, harmless.page)):
            return False
        # Only a database could have refused the letters for another reason.
        return QUERY not in self._allow.groups or same(self._ask(probes.still_valid(slot.value)).page, harmless.page)

    def _quotes(self, v: str) -> list:
        """[(mark, first reaction, second, the doubled mark's page)] of the quotes that
        changed the page twice. A known message ends the search, and so does a true/false
        pair in this quote: it is the better proof, and the reaction needs no other."""
        rng, reactions = self._rng, []
        for mark in probes.QUOTES:
            def quote():
                return probes.quote(v, rng, mark)
            broken = self._ask(quote())
            if not broken.usable or self._like_harmless(broken):
                continue
            if not self._messages_of(broken) and self._booleans(v, [(mark, probes.WORDS)]):
                return []
            escaped, again = self._ask(probes.quote(v, rng, mark, 2)), self._ask(quote())
            # The message is its own evidence, on a page that repeats the value in a form
            # we do not know as well: there no two pages are ever equal.
            if self._message_lead("quote", quote, broken, again):
                return []
            if self._still_harmless(v) and again.usable and same(broken.page, again.page):
                self._settle()
                reactions.append((mark, broken, again, escaped))
        return reactions

    def _explain_quotes(self, v: str, reactions: list) -> None:
        """No true/false pair explains them: a pair of quotes, or an unexplained break."""
        rng = self._rng
        for mark, broken, again, escaped in reactions:
            def quote(times=1):
                return probes.quote(v, rng, mark, times)
            if self._like_harmless(escaped) and self._holds(broken, quote, lambda: quote(2)):
                self._verdict.breaks = [b for b in self._verdict.breaks if b.trigger != "quote"]
                self._lead(QUERY, "query_injection", "pair", broken, again)
                return
            if self._again(broken, quote):
                self._break("quote", broken)

    def _booleans(self, v: str, kinds: Optional[list] = None) -> bool:
        """``kinds``: (quote, words) to ask with; all that were not asked yet unless given."""
        if kinds is None:
            kinds = [(mark, probes.WORDS) for mark in probes.QUOTES + ("",)]
            if self._verdict.slot.where == "value":
                kinds.append((probes.QUOTES[0], probes.PATTERN))     # nobody searches for a field's name
        for kind in kinds:
            if kind in self._asked:
                continue
            self._asked.add(kind)
            mark, words = kind
            for form in (AND, OR):
                if form == OR and not self._widen():
                    continue
                shot = self._opposite_answers(v, mark, form, words)
                if shot is not None:
                    self._lead(QUERY, "query_injection", "boolean", *shot)
                    return True
        return False

    def _script(self, v: str, marks: list) -> bool:
        """A quote broke the page and no question of a query language explains it: the same
        questions as a condition in JavaScript, which is how MongoDB's `$where` reads them.
        Without a quote only where plain text breaks the page: it would be a name there."""
        if NOSQL not in self._allow.groups:
            return False
        if self._harmless.reply.status != self.baseline.status:
            marks = marks + [""]
        for mark in marks:
            for form in (AND, OR):
                if form == OR and not self._widen():
                    continue
                shot = self._opposite_answers(v, mark, form, probes.SCRIPT)
                if shot is None:
                    continue
                named = self._ask(probes.only_script(v, self._rng, mark, form))
                if named.usable and same(named.page, shot[0].page):
                    self._lead(NOSQL, "nosql_injection", "boolean", *shot, engine="javascript")
                else:
                    self._lead(QUERY, "query_injection", "boolean", *shot)
                return True
        return False

    def _opposite_answers(self, v: str, mark: str, form: str, words: tuple = probes.WORDS) -> Optional[tuple]:
        """The true question always gets one page, the false one always another. Every second
        round asks them the other way round: a page with a block on every second load
        would answer a fixed order as a database does."""
        first = None
        for asked in range(ROUNDS + 2):
            true, false = probes.questions(v, self._rng, mark, form, words)
            if asked % 2:
                no, yes = self._ask(false), self._ask(true)
            else:
                yes = self._ask(true)
                if first is None and not self._could_be_true(form, yes):
                    return None
                no = self._ask(false)
            answered = yes.usable and no.usable and yes.reply.status < 500 and not same(yes.page, no.page)
            if first is None:
                if not answered:
                    return None
                first = (yes, no)
            elif not (answered and same(yes.page, first[0].page) and same(no.page, first[1].page)):
                # Spoiled, not answered: this question may be asked once more.
                self._asked.discard((mark, words))
                self._relearn_slot()
                return None
            if asked == ROUNDS - 1 and form == OR and not self._answers_a_question(v, mark, *first, words):
                return None
        self._doubt()
        return first

    def _could_be_true(self, form: str, yes: _Shot) -> bool:
        """The narrowing question, when true, gives the normal page. The widening one gives
        a page of the same kind that is not the page of no match. Any other answer settles
        it, and the false question need not be asked."""
        if form == AND:
            return yes.usable and same(self._put_back(yes), self.baseline.page)
        return yes.usable and yes.reply.status == self.baseline.status and not self._like_harmless(yes)

    def _answers_a_question(self, v: str, mark: str, yes: _Shot, no: _Shot, words: tuple) -> bool:
        """A filter for `41=41` writes a page of its own: it does so for a look-alike too."""
        if not self._like_harmless(no):
            return False
        control = self._ask(probes.lookalike(v, self._rng, mark, words))
        return control.usable and not same(control.page, yes.page)

    def _holds(self, signal: _Shot, build: Callable, opposite: Optional[Callable] = None) -> bool:
        """The reaction and its counterpart (a harmless value unless given), asked again
        until chance is no explanation."""
        self._relearn_slot()
        opposite = opposite or (lambda: probes.harmless(self._verdict.slot.value, self._rng))
        for _ in range(ROUNDS):
            again = self._ask(build())
            if not (again.usable and same(again.page, signal.page) and self._like_harmless(self._ask(opposite()))):
                self._relearn_slot()
                return False
        return True

    def _again(self, signal: _Shot, build: Callable) -> bool:
        """Twice more, a harmless value after each. Enough for a break nobody explains: it is
        no lead, only a place to look at."""
        for _ in range(ROUNDS - 1):
            shot = self._ask(build())
            if not (shot.usable and same(shot.page, signal.page) and self._like_harmless(
                    self._ask(probes.harmless(self._verdict.slot.value, self._rng)))):
                self._doubt()
                return False
        self._doubt()
        return True

    def _doubt(self) -> None:
        """On a page that was seen to change by itself, chance is asked about once more
        before anything is written down."""
        learned = self.baseline.learned
        if self._relearned or learned.cuts or learned.gaps or learned.json_paths:
            self._settle()
            self._relearn_slot()

    def _ldap(self, v: str) -> None:
        rng = self._rng

        def parenthesis(escaped=False):
            return probes.parenthesis(v, rng, escaped)
        broken = self._ask(parenthesis())
        if broken.usable and not self._like_harmless(broken):
            again = self._ask(parenthesis())
            if self._message_lead("parenthesis", parenthesis, broken, again):
                return
            if again.usable and same(broken.page, again.page) and self._still_harmless(v):
                self._settle()
                if (not same(self._ask(probes.bracket(v, rng)).page, broken.page)
                        and self._like_harmless(self._ask(parenthesis(True)))
                        and self._holds(broken, parenthesis, lambda: parenthesis(True))):
                    self._lead(LDAP, "ldap_injection", "pair", broken, again)
                    return
                if self._again(broken, parenthesis):
                    self._break("parenthesis", broken)
        if self._widen():
            self._wildcard()

    def _wildcard(self) -> None:
        def ask(mark):
            return self._ask(probes.wildcard(mark))

        def bare(shot):
            content = shot.page.content

            def clean(text):
                # `a*` is too short for the page's identity to find it repeated.
                return _MARKS.sub("", text.replace(shot.text, "") if len(shot.text) == 2 else text)
            if isinstance(content, tuple):
                return shot.page.status, tuple((p, clean(v)) for p, v in content)
            return shot.page.status, clean(content)
        # The control symbol goes first, always. A page that stores what it is sent (a file
        # name) would otherwise know `*` and not `~`, and another page would report that.
        ask(probes.CONTROL)
        star = ask(probes.WILDCARD)
        if not star.usable or star.reply.location or bare(star) == bare(self._harmless):
            return
        control, escaped = ask(probes.CONTROL), ask(probes.WILDCARD_ESCAPED)
        star2, control2, empty = ask(probes.WILDCARD), ask(probes.CONTROL), ask("")
        if not all(s.usable for s in (control, escaped, star2, control2, empty)):
            return
        if not (bare(star) == bare(star2) and bare(control) == bare(control2) == bare(escaped)
                and bare(star) not in (bare(control), bare(empty))):
            return
        self._settle()
        for _ in range(ROUNDS):
            if (bare(ask(probes.WILDCARD)), bare(ask(probes.CONTROL))) != (bare(star), bare(control)):
                return
        if self._reads_directory_spelling(bare, control):
            self._lead(LDAP, "ldap_injection", "wildcard", star, star2)

    def _reads_directory_spelling(self, bare: Callable, nothing: _Shot) -> bool:
        """A field where people are meant to type patterns answers `*` like a directory does.
        Only a directory filter reads `\\61` as `a`: the original value in that spelling gives
        the normal page, or a start that finds something finds the same."""
        value = self._verdict.slot.value
        if value[:1].isascii() and value[:1].isalnum() and not self._as_normal(self._harmless):
            if all(self._as_normal(self._ask(probes.same_value(value))) for _ in range(2)):
                return True
        if bare(self._ask(probes.starts_with(probes.CONTROL))) != bare(nothing):
            return False        # a regular expression: `~*` is "any number of them", none included
        for letter in probes.STARTS:
            found = self._ask(probes.starts_with(letter))
            if found.usable and bare(found) != bare(nothing):
                return all(bare(self._ask(probes.starts_with(letter, escaped=True))) == bare(found) for _ in range(2))
        return False

    def _templates(self, v: str) -> None:
        # Where a quote alone does something, the published value would only show that again.
        explained = self._quote_explains()

        def error():
            return probes.template_error(v, quote=not explained)
        broken = self._ask(error())
        if explained:
            reacted = broken.usable and not self._like_harmless(broken)
        else:
            reacted = broken.reply.status >= 500 and self._harmless.reply.status < 500
        changed = broken
        if not reacted and self._shown(self._harmless):
            for probe in probes.template_changed(v):
                shot = self._ask(probe)
                if shot.usable and not self._shown(shot):
                    reacted, changed = True, shot
                    break
        if not reacted or self._arithmetic(v):
            return
        if self._messages_of(broken) and self._message_lead(
                "template", error, broken, self._ask(error()), only=TEMPLATE):
            return
        if explained:
            return
        again = self._ask(changed.probe)
        if again.usable and again.reply.status == changed.reply.status and self._shown(again) == self._shown(changed):
            self._break("template", changed)

    def _quote_explains(self) -> bool:
        """What a quote alone did explains what a value with a quote in it does."""
        return self._has(QUERY) or self._has(NOSQL) or any(b.trigger == "quote" for b in self._verdict.breaks)

    def _arithmetic(self, v: str) -> bool:
        seen = [html.unescape(r.body) for r in self.baseline.replies + [self._harmless.reply]]
        for wrapper in probes.wrappers_for(self._technologies):
            x, y = self._rng.randint(1000, 9998), self._rng.randint(11, 99)
            first = None
            for left in (x, x + 1):
                shot = self._ask(probes.arithmetic(v, self._rng, wrapper, left, y))
                product = _number(left * y)
                if not shot.usable or not product.search(html.unescape(shot.reply.body)) or any(
                        product.search(body) for body in seen):
                    break
                if first is not None:
                    self._lead(TEMPLATE, "template_injection", "evaluated", first)
                    return True
                first = shot
        return False

    def _operators(self, first: Optional[_Shot]) -> None:
        rng = self._rng
        first = first or self._ask(probes.operator("$ne", rng))
        if first.reply.status != 200 or not first.usable or self._like_harmless(first) or "$ne" in first.reply.body:
            return
        equal, unequal = self._ask(probes.operator("$eq", rng)), self._ask(probes.operator("$ne", rng))
        if unequal.usable and same(first.page, unequal.page) and self._like_harmless(equal):
            self._settle()
            if self._holds(first, lambda: probes.operator("$ne", rng), lambda: probes.operator("$eq", rng)):
                self._lead(NOSQL, "nosql_injection", "operator", first, unequal)

    def _redirect(self, slot: Slot) -> None:
        if REDIRECT not in self._allow.groups:
            return
        if not (may_redirect(slot) or self._goes_where_the_field_says(slot)):
            return
        for form in range(2):
            first = None
            for _ in range(2):
                probe, host = probes.redirects(self._rng)[form]
                shot = self._ask(probe)
                if not (300 <= shot.reply.status < 400 and _host(shot.reply.location) == host):
                    break
                if first is not None:
                    self._lead(REDIRECT, "open_redirect", "redirected", first)
                    return
                first = shot

    def _goes_where_the_field_says(self, slot: Slot) -> bool:
        """The page's own redirect repeats the value of this field, whatever its name is."""
        normal = self.baseline.replies[0]
        # A number in the address of the next page names a record. What the field holds decides:
        # crawlers type a field `page` as a number whatever stands in it.
        return (slot.where == "value" and not _NUMERIC.fullmatch(slot.value) and len(slot.value) > 1
                and 300 <= normal.status < 400 and slot.value in unquote(normal.location))

    # -- asking -----------------------------------------------------------------

    def _ask(self, probe: Probe) -> _Shot:
        slot, verdict = self._verdict.slot, self._verdict
        if probe.tier not in self._allow.tiers:
            raise AssertionError("a value above the allowed tier")       # a bug, never a skip
        reply = self._majority(slot, probe.value, settled=verdict.blocked >= MAX_BLOCKED_REASKS)
        if _refused(reply):
            verdict.blocked += 1
        verdict.lost += reply.status == 0
        self._lost = self._lost + 1 if reply.status == 0 else 0
        if self._lost >= MAX_LOST:
            raise SlotEnded("unreachable")
        text = probe.value if isinstance(probe.value, str) else next(iter(probe.value.values()))
        shot = _Shot(probe, reply, identify(reply, self.baseline.learned, text, original=slot.value), text)
        self._note_error_page(shot)
        return shot

    def _majority(self, slot: Optional[Slot], value, settled: bool) -> Reply:
        """One request, or up to three when the status could be an accident."""
        first = self._once(slot, value)
        if not (first.status in (0, 403, 429) or first.status >= 500) or (settled and first.status == 403):
            return first
        if first.status >= 500 and slot is not None:
            return self._usual_error(slot, value, first)
        second = self._once(slot, value)
        if second.status == first.status:
            return first
        third = self._once(slot, value)
        return first if third.status == first.status else second if third.status == second.status else third

    def _usual_error(self, slot: Slot, value, first: Reply) -> Reply:
        """A server error belongs to the value when it comes three times, before another
        status comes twice: a scan asks so many questions that a busy server fails two in a
        row somewhere, and one wrong page is enough to lose a real bug. Of the three, one
        whose page came twice: the third may be an accident too."""
        errors, others = [first], []
        while len(errors) < 3 and len(others) < 2:
            reply = self._once(slot, value)
            (errors if reply.status >= 500 else others).append(reply)
        if len(others) == 2:
            return others[0] if others[0].status == others[1].status else others[1]
        text = value if isinstance(value, str) else next(iter(value.values()))
        pages = [identify(r, self.baseline.learned, text, original=slot.value) for r in errors]
        return errors[1] if same(pages[1], pages[2]) else errors[0]

    def _once(self, slot: Optional[Slot], value) -> Reply:
        if slot is not None:
            key = slot.field, slot.position
            spent = self._spent.get(key, 0)
            if spent >= self._limits.per_field:
                raise SlotEnded("budget")
            self._spent[key] = spent + 1
            self._verdict.requests += 1
        return self._send(slot, value)

    # -- reading ----------------------------------------------------------------

    def _put_back(self, shot: _Shot) -> Page:
        return identify(shot.reply, self.baseline.learned, shot.text, token=self._verdict.slot.value)

    def _as_normal(self, shot: _Shot) -> bool:
        return shot.usable and same(self._put_back(shot), self.baseline.page)

    def _like_harmless(self, shot: _Shot) -> bool:
        return shot.usable and same(shot.page, self._harmless.page)

    def _still_harmless(self, v: str) -> bool:
        """Another harmless value gives the page the first one gave. When not, the page may
        change more than was learned, or repeat the value in a form we do not know."""
        self._shaky = not self._like_harmless(self._ask(probes.harmless(v, self._rng)))
        if self._shaky:
            self._settle()
            self._relearn_slot()
        return not self._shaky

    def _shown(self, shot: _Shot) -> bool:
        body = html.unescape(shot.reply.body)
        return any(form in body for form, _ in value_forms(shot.text))

    def _messages_of(self, shot: _Shot) -> frozenset:
        """Known messages that stand in what is new on this page. Not merely absent from the
        others: an expression such as "PostgreSQL ... ERROR" would join a word every page of
        the site prints and a refusal of its own."""
        if not shot.usable or not self._messages.find(shot.reply.body):
            return frozenset()
        if self._known is None:
            normal = self.baseline.replies
            self._known = (frozenset(p for r in normal for p in segments(r.body)),
                           frozenset().union(*(self._messages.find(r.body) for r in normal)))
        pieces, messages = self._known
        harmless = self._harmless.reply.body
        known = pieces.union(segments(harmless))
        found = self._messages.find("".join(p for p in segments(shot.reply.body) if p not in known))
        return frozenset(found) - messages - self._messages.find(harmless) if found else frozenset()

    def _can(self, group: str, tier: str) -> bool:
        return group in self._allow.groups and tier in self._allow.tiers

    def _widen(self) -> bool:
        return WIDENING in self._allow.tiers

    # -- writing down -----------------------------------------------------------

    def _has(self, family: str, proof: str = "") -> bool:
        return any(l.family == family and proof in ("", l.proof) for l in self._verdict.leads)

    def _drop(self, family: str) -> None:
        self._verdict.leads = [l for l in self._verdict.leads if l.family != family]

    def _message_lead(self, trigger: str, build: Callable, broken: _Shot, again: _Shot, only: str = "") -> bool:
        """The same message for every breaking value and for no harmless one. A list of
        forum titles that change on every load may hold one twice, by chance."""
        found = self._messages_of(broken) & self._messages_of(again)
        if only:
            found = frozenset(m for m in found if m.family == only)
        for _ in range(ROUNDS - 1):
            if not found:
                return False
            found = found & self._messages_of(self._ask(build()))
            harmless = self._ask(probes.harmless(self._verdict.slot.value, self._rng))
            found = found - self._messages.find(harmless.reply.body)
        family, engine = name_messages(found)
        if not family:
            return False
        group, injection_class = _CLASS[family]
        if group not in self._allow.groups:
            self._break(trigger, broken)
        elif not self._has(group, "error_message"):
            self._drop(group)
            self._lead(group, injection_class, "error_message", broken, again, engine=engine)
        return True

    def _lead(self, family: str, injection_class: str, proof: str, shot: _Shot,
              again: Optional[_Shot] = None, engine: str = "") -> None:
        confidence = CONFIDENCE[proof]
        if proof in _COMPARED and (shot.reply.truncated or self.baseline.replies[0].truncated):
            confidence = _ONE_LOWER[confidence]
        self._verdict.leads.append(Lead(
            family, injection_class, proof, shot.probe.added, engine, confidence,
            self._difference(shot, again)[:MAX_BREAK_TEXT] if proof in ("error_message", "pair") else ""))

    def _break(self, trigger: str, broken: _Shot) -> None:
        self._verdict.breaks.append(Break(
            trigger, self._difference(broken)[:MAX_BREAK_TEXT], broken.reply.status,
            self.baseline.status, broken.reply.content_type))

    def _difference(self, shot: _Shot, again: Optional[_Shot] = None) -> str:
        """The lines a person sees on this page and not on the harmless one. With ``again``
        only the lines both replies share: a request id would make the same finding read
        differently after every scan."""
        def lines(one):
            text = visible_text(one.reply)
            for form, _ in value_forms(one.text):
                text = text.replace(form, "<value>")
            return text.split("\n")
        known = set(lines(self._harmless))
        kept = [line for line in lines(shot) if line not in known]
        if again is not None:
            repeated = set(lines(again))
            kept = [line for line in kept if line in repeated]
        # Cut before the search, which a page of one repeated line could make slow, and wider
        # than what is stored, so that a value is not cut in half.
        return without("\n".join(kept)[:4 * MAX_BREAK_TEXT], self._hidden, "<hidden>")

    def _note_error_page(self, shot: _Shot) -> None:
        if self._error_page is None or not shot.usable or self._has(ERROR):
            return
        framework = self._error_page(shot.reply)
        if self._verdict.slot.where == "name" and framework and (
                shot.probe.added == "<random>" or self._error_page(self._harmless.reply)):
            return              # any other name gives it too: it is the page of the missing field
        if framework and not any(self._error_page(r) for r in self.baseline.replies):
            self._verdict.leads.append(Lead(
                ERROR, "verbose_error", "error_page", shot.probe.added, framework, CONFIDENCE["error_page"]))


_MARKS = re.compile(r"[*~§]|\\2a")
_NUMERIC = re.compile(r"[\d.,+-]+")


def _number(value: int) -> re.Pattern:
    """A number as a page may print it: engines of some locales group its thousands."""
    grouped = r"[,.\s'\u00a0\u202f]?".join(re.findall(r"\d{1,3}(?=(?:\d{3})*$)", str(value)))
    return re.compile(rf"(?<!\d){grouped}(?!\d)")


def _host(location: str) -> str:
    try:
        return (urlsplit(location).hostname or "").lower()
    except ValueError:
        return ""
