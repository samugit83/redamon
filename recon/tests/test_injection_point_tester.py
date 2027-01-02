"""tester.py against a scripted site: one page per bug and per trap, no network."""

import html
import json
import random
import re
from collections import Counter

import pytest

from recon.injection_points.core import probes, tester
from recon.injection_points.core.compare import Reply
from recon.injection_points.core.messages import MessageList
from recon.injection_points.core.probes import NARROW, WIDENING
from recon.injection_points.core.tester import Allow, FieldTester, Limits, Slot, SlotEnded, outcome

MESSAGES = MessageList()
ROWS = {"shoes": ["red shoes", "blue shoes"], "5": ["item five"], "acme": ["acme ltd"]}


def page(body, status=200, **kw):
    return Reply(status, f"<html><body>{body}</body></html>", content_type="text/html", **kw)


def rows(found):
    return page("<ul>" + "".join(f"<li>{html.escape(r)}</li>" for r in found) + "</ul>" if found else "<p>no results</p>")


class SqlError(Exception):
    pass


def query(value, number=False):
    """What a database does with the value pasted into ``where name='...'``."""
    if not number:
        text = value.replace("''", "\0")
        if "'" not in text:
            return ROWS.get(text.replace("\0", "'"), [])
        start, rest = text.split("'", 1)
        rest += "'"
    else:
        match = re.match(r"(\d+)(.*)$", value, re.S)
        if not match:
            raise SqlError
        start, rest = match.groups()
        if not rest:
            return ROWS.get(start, [])
    condition = re.fullmatch(r"\s+(and|or)\s+('?)(\w+)\2\s*=\s*('?)(\w+)\4", rest)
    if not condition:
        raise SqlError
    true = condition[3] == condition[5]
    base = ROWS.get(start, [])
    if condition[1] == "and":
        return base if true else []
    return [r for v in ROWS.values() for r in v] if true else base


class Site:
    """``answer(value)`` is the page. Records what it was sent."""

    def __init__(self, answer, value="shoes", numeric=False, redirect=False, widen=True, groups=probes.GROUPS,
                 by_name=None, **options):
        self.answer, self.value, self.by_name = answer, value, by_name
        self.sent = []
        tiers = {NARROW, WIDENING} if widen else {NARROW}
        self.tester = FieldTester(self.send, options.pop("messages", MESSAGES),
                                  allow=Allow(frozenset(groups), frozenset(tiers)), rng=random.Random(11), **options)
        self.slot = Slot("q", value, numeric=numeric, redirect=redirect)

    def send(self, slot, value):
        self.sent.append(value if slot else None)
        if slot is None:
            return self.answer(self.value)
        if slot.where == "name":
            return self.by_name(value) if self.by_name else self.answer("")
        return self.answer(value)

    def test(self, where="value"):
        slot = self.slot if where == "value" else Slot("q", "q", where="name")
        self.verdict = self.tester.test(slot)
        return self.verdict

    def lead(self):
        verdict = self.test()
        assert len(verdict.leads) == 1, verdict
        return verdict.leads[0]


def text_only(value):
    """The database compares, and nothing pasted can break it."""
    return rows(ROWS.get(value, []) if isinstance(value, str) else [])


def sql(on_error, number=False):
    def answer(value):
        if not isinstance(value, str):
            return page("<p>no results</p>")
        try:
            return rows(query(value, number))
        except SqlError:
            return on_error(value)
    return answer


GENERIC = sql(lambda v: page("Internal Server Error", 500))
SWALLOWED = sql(lambda v: rows([]))
SHOWN = sql(lambda v: page(f"<pre>ERROR: unterminated quoted string at or near \"{html.escape(v)}\"</pre>", 500))


class TestQuery:
    def test_a_generic_500_gives_a_boolean_proof(self):
        lead = Site(GENERIC).lead()
        assert (lead.family, lead.injection_class, lead.proof) == ("query", "query_injection", "boolean")
        assert lead.confidence == 0.7
        assert lead.payload == "' and '<number>'='<number>"

    def test_a_shown_message_names_the_class_and_the_engine(self):
        lead = Site(SHOWN).lead()
        assert (lead.injection_class, lead.proof, lead.engine) == ("sql_injection", "error_message", "postgresql")
        assert lead.confidence == 0.7
        assert "unterminated quoted string" in lead.evidence and "shoes" not in lead.evidence
        assert "<value>" in lead.evidence

    def test_a_message_counts_although_the_error_page_changes(self):
        rng = random.Random(1)
        lead = Site(sql(lambda v: page(f"syntax error at or near quote, request {rng.random()}"))).lead()
        assert lead.proof == "error_message" and "request" not in lead.evidence

    def test_a_message_the_page_always_prints_proves_nothing(self):
        course = "<p>Lesson 3: org.postgresql.util.PSQLException</p>"
        verdict = Site(lambda v: page(course + ("error" if "'" in str(v) else "ok"))).test()
        assert verdict.leads == []

    def test_xpath(self):
        def answer(value):
            try:
                return rows(query(str(value)))
            except SqlError:
                return page("javax.xml.xpath.XPathExpressionException: expected token ']'", 500)
        lead = Site(answer).lead()
        assert (lead.family, lead.injection_class) == ("query", "xpath_injection")

    def test_a_number_field_with_swallowed_errors(self):
        lead = Site(sql(lambda v: rows([]), number=True), value="5", numeric=True).lead()
        assert lead.proof == "boolean" and lead.payload == " and <number>=<number>"

    def test_errors_swallowed_in_a_text_field(self):
        assert Site(SWALLOWED).lead().proof == "boolean"

    def test_a_sample_that_matches_nothing_needs_the_or_question(self):
        site = Site(GENERIC, value="sandals")
        assert site.lead().payload.startswith("<random>' or")
        # Without the widening tier the doubled quote still shows it.
        lead = Site(GENERIC, value="sandals", widen=False).lead()
        assert (lead.proof, lead.confidence) == ("pair", 0.6)

    def test_a_quote_filter_is_a_break_and_no_lead(self):
        site = Site(lambda v: page("Bad characters, dear visitor") if "'" in str(v) else text_only(v))
        verdict = site.test()
        assert verdict.leads == [] and outcome([verdict]) == ("reacted", "unexplained_break")
        [found] = [b for b in verdict.breaks if b.trigger == "quote"]
        assert found.text == "Bad characters, dear visitor" and len(verdict.breaks) == 1

    def test_the_text_of_a_break_is_read_from_a_500_and_capped(self):
        long = "x" * 9000
        verdict = Site(lambda v: page(long, 500) if "'" in str(v) else text_only(v)).test()
        assert verdict.breaks[0].status == 500 and verdict.breaks[0].normal_status == 200
        assert len(verdict.breaks[0].text) == tester.MAX_BREAK_TEXT

    def test_a_page_that_breaks_at_random_gives_nothing(self):
        rng = random.Random(4)
        def answer(value):
            return page("oops", 500) if rng.random() < .1 else text_only(value)
        for _ in range(20):
            assert Site(answer).test().leads == []


class TestTheFieldName:
    def test_sql_in_the_field_name(self):
        def by_name(name):
            try:
                return rows(["total"] if query(name.replace("q", "shoes", 1)) else [])
            except SqlError:
                return page("", 500)
        site = Site(lambda v: rows(["total"]), by_name=by_name)
        assert site.test().leads == []
        verdict = site.test("name")
        assert [l.family for l in verdict.leads] == ["query"]
        assert verdict.slot.where == "name"

    def test_a_name_gets_no_operator_no_redirect_and_no_validation_check(self):
        site = Site(lambda v: rows([]), by_name=lambda n: page("unknown field", 400), redirect=True)
        site.test("name")
        assert not [v for v in site.sent if isinstance(v, dict) or "7=7" in str(v) or "example" in str(v)]


def script(value, typeof=True, number=False):
    """What MongoDB's `$where` does with the value pasted into ``this.name == '...'``."""
    if not isinstance(value, str):
        return rows([])
    text, q = (value, "") if number else (f"'{value}'", "'")
    start = r"(\d+)" if number else r"'([^'\\]*)'"
    found = re.fullmatch(start + rf"(?:\s*(&&|\|\|)\s*(typeof )?{q}(\w+){q}==(['\"]?)(\w+)\5)?", text)
    if not found or (found[3] and not typeof) or (number and value[-1:].isalpha() and not found[3]):
        return page("The request could not be completed.", 500)
    base = ROWS.get(found[1], [])
    if not found[2]:
        return rows(base)
    true = found[6] == ("number" if number else "string") if found[3] else found[4] == found[6]
    if found[2] == "&&":
        return rows(base if true else [])
    return rows([r for v in ROWS.values() for r in v] if true else base)


def search(value, on_error=lambda: rows([])):
    """``where name like '%...%'`` with the value pasted in; an error looks like no match."""
    if not isinstance(value, str):
        return rows([])
    names = [r for found in ROWS.values() for r in found]
    start, *rest = value.replace("''", "\0").split("'", 1)
    found = [r for r in names if start.replace("\0", "'") in r]
    if not rest:
        return rows(found)
    condition = re.fullmatch(r" (and|or) '(\w+)'( like |=)'(\w+)%'", rest[0] + "%'")
    if not condition:
        return on_error()
    join, left, equals, right = condition.groups()
    true = equals == " like " and left.startswith(right)
    return rows((found if true else []) if join == "and" else names if true else found)


class TestSearchBox:
    def test_the_original_value_finds_something(self):
        lead = Site(search).lead()
        assert (lead.injection_class, lead.proof, lead.payload) == (
            "query_injection", "boolean", "' and '<number>' like '<number>")

    def test_a_value_that_finds_nothing_and_errors_that_are_hidden(self):
        lead = Site(search, value="test").lead()
        assert (lead.injection_class, lead.payload) == ("query_injection", "<random>' or '<number>' like '<number>")

    def test_the_question_that_widens_is_not_asked_where_it_could_change_rows(self):
        site = Site(search, value="test", widen=False)
        assert outcome([site.test()]) == ("quiet", "") and not any(" or " in str(v) for v in site.sent)

    def test_a_search_for_the_words_themselves_is_no_lead(self):
        """Finds every text that holds one of the numbers it is given."""
        texts = [f"lot {n}" for n in range(10, 100)]
        site = Site(lambda v: rows([t for t in texts if set(re.findall(r"\d+", str(v))) & set(t.split())]), value="test")
        assert site.test().leads == []

    def test_one_request_more_for_a_field_nothing_changes_and_none_for_its_name(self):
        site = Site(lambda v: page("always the same"))
        site.test()
        assert sum(" like " in str(v) for v in site.sent) == 1
        site.test("name")
        assert sum(" like " in str(v) for v in site.sent) == 1


class TestScript:
    def test_a_condition_in_javascript_is_a_nosql_lead(self):
        site = Site(script)
        lead = site.lead()
        assert (lead.family, lead.injection_class, lead.proof, lead.engine, lead.confidence) == (
            "nosql", "nosql_injection", "boolean", "javascript", 0.7)
        assert lead.payload == "' && '<number>'=='<number>"
        assert site.verdict.breaks == [] and not any(isinstance(v, dict) for v in site.sent)

    def test_a_number_without_quotes(self):
        lead = Site(lambda v: script(v, number=True), value="5", numeric=True).lead()
        assert (lead.injection_class, lead.engine, lead.payload) == ("nosql_injection", "javascript", " && <number>==<number>")

    def test_a_value_that_finds_nothing_needs_the_question_that_widens(self):
        assert Site(script, value="nobody").lead().payload == "<random>' || '<number>'=='<number>"
        careful = Site(script, value="nobody", widen=False)
        assert careful.test().leads == [] and not any("||" in str(v) for v in careful.sent)
        assert outcome([careful.verdict]) == ("reacted", "unexplained_break")

    def test_another_language_with_the_same_signs_is_not_called_nosql(self):
        lead = Site(lambda v: script(v, typeof=False)).lead()
        assert (lead.family, lead.injection_class, lead.engine) == ("query", "query_injection", "")

    def test_a_page_that_only_breaks_on_a_quote_stays_a_note(self):
        site = Site(lambda v: page("", 500) if "'" in str(v) else rows(ROWS.get(v, [])))
        assert site.test().leads == [] and outcome([site.verdict]) == ("reacted", "unexplained_break")

    def test_nothing_of_it_is_sent_to_a_page_no_quote_breaks_or_with_the_group_off(self):
        for site in (Site(text_only), Site(GENERIC), Site(script, groups=[g for g in probes.GROUPS if g != "nosql"])):
            site.test()
            assert not any("&&" in str(v) or "||" in str(v) for v in site.sent)


def matching(value, literal=lambda text: text):
    """Every row whose name fits a pattern with `*`; ``literal`` reads the parts between."""
    pattern = ".*".join(re.escape(literal(part)) for part in value.split("*"))
    return rows([r for name, found in ROWS.items() if re.fullmatch(pattern, name, re.S) for r in found])


def ldap(value):
    if not isinstance(value, str) or value.count("(") != value.count(")"):
        return page("", 500)
    return matching(value, lambda text: re.sub(r"\\([0-9a-f]{2})", lambda m: chr(int(m[1], 16)), text))


class TestLdap:
    def test_a_parenthesis_pair(self):
        lead = Site(ldap, value="acme").lead()
        assert (lead.family, lead.injection_class, lead.proof, lead.confidence) == ("ldap", "ldap_injection", "pair", 0.6)

    def test_the_wildcard_when_errors_are_swallowed(self):
        def answer(value):
            reply = ldap(value)
            return rows([]) if reply.status == 500 else reply
        lead = Site(answer, value="acme").lead()
        assert (lead.proof, lead.payload, lead.confidence) == ("wildcard", "*", 0.6)

    @pytest.mark.parametrize("value", ["acme", "nobody"])
    def test_the_wildcard_needs_the_escaped_spelling_a_directory_reads(self, value):
        """In the value itself, or, when only the page knows that one, in the start of another."""
        def answer(v):
            return page("nobody is away") if v == "nobody" else ldap(str(v).replace("(", ""))
        site = Site(answer, value=value)
        assert [l.proof for l in site.test().leads] == ["wildcard"]
        assert any(re.fullmatch(r"\\61(cme|\*)", str(v)) for v in site.sent)

    def test_a_directory_of_numbers_on_a_page_that_repeats_the_text(self):
        """No entry begins with a letter, and `a*` shown back is not an entry."""
        def answer(v):
            v = str(v).replace("(", "")
            shown = html.escape(f"for {v}: ")
            return page(shown + ldap(v).body) if v != "7" else page(shown + "nobody")
        assert [l.proof for l in Site(answer, value="7").test().leads] == ["wildcard"]

    @pytest.mark.parametrize("field", [
        lambda v: matching(v),                                              # a glob, or LIKE with * for %
        lambda v: matching(v.replace("\\", "")),                            # that drops a backslash
        lambda v: matching(re.sub(r"\\(.)", r"\1", v)),                    # or takes it for an escape
    ], ids=["pattern", "backslash dropped", "backslash escapes"])
    @pytest.mark.parametrize("value", ["acme", "nobody", "a*"])
    def test_a_field_made_for_patterns_is_no_directory(self, field, value):
        assert Site(lambda v: field(str(v)), value=value).test().leads == []

    @pytest.mark.parametrize("on_error", [rows([]), page("bad expression")], ids=["silent", "told"])
    def test_a_regular_expression_is_no_directory(self, on_error):
        def answer(value):
            # JavaScript reads `\\61` as the character with that octal number.
            spelled = re.sub(r"\\([0-7]{1,2})", lambda m: re.escape(chr(int(m[1], 8))), str(value))
            try:
                return rows([r for name, found in ROWS.items() if re.search(spelled, name) for r in found])
            except re.error:
                return on_error
        assert [l for l in Site(answer, value="acme").test().leads if l.family == "ldap"] == []

    def test_no_wildcard_without_the_widening_tier(self):
        site = Site(ldap, value="acme", widen=False)
        site.test()
        assert "*" not in site.sent and "~" not in site.sent

    def test_a_page_that_remembers_what_it_was_sent(self):
        """A stored file name: "exists" the second time. The control symbol goes first."""
        stored = set()

        def answer(value):
            known = str(value) in stored
            stored.add(str(value))
            return page("exists" if known else "stored")
        site = Site(answer)
        site.answer("shoes")
        assert site.test().leads == []

    def test_a_page_that_repeats_the_text(self):
        assert Site(lambda v: page(f"No results for {html.escape(str(v))}")).test().leads == []

    def test_a_named_message(self):
        def answer(value):
            return page("javax.naming.directory.InvalidSearchFilterException ldap_filter_error", 500) \
                if "(" in str(value) else text_only(value)
        lead = Site(answer, value="acme").lead()
        assert (lead.injection_class, lead.proof) == ("ldap_injection", "error_message")


def template(value):
    text = str(value)
    if "<%'" in text or "{{1}}" in text:
        return page("", 500)
    return page("Hello " + re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), text))


class TestTemplate:
    def test_arithmetic_twice(self):
        lead = Site(template).lead()
        assert (lead.injection_class, lead.proof, lead.confidence) == ("template_injection", "evaluated", 0.9)
        assert lead.payload == "<random>{{<number>*<number>}}"

    def test_an_engine_that_groups_thousands(self):
        def answer(value):
            text = str(value)
            if "<%'" in text:
                return page("", 500)
            return page("Hello " + re.sub(r"\$\{(\d+)\*(\d+)\}", lambda m: f"{int(m[1]) * int(m[2]):,}", text))
        assert Site(answer).lead().payload == "<random>${<number>*<number>}"

    def test_a_page_that_prints_the_expression(self):
        verdict = Site(lambda v: page(f"You typed {html.escape(str(v))}. Example: {{{{7*7}}}}")).test()
        assert outcome([verdict]) == ("quiet", "")

    def test_a_message_without_arithmetic(self):
        def answer(value):
            if "{{/#{" in str(value):
                return page("jinja2.exceptions.TemplateSyntaxError: unexpected '/'", 500)
            return page(f"Hello {html.escape(str(value))}")
        lead = Site(answer).lead()
        assert (lead.injection_class, lead.proof, lead.engine) == ("template_injection", "error_message", "jinja2")

    def test_a_reaction_nothing_explains(self):
        verdict = Site(lambda v: page("", 500) if "{{/#{" in str(v) else page(f"Hi {html.escape(str(v))}")).test()
        assert verdict.leads == [] and [b.trigger for b in verdict.breaks] == ["template"]

    def test_a_quote_break_is_not_told_twice(self):
        verdict = Site(lambda v: page("", 500) if "'" in str(v) else page(f"Hi {html.escape(str(v))}")).test()
        assert [b.trigger for b in verdict.breaks] == ["quote"]


def nosql(value):
    if isinstance(value, dict):
        [(name, wanted)] = value.items()
        return rows([r for k, v in ROWS.items() for r in v if (k != wanted) == (name == "$ne")])
    return rows(ROWS.get(value, []))


class TestNoSql:
    def test_opposite_operators(self):
        lead = Site(nosql).lead()
        assert (lead.injection_class, lead.proof, lead.payload) == ("nosql_injection", "operator", '{"$ne": "<random>"}')

    def test_a_sample_that_matches_nothing_only_the_operator_shows_it(self):
        assert Site(nosql, value="sandals").lead().proof == "operator"

    def test_a_server_that_ignores_or_repeats_operators(self):
        assert Site(lambda v: rows(ROWS.get("shoes" if isinstance(v, dict) else v, []))).test().leads == []
        assert Site(lambda v: page(f"you sent {v}")).test().leads == []

    def test_not_without_the_widening_tier(self):
        site = Site(nosql, widen=False)
        assert site.test().leads == []
        assert not [v for v in site.sent if isinstance(v, dict)]


class TestRedirect:
    def go(self, value):
        return Reply(302, "", str(value))

    def test_two_markers(self):
        lead = Site(self.go, value="/home", redirect=True).lead()
        assert (lead.injection_class, lead.proof, lead.confidence) == ("open_redirect", "redirected", 0.9)
        assert lead.payload == "https://<random>.example/"

    def test_an_address_as_value_is_reason_enough(self):
        assert Site(self.go, value="https://site.example/").lead().family == "redirect"

    def test_a_redirect_that_repeats_the_value_is_reason_enough(self):
        """Whatever the field is called: the page sends the browser where it says."""
        assert Site(self.go, value="/home").lead().family == "redirect"
        # The crawl types a field `page` as a number; what it holds is an address.
        assert Site(self.go, value="/home", numeric=True).lead().family == "redirect"
        kept = Site(lambda v: self.go("/home" if "//" in str(v) else v), value="/home")
        assert kept.test().leads == [] and any("example" in str(v) for v in kept.sent)

    @pytest.mark.parametrize("answer, value, numeric", [
        (lambda v: page("ok"), "/home", False),                             # no redirect
        (lambda v: Reply(302, "", "/thanks"), "/home", False),              # always the same one
        (lambda v: Reply(302, "", f"/item/{v}"), "42", True),               # a number is no address
    ])
    def test_no_marker_for_a_field_no_redirect_follows(self, answer, value, numeric):
        site = Site(answer, value=value, numeric=numeric)
        assert site.test().leads == [] and not any("example" in str(v) for v in site.sent)

    def test_a_double_slash_past_a_scheme_filter(self):
        lead = Site(lambda v: self.go("/home" if "http" in str(v) else v), value="/home", redirect=True).lead()
        assert lead.payload == "//<random>.example/"

    @pytest.mark.parametrize("answer", [
        lambda v: page(f"<a href='{html.escape(str(v))}'>continue</a>"),
        lambda v: Reply(302, "", "/login?next=" + str(v)),
        lambda v: Reply(302, "", "https://site.example/" + str(v)),
        lambda v: Reply(200, "", str(v)),
    ])
    def test_what_is_not_an_open_redirect(self, answer):
        assert Site(answer, value="/home", redirect=True).test().leads == []


class TestErrorPage:
    def test_a_framework_page_the_normal_reply_is_not(self):
        def framework(reply):
            return "werkzeug" if "Werkzeug Debugger" in reply.body else ""
        answer = lambda v: text_only(v) if v == "5" else page("Werkzeug Debugger", 500)  # noqa: E731
        verdict = Site(answer, value="5", numeric=True, error_page=framework).test()
        assert [(l.injection_class, l.proof, l.engine) for l in verdict.leads] == [
            ("verbose_error", "error_page", "werkzeug")]
        assert Site(lambda v: page("Werkzeug Debugger", 500), error_page=framework).test().leads == []

    def test_the_page_of_a_missing_field_is_not_the_name_s_doing(self):
        def framework(reply):
            return "django" if "DEBUG = True" in reply.body else ""
        missing = Site(lambda v: page("ok"), by_name=lambda n: page("KeyError DEBUG = True", 500), error_page=framework)
        assert missing.test("name").leads == []
        broken = Site(lambda v: page("ok"), error_page=framework,
                      by_name=lambda n: page("DEBUG = True", 500) if "'" in n else page("ok"))
        assert [l.injection_class for l in broken.test("name").leads if l.family == "error"] == ["verbose_error"]


class TestEarlyEnds:
    def test_a_field_nothing_reads_costs_four_requests(self):
        site = Site(lambda v: page("same"))
        verdict = site.test()
        assert outcome([verdict]) == ("quiet", "") and verdict.requests == 4
        site = Site(lambda v: page("same"), widen=False)
        assert site.test().requests == 2

    def test_a_page_that_only_repeats_the_text_ends_as_early(self):
        assert Site(lambda v: page(f"Hello {html.escape(str(v))}"), widen=False).test().requests == 2

    def test_a_number_field_that_refuses_text(self):
        site = Site(lambda v: rows(ROWS["5"]) if v == "5" else page("not a number", 400), value="5", numeric=True)
        verdict = site.test()
        assert outcome([verdict]) == ("quiet", "validated") and verdict.requests == 3
        assert "5 and 7=7" in site.sent

    def test_the_question_for_a_number_field_belongs_to_the_query_switch(self):
        site = Site(lambda v: rows(ROWS["5"]) if v == "5" else page("not a number", 400), value="5", numeric=True,
                    groups=(probes.LDAP, probes.TEMPLATE, probes.NOSQL))
        verdict = site.test()
        assert outcome([verdict]) == ("quiet", "validated") and verdict.requests == 2
        assert not [v for v in site.sent if "7=7" in str(v)]

    @pytest.mark.parametrize("off", probes.GROUPS)
    @pytest.mark.parametrize("numeric", [True, False])
    def test_a_group_that_is_off_sends_none_of_its_values(self, off, numeric, monkeypatch):
        """Whatever the page does: each builder says which group its value belongs to."""
        built = []
        real = probes.Probe.__init__

        def record(self, *args, **kwargs):
            real(self, *args, **kwargs)
            built.append(self)
        monkeypatch.setattr(probes.Probe, "__init__", record)
        start = "5" if numeric else "shoes"
        replies = [
            lambda v: page("same"), lambda v: page("refused", 400) if v != start else page("ok"),
            lambda v: page("", 500) if re.search(r"['\"({]", str(v)) else rows(["shoes"]),
            lambda v: page(f"Hello {v}"), lambda v: rows([]) if isinstance(v, str) else rows(["a", "b"]),
            lambda v: Reply(302, "", str(v)),
        ]
        for answer in replies:
            site = Site(answer, value=start, numeric=numeric, redirect=True, groups=[g for g in probes.GROUPS if g != off])
            site.test()
            site.test("name")
        assert built and not [p for p in built if p.group == off]

    def test_not_found_is_no_refusal(self):
        def answer(value):
            try:
                found = query(value, number=True) if isinstance(value, str) else []
            except SqlError:
                found = []
            return rows(found) if found else page("not found", 404)
        assert Site(answer, value="5", numeric=True).lead().proof == "boolean"

    def test_a_switched_off_group_sends_nothing(self):
        for group, mark in (("query", "'"), ("ldap", "\\28"), ("template", "{{"), ("nosql", None)):
            site = Site(lambda v: page(f"x{len(str(v))}"), groups=[g for g in probes.GROUPS if g != group])
            site.test()
            if mark is None:
                assert not [v for v in site.sent if isinstance(v, dict)]
            elif group == "query":
                # The published template values hold a quote of their own.
                assert not [v for v in site.sent if isinstance(v, str) and re.search(r"'$|' (and|or) ", v)]
            else:
                assert not [v for v in site.sent if isinstance(v, str) and mark in v]


class TestBlockedAndLost:
    @pytest.mark.parametrize("status", [403, 406, 429])
    def test_a_refusal_is_never_evidence(self, status):
        """The page has the bug, but every value that would show it is refused."""
        def answer(value):
            return page("denied", status) if re.search(r"['\"({]", str(value)) else GENERIC(value)
        verdict = Site(answer).test()
        assert verdict.leads == [] and verdict.breaks == []
        assert outcome([verdict]) == ("blocked", "")

    def test_after_three_refusals_a_403_is_believed_at_once(self):
        site = Site(lambda v: text_only(v) if v == "shoes" else page("denied", 403), value="shoes")
        verdict = site.test()
        assert verdict.blocked == 2                      # harmless and crude; nothing else is sent
        assert verdict.requests == 4
        site = Site(lambda v: page("denied", 403) if re.search(r"['\"(]", str(v)) else rows([str(v)]))
        verdict = site.test()
        refused = [v for v in site.sent if re.search(r"['\"(]", str(v))]
        assert verdict.blocked > 3 and len(refused) == verdict.blocked + 3

    def test_a_normal_page_that_is_refused(self):
        assert outcome([Site(lambda v: page("denied", 403)).test()]) == ("blocked", "")

    def test_a_normal_page_that_fails(self):
        assert outcome([Site(lambda v: page("bad request", 422)).test()]) == ("skipped", "rejected")
        assert outcome([Site(lambda v: page("", 500)).test()]) == ("skipped", "rejected")

    def test_no_answer_at_all(self):
        site = Site(lambda v: Reply(0))
        assert outcome([site.test()]) == ("skipped", "unreachable")
        assert len(site.sent) == 2

    def test_a_site_that_goes_away_keeps_what_was_found(self):
        site = Site(SHOWN)
        send = site.tester._send
        # Gone from the moment something was proven, however many requests that took.
        site.tester._send = lambda slot, value: Reply(0) if site.tester._verdict and site.tester._verdict.leads \
            else send(slot, value)
        verdict = site.test()
        assert verdict.leads and verdict.ended == "unreachable"
        assert outcome([verdict]) == ("reacted", "")

    @pytest.mark.parametrize("reason", ["stopped", "budget", "unreachable"])
    def test_send_can_end_a_slot(self, reason):
        site = Site(text_only)
        real = site.send

        def send(slot, value):
            if len(site.sent) > 5:
                raise SlotEnded(reason)
            return real(slot, value)
        site.tester._send = send
        assert outcome([site.test()]) == ("skipped", reason)

    def test_the_limit_per_field_counts_value_and_name_together(self):
        site = Site(GENERIC, limits=Limits(per_field=30), by_name=GENERIC)
        first, second = site.test(), site.test("name")
        assert first.requests + second.requests == 30 and second.ended == "budget"


class TestUnstable:
    def page(self, rng, extra=""):
        words = [str(rng.random()) for _ in range(rng.randint(1, 30))]
        return "".join(f"<p>{w}</p>" * rng.randint(1, 3) for w in words) + extra

    def test_only_what_needs_no_comparison(self):
        rng = random.Random(2)
        verdict = Site(lambda v: page(self.page(rng))).test()
        assert outcome([verdict]) == ("skipped", "unstable")
        broken = lambda v: page(self.page(rng, "syntax error at or near" if "'" in str(v) else ""))  # noqa: E731
        assert Site(broken).lead().proof == "error_message"
        assert Site(lambda v: page(self.page(rng) + template(v).body)).lead().proof == "evaluated"
        go = lambda v: Reply(302, self.page(rng), str(v))  # noqa: E731
        assert Site(go, value="/home", redirect=True).lead().proof == "redirected"


    def test_one_accident_among_the_normal_replies_does_not_spoil_the_page(self):
        site = Site(GENERIC)
        real, normal = site.send, []

        def send(slot, value):
            if slot is None:
                normal.append(1)
                if len(normal) in (2, 3):
                    return page("oops", 500)
            return real(slot, value)
        site.tester._send = send
        assert site.lead().proof == "boolean"


class TestArchived:
    def test_two_requests_settle_it(self):
        for status in (404, 410, 0):
            site = Site(lambda v: page("gone", status))
            assert site.tester.learn(archived=True).ended == "gone"
            assert len(site.sent) == 2
            assert outcome([site.test()]) == ("skipped", "gone")

    def test_a_page_that_answers_is_tested_as_any_other(self):
        site = Site(GENERIC)
        site.tester.learn(archived=True)
        assert site.lead().proof == "boolean"
        assert site.sent[:3] == [None, None, None]


class TestNoise:
    def test_changing_content_and_random_errors(self):
        rng = random.Random(9)

        def noisy(answer):
            def changed(value):
                if rng.random() < .02:
                    return page(f"error {rng.random()}", 500)
                reply = answer(value)
                return Reply(reply.status, reply.body + f"<small>{rng.random()} visitors</small>",
                             content_type=reply.content_type)
            return changed
        found = sum(bool(Site(noisy(GENERIC)).test().leads) for _ in range(20))
        false = sum(bool(Site(noisy(text_only)).test().leads) for _ in range(20))
        assert found >= 19 and false == 0

    @pytest.mark.parametrize("answer,group,proof", [
        (GENERIC, "query", "boolean"), (SWALLOWED, "query", "boolean"),
        (lambda v: page("bad filter") if re.search(r"[()]", str(v).replace("\\28", "").replace("\\29", ""))
         else text_only(v), "ldap", "pair")])
    @pytest.mark.parametrize("length", [1, 2])
    def test_accidents_of_the_server_lose_no_bug_wherever_they_fall(self, answer, group, proof, length):
        for start in range(6, 70):
            site = Site(answer, groups={group})
            real, asked = site.send, []

            def send(slot, value):
                asked.append(1)
                return page("error of the server", 500) if start <= len(asked) < start + length else real(slot, value)
            site.tester._send = send
            assert site.lead().proof == proof, start

    def test_an_error_of_the_value_is_believed_after_three_answers(self):
        site = Site(GENERIC)
        site.tester.learn()
        site.tester._verdict = tester.Verdict(site.slot)
        before = len(site.sent)
        assert site.tester._ask(probes.quote("shoes", random.Random(5), "'")).reply.status == 500
        assert len(site.sent) - before == 3

    def test_a_capped_reply_lowers_what_a_comparison_proves(self):
        def cut(value):
            reply = GENERIC(value)
            return Reply(reply.status, reply.body, content_type="text/html", truncated=True)
        assert Site(cut).lead().confidence == 0.6


class TestJson:
    def test_a_changing_request_id(self):
        rng = random.Random(3)

        def answer(value):
            try:
                found = query(value) if isinstance(value, str) else []
            except SqlError:
                return Reply(500, '{"error": "internal"}', content_type="application/json")
            body = {"request_id": rng.random(), "at": rng.random(), "items": [{"name": n} for n in found]}
            return Reply(200, json.dumps(body), content_type="application/json")
        assert Site(answer).lead().proof == "boolean"


def sometimes(rng, share, answer):
    """A banner that stands on some loads of every page."""
    def changed(value):
        reply = answer(value)
        banner = "<div>Summer sale: 20% off</div>" if rng.random() < share else ""
        return Reply(reply.status, reply.body.replace("<body>", "<body>" + banner), content_type="text/html")
    return changed


class TestABlockThatShowsOnSomeLoads:
    @pytest.mark.parametrize("share", [.05, .2, .5, .8])
    def test_it_is_never_taken_for_a_reaction(self, share):
        for seed in range(60):
            verdict = Site(sometimes(random.Random(seed), share, text_only)).test()
            assert not verdict.leads and not verdict.breaks, (seed, verdict)

    @pytest.mark.parametrize("share", [.05, .2, .5, .8])
    def test_a_bug_behind_it_is_still_found(self, share):
        found = sum(bool(Site(sometimes(random.Random(seed), share, GENERIC)).test().leads) for seed in range(40))
        assert found >= 36

    def test_titles_that_look_like_database_errors(self):
        titles = [f"How to bake, part {i}" for i in range(19)] + ["ORA-00933: SQL command not properly ended"]
        for seed in range(60):
            rng = random.Random(seed)
            shown = lambda v: page("".join(f"<li>{t}</li>" for t in rng.sample(titles, rng.randint(5, 7))))  # noqa: E731
            assert Site(shown).test().leads == [], seed


class TestAPageThatRepeatsTheValueInAnotherForm:
    def answer(self, status):
        def shown(value):
            head = f"<h1>{html.escape(str(value))[:7]}...</h1>"
            if str(value).count("'") % 2:
                return page(head + "You have an error in your SQL syntax; check the manual that corresponds "
                            "to your MySQL server version", status)
            return page(head + "<p>no results</p>")
        return shown

    @pytest.mark.parametrize("status", [200, 500])
    def test_a_message_still_counts(self, status):
        lead = Site(self.answer(status), value="acme").lead()
        assert (lead.injection_class, lead.proof, lead.engine) == ("sql_injection", "error_message", "mysql")

    def test_without_a_message_it_is_not_called_quiet(self):
        verdict = Site(lambda v: page(f"<h1>{html.escape(str(v))[:7]}...</h1>"), value="acme").test()
        assert outcome([verdict]) == ("skipped", "unstable")

    def test_capital_letters_are_a_form_we_know(self):
        assert outcome([Site(lambda v: page(html.escape(str(v)).upper())).test()]) == ("quiet", "")


class TestWhatLooksLikeAnInterpreter:
    @pytest.mark.parametrize("reply", [Reply(302, "", "/blocked"), page("Request rejected", 400)])
    def test_a_filter_for_true_questions(self, reply):
        def answer(value):
            match = re.search(r"(\w+)['\"]?\s*=\s*['\"]?(\w+)", str(value))
            return reply if match and match[1] == match[2] else text_only(value)
        assert Site(answer).test().leads == []

    def test_a_filter_that_reads_only_the_beginning_of_the_second_number(self):
        def answer(value):
            return page("Request rejected") if re.search(r"or ['\"]?(\d+)['\"]?=['\"]?\1", str(value)) else text_only(value)
        assert Site(answer).test().leads == []

    def test_a_search_by_regular_expression_is_no_directory(self):
        def answer(value):
            try:
                re.compile(str(value).replace("\\28", "x"))
            except re.error:
                return page("", 500)
            return text_only(value)
        verdict = Site(answer, value="acme").test()
        assert verdict.leads == [] and "parenthesis" in [b.trigger for b in verdict.breaks]

    def test_a_message_of_a_switched_off_group_is_a_break(self):
        def answer(value):
            return page("ldap_invalid_dn_syntax", 500) if "'" in str(value) else text_only(value)
        verdict = Site(answer, groups=[g for g in probes.GROUPS if g != "ldap"]).test()
        assert verdict.leads == [] and [b.trigger for b in verdict.breaks] == ["quote"]
        assert "ldap_invalid_dn_syntax" in verdict.breaks[0].text

    def test_one_query_lead_when_both_quotes_break_it(self):
        def answer(value):
            odd = str(value).count("'") % 2 or str(value).count('"') % 2
            return page("", 500) if odd else text_only(value)
        assert Site(answer, widen=False).lead().payload == "<random>'"


class TestTwoBugs:
    def test_another_family_is_still_looked_for(self):
        def answer(value):
            reply = GENERIC(value)
            if reply.status == 200 and "{{" in str(value):
                return page(reply.body + template(value).body)
            return reply
        families = {l.family for l in Site(answer).test().leads}
        assert families == {"query", "template"}


def test_without_a_message_list_pair_and_arithmetic_still_work(tmp_path):
    empty = MessageList(tmp_path / "missing.json")
    assert Site(GENERIC, messages=empty).lead().proof == "boolean"
    assert Site(template, messages=empty).lead().proof == "evaluated"


def test_the_tier_is_checked_where_the_request_leaves():
    site = Site(text_only, widen=False)
    site.tester.learn()
    site.tester._verdict = tester.Verdict(site.slot)
    with pytest.raises(AssertionError):
        site.tester._ask(probes.wildcard("*"))


def test_the_worked_example_of_a_generic_500():
    """Every kind of request of one field, in order."""
    site = Site(GENERIC)
    site.test()
    shape = [v if isinstance(v, dict) else re.sub(r"[a-z]{5}(?=$|['\"(\\<{])", "R", v[5:], count=1)
             for v in site.sent[3:] if v is not None]
    assert shape[0] == "R" and shape[1].startswith("R'\"(\\*<%")
    # The first quote that changes the page is followed by the question that explains it.
    first = shape.index("R'")
    after = next(s for s in shape[first:] if s != "R'")
    assert after.startswith("' and ") and "R''" not in shape
    assert len([s for s in shape if isinstance(s, str) and " and " in s]) == 10


def _questions(site):
    """The true/false questions sent, without their numbers."""
    return [re.sub(r"\d+", "N", v[5:]) for v in site.sent if isinstance(v, str) and re.search(r" (and|or) ", v)]


def test_no_question_is_asked_twice_when_the_page_answered_it():
    """A filter that breaks on every quote: each kind of question gets one answer, a break is noted."""
    site = Site(lambda v: page("not allowed") if re.search("['\"]", str(v)) else text_only(v))
    verdict = site.test()
    asked = Counter(_questions(site))
    assert not verdict.leads and [b.trigger for b in verdict.breaks] == ["quote", "quote"]
    assert max(asked.values()) <= 2, asked      # its true and its false form


def test_a_question_that_chance_spoiled_is_asked_once_more():
    spoiled = []

    def answer(value):
        if not spoiled and str(value).count("'") == 4 and len(site.sent) > 12:
            spoiled.append(value)
            return page("try again", 503)
        return GENERIC(value)
    site = Site(answer)
    assert site.lead().proof == "boolean" and spoiled


def test_every_second_round_asks_the_other_way_round():
    """A page with a block on every second load would answer a fixed order as a database does."""
    site = Site(GENERIC)
    site.test()
    order = [a == b for a, b in (re.findall(r"\d+", v) for v in site.sent
                                 if isinstance(v, str) and re.search(r"' and '\d+'='\d+$", v))]
    assert order == [True, False, False, True, True, False, False, True, True, False]


def test_where_a_quote_explains_the_template_value_goes_without_one():
    site = Site(GENERIC)
    site.test()
    sent = [v for v in site.sent if isinstance(v, str)]
    assert any(v.endswith(probes.TEMPLATE_ERROR_PLAIN) for v in sent)
    assert not any(v == site.value + probes.TEMPLATE_ERROR for v in sent)
    assert "'" not in probes.TEMPLATE_ERROR_PLAIN
