"""probes.py: what the module can send, and above all what it can never send."""

import random
import re

import pytest

from recon.injection_points.core import probes
from recon.injection_points.core.probes import NARROW, WIDENING, every

ORIGINALS = ["shoes", "5", "", "a b", "https://site.example/", "x" * 200, "name", "2026-01-01"]

FORBIDDEN = {
    "separator": r";",
    "sql comment": r"--",
    "keyword": r"\b(union|select|insert|update|delete|drop|alter|create|truncate|exec|into|having)\b",
    "delay": r"sleep|delay|benchmark|waitfor|pg_sleep|timeout",
    "code": r"__|import|eval|system|popen|getruntime|class|constructor|require|process|config|self",
}


def strings(probe):
    if isinstance(probe.value, dict):
        for key, value in probe.value.items():
            yield key
            yield value
    else:
        yield probe.value


def is_original(probe, original):
    """The original and nothing else, its first letter in the spelling of a directory filter."""
    if probe.added != "<value>":
        return False
    assert re.sub(r"^\\([0-9a-f]{2})", lambda m: chr(int(m[1], 16)), probe.value) == original
    return True


def ours(probe, original):
    if is_original(probe, original):
        return
    for text in strings(probe):
        # `5*` is a start of its own, not the value `5` and a star.
        own = probe.added == text
        yield text[len(original):] if original and text.startswith(original) and not own else text


def everything():
    for seed in range(40):
        for original in ORIGINALS:
            for probe in every(original, random.Random(seed)):
                yield original, probe


_CHANGING = {"<random>": "[a-z]{2,10}", "<number>": r"\d{2,5}", "<other>": r"\d{2}"}


def fixed_part(probe, original):
    """What is really sent, without our random letters, which may spell anything. The
    label is held against the value first: it must not promise less than goes out."""
    if is_original(probe, original):
        return ""
    if isinstance(probe.value, dict):
        [(name, value)] = probe.value.items()
        assert re.fullmatch("[a-z]{5}", value), probe
        return name
    parts = re.split("(<random>|<number>|<other>)", probe.added)
    shape = "".join(_CHANGING.get(p, re.escape(p)) for p in parts)
    [text] = ours(probe, original)
    assert re.fullmatch(shape, text, re.S), (probe, shape)
    return "".join(p for p in parts if p not in _CHANGING)


@pytest.mark.parametrize("what", sorted(FORBIDDEN))
def test_never_sent(what):
    for original, probe in everything():
        assert not re.search(FORBIDDEN[what], fixed_part(probe, original), re.I), probe
        if what in ("separator", "sql comment"):
            for text in ours(probe, original):
                assert not re.search(FORBIDDEN[what], text), probe


def test_a_label_that_hides_a_part_of_the_value_is_noticed():
    with pytest.raises(AssertionError):
        fixed_part(probes.Probe("shoesabcde'; drop", probes.QUERY, added="<random>'"), "shoes")


def test_a_comment_only_inside_the_published_template_values():
    published = (probes.TEMPLATE_ERROR,) + probes.TEMPLATE_CHANGED
    for original, probe in everything():
        for text in ours(probe, original):
            for value in published:
                text = text.replace(value, "")
            assert "/*" not in text and "*/" not in text, probe
            # `#` opens a MySQL comment after white space or a finished value.
            assert not re.search(r"(^|[\s'\"\d)])#", text), probe


def test_a_template_expression_is_one_multiplication():
    rng = random.Random(3)
    for wrapper in probes.WRAPPERS:
        value = probes.arithmetic("shoes", rng, wrapper, 1234, 56).value
        assert "1234*56" in value
        assert not re.search(r"[A-Za-z_]\w*\s*\(", value.replace("#set(", ""))


def test_every_address_is_the_marker():
    for original, probe in everything():
        for text in ours(probe, original):
            for host in re.findall(r"//([^/\s]+)/", text):
                assert re.fullmatch(r"[a-z]{10}\.example", host), probe


def test_every_value_has_a_tier_and_a_group():
    for _original, probe in everything():
        assert probe.tier in (NARROW, WIDENING)
        assert probe.group in probes.GROUPS + ("",)


def test_the_values_that_match_more_rows_are_widening():
    for original, probe in everything():
        text = probe.value
        widens = isinstance(text, dict) or probe in [
            probes.wildcard(m) for m in ("*", "~", "\\2a", "")] or bool(re.search(r" (or|\|\|) |^(~|[a-z0-9]|\\[0-9a-f]{2})\*$", probe.added))
        assert (probe.tier == WIDENING) == widens, probe


def test_what_a_finding_stores_holds_neither_the_original_nor_our_letters():
    for original in ("customer-secret", "9137"):
        for probe in every(original, random.Random(5)):
            assert original not in probe.added


def test_values_are_new_every_time_and_repeat_with_the_same_seed():
    one = [p.value for p in every("shoes", random.Random(1))]
    assert one == [p.value for p in every("shoes", random.Random(1))]
    assert one != [p.value for p in every("shoes", random.Random(2))]


def test_the_two_questions_differ_only_in_the_answer():
    for words in (probes.WORDS, probes.SCRIPT):
        for form in ("and", "or"):
            for mark in ("'", '"', ""):
                yes, no = probes.questions("shoes", random.Random(4), mark, form, words)
                left = re.search(r"(\d+)\D*=\D*(\d+)", yes.value)
                right = re.search(r"(\d+)\D*=\D*(\d+)", no.value)
                assert left[1] == left[2] == right[1] != right[2]


def test_a_condition_in_javascript_is_written_as_one():
    yes, _ = probes.questions("shoes", random.Random(4), "'", "and", probes.SCRIPT)
    assert re.fullmatch(r"shoes' && '(\d\d)'=='\1", yes.value) and (yes.group, yes.tier) == (probes.NOSQL, NARROW)
    assert re.fullmatch(r"shoes' && typeof '\d\d'=='string", probes.only_script("shoes", random.Random(4), "'", "and").value)
    assert re.fullmatch(r"5 && typeof \d\d==\"number\"", probes.only_script("5", random.Random(4), "", "and").value)
    assert probes.only_script("5", random.Random(4), "", "or").tier == WIDENING


def test_the_sites_own_engine_is_tried_first_and_none_is_left_out():
    assert probes.wrappers_for(["Ruby on Rails 7"])[0] == "<%%=%s%%>"
    assert probes.wrappers_for(["ASP.NET"])[0] == "@(%s)"
    assert sorted(probes.wrappers_for(["Express", "Java"])) == sorted(probes.WRAPPERS)
    assert probes.wrappers_for(None) == list(probes.WRAPPERS)
