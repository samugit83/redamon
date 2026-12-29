"""The Intent Router's sections stay apart, and every built-in skill is offered everywhere.

Every enabled built-in competes for the same user message in one prompt, so a keyword that
two sections list sends that message to either of them. Everything here is derived from
KNOWN_ATTACK_PATHS and the sections themselves: adding a skill needs no edit of this file.
How well a real model routes is measured by test_router_eval_live.py.
"""
from __future__ import annotations

import contextvars
import re

import pytest

import router_eval
from prompts import classification
from state import KNOWN_ATTACK_PATHS

#: Keywords two sections already share. This list may only shrink: a new skill takes its
#: keyword out of the old section instead of adding a pair here.
SHARED_TODAY = {
    "authentication bypass": {"access_control", "sql_injection"},
    "privilege escalation": {"access_control", "unclassified"},
    "rce": {"cve_exploit", "rce"},
}

#: Words that fit almost every request, so as a keyword they pull in other skills' messages.
GENERIC = {"bypass", "injection", "exploit", "token", "account", "admin", "api"}
#: May only shrink, like SHARED_TODAY.
GENERIC_TODAY = {("cve_exploit", "exploit")}


def _render(enabled) -> tuple[str, str]:
    """The classification prompt and the per-turn skill menu, with exactly `enabled` on."""
    def run():
        router_eval.bind_settings(router_eval.router_settings(enabled))
        return (classification.build_classification_prompt("look at the target"),
                classification.build_skill_menu(set(enabled), []))
    return contextvars.copy_context().run(run)


def _offered(enabled) -> dict[str, list[str]]:
    """The skill ids each ordered list renders, in order and with repeats."""
    prompt, menu = _render(enabled)
    sections, _, rest = prompt.partition("## Attack Skill Types")[2].partition("## User Request")
    schema = re.search(r'^\s*"attack_path_type": (.+),$', rest, re.MULTILINE).group(1)
    heading, criteria = re.compile(r"^### ([a-z_]+)\b", re.MULTILINE), re.compile(r"^   - \*\*([a-z_]+)\*\*:", re.MULTILINE)
    return {
        "classification prompt, sections": heading.findall(sections),
        "classification prompt, criteria": criteria.findall(rest),
        "classification prompt, allowed answers": re.findall(r'"([a-z_]+)"', schema),
        "skill menu, sections": heading.findall(menu),
        "skill menu, criteria": criteria.findall(menu),
    }


def test_no_keyword_is_in_two_sections():
    shared = router_eval.shared_keywords(router_eval.skill_sections())
    new = {word: sorted(skills) for word, skills in shared.items() if skills != SHARED_TODAY.get(word)}
    assert not new, f"take each keyword out of all sections but one: {new}"
    gone = sorted(set(SHARED_TODAY) - set(shared))
    assert not gone, f"no longer shared, remove from SHARED_TODAY: {gone}"


def test_no_section_lists_a_generic_word():
    found = {(skill, word) for skill, section in router_eval.skill_sections().items()
             for word in router_eval.keywords(section) if word in GENERIC}
    assert found == GENERIC_TODAY


def test_every_known_skill_has_a_section_and_criteria():
    assert set(classification._BUILTIN_SKILL_MAP) == KNOWN_ATTACK_PATHS
    assert set(classification._CLASSIFICATION_INSTRUCTIONS) == KNOWN_ATTACK_PATHS


@pytest.mark.parametrize("skill", sorted(KNOWN_ATTACK_PATHS))
def test_a_section_and_its_map_entry_name_their_own_skill(skill):
    section, letter, name = classification._BUILTIN_SKILL_MAP[skill]
    assert name == skill
    assert re.match(rf"### {skill}\b", section)
    assert classification._CLASSIFICATION_INSTRUCTIONS[skill].startswith(f"   - **{skill}**:")
    assert [entry[1] for entry in classification._BUILTIN_SKILL_MAP.values()].count(letter) == 1


def test_every_list_offers_every_enabled_skill_once():
    for place, offered in _offered(KNOWN_ATTACK_PATHS).items():
        assert sorted(offered) == sorted(KNOWN_ATTACK_PATHS), place


@pytest.mark.parametrize("skill", sorted(KNOWN_ATTACK_PATHS))
def test_a_skill_turned_off_is_offered_nowhere(skill):
    everything_on = _offered(KNOWN_ATTACK_PATHS)
    for place, offered in _offered(KNOWN_ATTACK_PATHS - {skill}).items():
        assert offered == [other for other in everything_on[place] if other != skill], place
