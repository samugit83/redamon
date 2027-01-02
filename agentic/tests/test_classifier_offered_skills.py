"""The classifier's answer is a skill this project runs, or an unclassified term.

A built-in skill that is off, or that the Rules of Engagement forbid, renders no workflow.
If the router still answers with it the chat gets neither a playbook nor the unclassified
routing table, so the prompt does not name such a skill in its fixed text, and
classify_attack_path turns the answer into "<id>-unclassified".
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import re
import types

import pytest

import core_plugins
import project_settings
from orchestrator_helpers.phase import classify_attack_path
from prompts import classification
from state import KNOWN_ATTACK_PATHS

ALL = frozenset(KNOWN_ATTACK_PATHS)
ROE_FORBIDS = {"denial_of_service": "ROE_ALLOW_DOS",
               "brute_force_credential_guess": "ROE_ALLOW_ACCOUNT_LOCKOUT",
               "phishing_social_engineering": "ROE_ALLOW_SOCIAL_ENGINEERING"}


def _with(enabled, call, **settings):
    def run():
        project_settings._settings_ctx.set({
            "ATTACK_SKILL_CONFIG": {"builtIn": {sid: sid in enabled for sid in KNOWN_ATTACK_PATHS}, "user": {}},
            "USER_ATTACK_SKILLS": [], **settings})
        return call()
    return contextvars.copy_context().run(run)


def _named_outside_the_skills_own_text(enabled, **settings) -> set[str]:
    """Every built-in id the prompt names once the text each offered skill brings is cut out."""
    def fixed_text():
        prompt = classification.build_classification_prompt("look at the target")
        for sid in enabled:
            prompt = prompt.replace(classification._skill_section(sid), "")
            prompt = prompt.replace(classification._CLASSIFICATION_INSTRUCTIONS[sid], "")
        return prompt
    text = _with(enabled, fixed_text, **settings)
    # The example of the unclassified section: a term, not the skill. It shows only while that skill is off,
    # and the classifier turns a bare race_condition into the same term.
    text = text.replace("race_condition-unclassified", "")
    # "a deserialization sink" is the vulnerability, not the skill: only a marked-up id counts there.
    return {sid for sid in KNOWN_ATTACK_PATHS
            if re.search(rf"`{sid}`|\*\*Key distinction from {sid}:|\"{sid}[\"-]" if sid == "deserialization"
                         else rf"\b{sid}\b", text)}


def _answer(path, enabled, **settings) -> str:
    class Model:
        async def ainvoke(self, _messages):
            return types.SimpleNamespace(content=json.dumps({
                "required_phase": "exploitation", "attack_path_type": path, "confidence": 0.9,
                "reasoning": "scripted"}), usage_metadata={}, response_metadata={})
    return _with(enabled, lambda: asyncio.run(classify_attack_path(Model(), "test it", max_retries=1)),
                 **settings)[0]


# -- The prompt ----------------------------------------------------------------

@pytest.mark.parametrize("off", sorted(ALL))
def test_fixed_text_never_names_a_skill_that_is_off(off):
    assert off not in _named_outside_the_skills_own_text(ALL - {off})


@pytest.mark.parametrize("on", sorted(ALL))
def test_with_one_skill_on_fixed_text_names_no_other(on):
    assert _named_outside_the_skills_own_text({on}) == {on}


def test_with_every_skill_off_fixed_text_names_none():
    assert _named_outside_the_skills_own_text(set()) == set()


@pytest.mark.parametrize("skill,permission", ROE_FORBIDS.items())
def test_fixed_text_never_names_a_skill_the_engagement_forbids(skill, permission):
    prompt = _with(ALL, lambda: classification.build_classification_prompt("test it"),
                   ROE_ENABLED=True, **{p: p != permission for p in ROE_FORBIDS.values()})
    unclassified = prompt.partition("### <descriptive_term>-unclassified")[2].partition("## User Request")[0]
    instructions = prompt.partition("2. Determine the AGENT SKILL TYPE")[2].partition("\n")[0]
    notes = prompt.partition("\nNotes:\n")[2]
    assert notes and instructions and unclassified
    for text in (unclassified, instructions, notes):
        assert skill not in text
        assert skill != "phishing_social_engineering" or "phishing" not in text


@pytest.mark.parametrize("skill", ["sql_injection", "xss", "ssrf", "rce", "path_traversal", "xxe"])
def test_a_skill_that_is_on_keeps_its_line_against_unclassified(skill):
    for enabled in (ALL, {skill}):
        prompt = _with(enabled, lambda: classification.build_classification_prompt("test it"))
        assert prompt.count(f"**Key distinction from {skill}:**") == 1
        assert f"use the `{skill}` skill instead" in prompt


def test_deserialization_goes_to_its_own_skill_else_to_rce():
    def unclassified(enabled):
        prompt = _with(enabled, lambda: classification.build_classification_prompt("test it"))
        return prompt.partition("### <descriptive_term>-unclassified")[2].partition("## User Request")[0]
    sink = "a deserialization sink or gadget chain"
    assert f"{sink} goes to `deserialization`" in unclassified(ALL)
    assert f"{sink} goes to `rce`" in unclassified({"rce"})
    assert f"{sink}, use the `deserialization` skill instead" in unclassified({"deserialization"})
    assert sink not in unclassified({"xss"})


# -- The answer ----------------------------------------------------------------

@pytest.mark.parametrize("skill", sorted(ALL))
def test_an_answer_that_is_off_becomes_unclassified(skill, caplog):
    with caplog.at_level("INFO"):
        assert _answer(skill, ALL - {skill}) == f"{skill}-unclassified"
    assert f"answered '{skill}'" in caplog.text


@pytest.mark.parametrize("skill,permission", ROE_FORBIDS.items())
def test_an_answer_the_engagement_forbids_becomes_unclassified(skill, permission):
    allow = {p: True for p in ROE_FORBIDS.values()}
    assert _answer(skill, ALL, ROE_ENABLED=True, **allow) == skill
    assert _answer(skill, ALL, ROE_ENABLED=True, **{**allow, permission: False}) == f"{skill}-unclassified"


@pytest.mark.parametrize("usable", [True, False])
def test_an_answer_naming_a_plugins_skill_passes_only_while_it_is_usable(usable, monkeypatch):
    """Off, or on with the plugin's access ended: the skill renders no workflow either."""
    skill = "example_skill"
    monkeypatch.setattr(core_plugins, "skill_ids", lambda: frozenset({skill}))
    monkeypatch.setattr(core_plugins, "usable_skill_ids", lambda _settings: frozenset({skill} if usable else ()))
    on = {"ATTACK_SKILL_CONFIG": {"builtIn": {skill: True}, "user": {}}}
    assert _answer(skill, ALL, **on) == (skill if usable else f"{skill}-unclassified")


@pytest.mark.parametrize("path", [*sorted(ALL), "file_upload-unclassified", "user_skill:abc"])
def test_every_other_answer_passes_as_it_is(path):
    assert _answer(path, ALL) == path


def test_giving_up_still_answers_the_safe_default():
    """The caller's fallback after failed attempts is not an answer of the model."""
    assert _answer("Not A Skill", {"xss"}) == "cve_exploit"
