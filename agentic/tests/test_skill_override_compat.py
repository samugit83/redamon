"""An approved plugin override of an existing part still applies once the
route-exposure parts exist (plan §23.12).

The override's baseSha256 pins the factory text of the part it replaces, and
the growth bound is a multiple of the whole skill's factory size; adding parts
must change neither for the parts that were already there. The new parts render
factory text beside the override.
"""

import contextvars
import importlib.util
import json
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

import project_settings  # noqa: E402
from prompts import skill_parts  # noqa: E402
from prompts import skill_part_seam as seam  # noqa: E402


def _load_recorder():
    spec = importlib.util.spec_from_file_location("record_skill_golden", _HERE / "tools" / "record_skill_golden.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


recorder = _load_recorder()
GOLDEN = json.loads((_HERE / "fixtures" / "skill_workflow_golden.json").read_text(encoding="utf-8"))
ON = {"ROUTE_EXPOSURE_ENABLED": True}
NEW_PARTS = {
    "access_control": ("route_exposure_leads", "ROUTE EXPOSURE LEADS"),
    "path_traversal": ("exposed_files", "EXPOSED FILES RECON FOUND"),
    "rce": ("route_exposure_consoles", "DEBUG CONSOLES AND ENDPOINTS RECON FOUND"),
}


@pytest.fixture(autouse=True)
def _fresh_cache():
    seam._reset_cache()
    yield
    seam._reset_cache()


def _entry(part, value):
    return {"value": value, "baseSha256": part.sha256, "overrideId": f"ov-{part.key}",
            "changeSetId": "cs-1", "revision": 2, "pluginId": "fixture-plugin"}


def _render(skill, settings, overrides=None):
    bound = dict(settings)
    if overrides is not None:
        bound["SKILL_TEXT_OVERRIDES"] = overrides

    def run():
        project_settings._settings_ctx.set(bound)
        return recorder.render_workflow(skill, bound, recorder.ALL_TOOLS, False, [])
    return contextvars.copy_context().run(run)


# The factory hashes of the parts these skills had before the route-exposure
# parts, recorded from the tree before them. An approved override names one of
# these as its baseSha256; a different hash turns every such override stale.
# A deliberate edit of a part's factory text changes its hash here (path_traversal/archive_extraction: its
# clean-up by DELETE waits for the file delete proof. path_traversal/tools: nuclei without intrusive templates; access_control/tools:
# step 9 has an order gate and says how many requests at once; path_traversal/tools: its
# ffuf examples name wordlist-catalog paths; rce/tools, rce/oob_workflow and rce/payload_reference:
# their template and expression text is in the ssti_el parts, and commix names its techniques; rce/deserialization_workflow:
# the path of ysoserial and a chain it does not have); an override approved against the old text is then
# stale and stops applying until it is approved again.
FACTORY_SHA256 = {
    "access_control/tools": "22a7957e9d5737236ec26a806b34e3dec6c7db35a1838433be1d6a9a5430e255",
    "path_traversal/tools": "8f40495e6e856931cf4513bd5e39c24da0dba0d3c4ba9a0d575ae81b74d5647a",
    "path_traversal/php_wrappers": "74794daa59a6a4dd45114b3f71efad5b74a67fa15d62ae231a704001502211eb",
    "path_traversal/oob_workflow": "8b3540fdb1530e5e3defd4169775e67a9ae6a93e517d4c921a6f76af0d1a7728",
    "path_traversal/archive_extraction": "c348cf80a136806635ed7a3212daca09cb80bc7d7edaa56efed9a264bf10d8b5",
    "path_traversal/payload_reference": "296e86b8e262e36700d5341432e4c1b2127515bbebeb96e607d0c1f3d03bb75e",
    "rce/tools": "5cc5889cf5bacfd01d8f572b9a7cc7126faf337ddc85bed9c2bebc337f741b75",
    "rce/oob_workflow": "3327771e2a0de08dcf0c14a72007c3f30f016e41aa85e532c6b87dbab7deba2d",
    "rce/deserialization_workflow": "b02e26ed2beacce4443f795fa4d9d57b30c593f32ed65a206aeba18c89a2ac7a",
    "rce/payload_reference": "64033fc3e5085202ef2eaf774281e9c51b68fa7ccedc0a426280bd38ac13eb00",
}


@pytest.mark.parametrize("key", sorted(FACTORY_SHA256))
def test_existing_parts_keep_their_factory_hash(key):
    skill_id, part_id = key.split("/", 1)
    assert skill_parts.get_part(skill_id, part_id).sha256 == FACTORY_SHA256[key]


def test_only_these_parts_are_new():
    keys = {p.key for s in NEW_PARTS for p in skill_parts.parts_of(s)}
    assert keys - set(FACTORY_SHA256) == {
        "access_control/route_exposure_leads", "access_control/route_exposure_browser_leads",
        "path_traversal/exposed_files", "path_traversal/git_reconstruct",
        "path_traversal/validate_secrets", "rce/route_exposure_consoles", "rce/heapdump_analysis",
        "rce/injection_point_leads",
        "rce/argument_injection", "rce/argument_injection_command", "rce/soap_client_proxy", "rce/ssti_el", "rce/ssti_el_pointer", "rce/ssti_el_oob", "rce/ssti_el_reference",
        "access_control/lifecycle_sweep", "access_control/fail_open", "access_control/step_record", "access_control/safe_values", "access_control/safe_state", "access_control/api_protocol_pointer", "access_control/parser_differential_pointer", "access_control/race_pointer", "access_control/business_logic_pointer", "access_control/account_takeover_pointer", "access_control/federated_pointer", "access_control/orm_nosql_pointer",
        "path_traversal/file_delete", "path_traversal/file_delete_off", "path_traversal/file_delete_proof", "path_traversal/safe_values", "path_traversal/safe_state"}


@pytest.mark.parametrize("skill", sorted(NEW_PARTS))
def test_an_override_of_the_tools_part_applies_beside_the_new_part(skill):
    tools = skill_parts.get_part(skill, "tools")
    overrides = {tools.key: _entry(tools, tools.text + "\nOVERRIDE-MARK")}
    factory = _render(skill, ON)
    got = _render(skill, ON, overrides)
    assert any(p.endswith("OVERRIDE-MARK") for p in got)
    assert len(got) == len(factory)
    part_id, marker = NEW_PARTS[skill]
    new = [p for p in got if marker in p]
    assert new and new == [p for p in factory if marker in p]
    assert all("OVERRIDE-MARK" not in p for p in new)


@pytest.mark.parametrize("skill", sorted(NEW_PARTS))
def test_the_override_also_applies_with_the_module_off(skill):
    tools = skill_parts.get_part(skill, "tools")
    overrides = {tools.key: _entry(tools, tools.text + "\nOVERRIDE-MARK")}
    got = _render(skill, {}, overrides)
    assert any(p.endswith("OVERRIDE-MARK") for p in got)
    assert not any(NEW_PARTS[skill][1] in p for p in got)


@pytest.mark.parametrize("skill", sorted(NEW_PARTS))
def test_the_growth_bound_did_not_shrink(skill):
    """A value at the old bound must still fit: the new parts only add factory size."""
    tools = skill_parts.get_part(skill, "tools")
    others = sum(len(p.text) for p in skill_parts.parts_of(skill) if p.part_id != tools.part_id)
    room = skill_parts.skill_total_limit(skill) - others
    assert skill_parts.validate_skill_total(skill, {"tools": "x" * room}) == []
    assert skill_parts.validate_skill_total(skill, {"tools": "x" * (room + 1)}) != []
