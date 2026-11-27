"""White-box gate: the code tools exist only in a session with a bound snapshot and where the
`code_analyst` Tool Matrix row allows the phase; a black-box session's prompt blocks are empty,
so its prompt and tool list stay byte-identical."""
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel_fakes import FLASK_APP, bound, build_snapshot, tmp, workspace  # noqa: E402
import project_settings as ps  # noqa: E402
from code_intel import CODE_TOOL_NAMES, prompting, session  # noqa: E402

ALL = ["informational", "exploitation", "post_exploitation"]


def _settings(row):
    tpm = {"execute_curl": ALL, "query_graph": ALL}
    if row is not None:
        tpm["code_analyst"] = row
    return lambda k, d=None: {"TOOL_PHASE_MAP": tpm}.get(k, d)


def test_the_settings_copy_of_the_names_equals_the_package():
    assert ps._CODE_TOOL_NAMES == CODE_TOOL_NAMES


def test_registry_and_default_map_carry_the_tools():
    from prompts.tool_registry import TOOL_REGISTRY

    assert CODE_TOOL_NAMES <= set(TOOL_REGISTRY)
    assert ps.DEFAULT_AGENT_SETTINGS["TOOL_PHASE_MAP"]["code_analyst"] == ALL


def test_black_box_offers_no_code_tool_even_with_the_row():
    with mock.patch.object(ps, "get_setting", _settings(ALL)):
        assert not ps.is_tool_allowed_in_phase("code_analyst", "informational")
        assert not ps.is_tool_allowed_in_phase("code_read", "informational")
        allowed = set(ps.get_allowed_tools_for_phase("informational"))
        assert not (allowed & CODE_TOOL_NAMES)
        assert "execute_curl" in allowed


def test_white_box_follows_the_row_per_phase():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        with bound(snap), mock.patch.object(ps, "get_setting", _settings(["informational"])):
            assert ps.is_tool_allowed_in_phase("code_grep", "informational")
            assert not ps.is_tool_allowed_in_phase("code_grep", "exploitation")
            assert CODE_TOOL_NAMES <= set(ps.get_allowed_tools_for_phase("informational"))
            assert not (CODE_TOOL_NAMES & set(ps.get_allowed_tools_for_phase("exploitation")))
        with bound(snap), mock.patch.object(ps, "get_setting", _settings(None)):
            assert not ps.is_tool_allowed_in_phase("code_analyst", "informational")


def test_the_switch_off_withdraws_everything(monkeypatch):
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        monkeypatch.setenv("WHITE_BOX_ENABLED", "false")
        with bound(snap), mock.patch.object(ps, "get_setting", _settings(ALL)):
            assert session.bound() is None
            assert not ps.is_tool_allowed_in_phase("code_read", "informational")
            assert prompting.tier1() == ""


def test_black_box_prompt_blocks_are_all_empty():
    state = {"execution_trace": [{"tool_name": "execute_curl", "iteration": 1}]}
    assert prompting.tier1() == ""
    assert prompting.tier2_note(False) == ""
    assert prompting.suffix(state, code_tools_offered=False) == ""
    assert prompting.report_block(state) == ""
    assert prompting.seed_updates(state) is None


def test_white_box_blocks_carry_the_protocol_brief_ledger_and_report():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        from code_intel import brief

        brief.write_index_block(snap, snap.index())
        snap = session.BoundSnapshot(**{**snap.__dict__, "brief_block": (snap.root / "brief_block.txt").read_text()})
        with bound(snap):
            t1 = prompting.tier1()
            assert "## WHITE-BOX SESSION" in t1 and "lab/app@" in t1
            assert "<<<UNTRUSTED_CODE_BRIEF id=" in t1 and "GET /preview" in t1
            assert prompting.tier1() == t1  # stable across turns: the brief is fenced once
            assert "turns the code tools off" in prompting.tier2_note(False)
            assert prompting.tier2_note(True) == ""
            suf = prompting.suffix({"execution_trace": []}, code_tools_offered=True)
            assert "WHITE-BOX COVERAGE" in suf
            rep = prompting.report_block({"execution_trace": []})
            assert "Root cause in code" in rep and "White-box: source lab/app@" in rep


def test_a_failed_binding_keeps_the_label_but_no_tools():
    tok = session.bind(session.ModeState("white_box", None, "White-box code tools are off for this run: x"))
    try:
        assert session.is_white_box() and session.bound() is None
        assert "cannot be read in this run" in prompting.tier1()
        assert "tools are off for this run" in prompting.suffix({}, code_tools_offered=False)
    finally:
        session.reset(tok)
