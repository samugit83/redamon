"""White-box session binding and the brief: the webapp's answer binds a verified snapshot, a
refusal or a manifest mismatch fails closed, and the brief block is fenced once."""
import asyncio
import json
import os
import sys
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel_fakes import FLASK_APP, PID, SID, ScriptedLLM, build_snapshot, tmp, workspace  # noqa: E402
from code_intel import brief, session, store  # noqa: E402


class _Client:
    def __init__(self, status, payload, seen):
        self.status, self.payload, self.seen = status, payload, seen

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, json=None, headers=None):
        self.seen.append((url, json, headers))
        return SimpleNamespace(status_code=self.status, content=b"x", json=lambda: self.payload)


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _signing_key(monkeypatch):
    # The same key signs the manifest when the snapshot is built and verifies it on every run.
    monkeypatch.setenv("INTERNAL_API_KEY", "k" * 64)


def _fetch(status, payload, actor=None):
    seen = []
    with mock.patch("httpx.AsyncClient", lambda **kw: _Client(status, payload, seen)):
        st = asyncio.run(session.fetch_mode("user1", PID, "sess-1", actor))
    return st, seen


def test_black_box_answer_binds_nothing():
    st, seen = _fetch(200, {"mode": "black_box"})
    assert st.mode == "black_box" and st.snapshot is None
    url, body, headers = seen[0]
    assert url.endswith("/api/internal/agent/testing-mode")
    assert body == {"userId": "user1", "projectId": PID, "sessionId": "sess-1"}
    assert headers["X-Internal-Key"]


def test_white_box_answer_binds_the_verified_snapshot_and_its_block():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        brief.write_index_block(snap, snap.index())
        st, seen = _fetch(200, {"mode": "white_box", "snapshot": {
            "id": SID, "label": "lab/app", "manifestSha256": snap.manifest_sha256, "briefStatus": "none"}}, actor="admin9")
        assert seen[0][1]["actorId"] == "admin9"
        assert st.mode == "white_box" and st.snapshot.snapshot_id == SID
        assert "<<<UNTRUSTED_CODE_BRIEF" in st.snapshot.brief_block and st.snapshot.brief_status == "ready"
        assert "Flask" in st.snapshot.stack


def test_a_mismatched_manifest_or_a_refusal_fails_closed():
    with tmp() as d, workspace(d):
        build_snapshot(d, FLASK_APP)
        st, _ = _fetch(200, {"mode": "white_box", "snapshot": {"id": SID, "manifestSha256": "f" * 64}})
        assert st.mode == "white_box" and st.snapshot is None and "does not match" in st.notice
        st, _ = _fetch(200, {"mode": "white_box", "refused": {"message": "you lost access"}})
        assert st.snapshot is None and "you lost access" in st.notice
        st, _ = _fetch(503, {})
        assert st.mode == "black_box"


def test_the_brief_is_built_from_four_analyst_runs_and_one_synthesis():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        analyst_answer = json.dumps({"answer": {"answer": "ok", "verdict": "n/a", "confidence": "medium",
                                                "code_locations": [{"file": "app.py", "start_line": 10, "role": "entrypoint",
                                                                    "symbol": "preview"}]}})
        synth = json.dumps({"stack": ["Flask", "SQLite"], "deployment_intent": "sample_or_test",
                            "entrypoints": [{"method": "GET", "path": "/preview", "auth": "none",
                                             "handler": {"file": "app.py", "line": 11}, "notes": "fetches URLs"}],
                            "auth_model": "Flask session signed with a hardcoded key",
                            "authz_model": "only /admin/export has login_required",
                            "sinks": [{"class": "ssrf", "location": {"file": "app.py", "line": 16}, "symbol": "urlopen",
                                       "reachable_from": ["GET /preview"], "defense_seen": "substring blocklist"}],
                            "in_code_filters": [{"name": "blocked()", "location": {"file": "app.py", "line": 6},
                                                 "rule": "substring", "gaps": "decimal IP"}],
                            "enablers": [{"kind": "hardcoded secret", "location": {"file": "app.py", "line": 4}}]})
        llm = ScriptedLLM([analyst_answer] * 4 + [synth])
        result = asyncio.run(brief.build(snap, llm))
        assert len(llm.calls) == 5 and result["stats"]["analystRuns"] == 4
        assert session.bound() is None  # the job's binding does not leak out
        brief.store_brief(snap, result, "fake-model")
        block = (store.snapshot_dir(PID, SID) / "brief_block.txt").read_text()
        assert block.count("<<<UNTRUSTED_CODE_BRIEF id=") == 1
        assert "ssrf: app.py:16 (from GET /preview" in block and "blocked() app.py:6" in block
        md = (store.snapshot_dir(PID, SID) / "brief.md").read_text()
        assert "## sinks" in md and "Flask session signed" in md
        # The same content in a new snapshot reuses the cached brief without a model call.
        snap2 = build_snapshot(d, FLASK_APP, sid="snapwhitebox0002")
        assert brief.reuse_cached(snap2) == "fake-model"
        assert (store.snapshot_dir(PID, "snapwhitebox0002") / "brief.md").read_text() == md


def test_project_delete_cancels_its_jobs(monkeypatch):
    """Deleting a project's code stops the snapshot/brief jobs still spending its model."""
    import asyncio
    from code_intel import jobs

    async def scenario():
        async def never():
            await asyncio.sleep(60)
        loop = asyncio.get_running_loop()
        jobs._jobs.clear(); jobs._job_project.clear(); jobs._cancelled.clear()
        t1 = loop.create_task(never()); t2 = loop.create_task(never())
        jobs._jobs["snapA"] = t1; jobs._job_project["snapA"] = "projX"
        jobs._jobs["brief:snapB"] = t2; jobs._job_project["brief:snapB"] = "projX"
        jobs._jobs["snapC"] = loop.create_task(never()); jobs._job_project["snapC"] = "projOther"
        n = jobs.cancel_project("projX")
        await asyncio.sleep(0.05)
        assert n == 2
        assert t1.cancelled() and t2.cancelled()
        assert not jobs._jobs["snapC"].cancelled()
        assert "snapA" in jobs._cancelled and "snapB" in jobs._cancelled
        jobs._jobs["snapC"].cancel()
    asyncio.run(scenario())


# --- review 2026-11-28: Grey-box comes from the webapp's record, not from the trace (M2) ------------

def test_grey_box_only_when_the_person_switched_an_ongoing_conversation():
    from code_intel import prompting
    from code_intel_fakes import bound
    trace_state = {"execution_trace": [{"iteration": 1, "tool_name": "execute_curl"}], "current_iteration": 2, "todo_list": []}
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        for after, expected in ((0, None), (5, 5)):
            token = session.bind(session.ModeState("white_box", snap, upgraded_after=after))
            try:
                assert prompting.seed_updates(dict(trace_state)).get("wb_upgraded_at") == expected, after
            finally:
                session.reset(token)
        # An older webapp that does not report it: the trace decides, as before.
        with bound(snap):
            assert prompting.seed_updates(dict(trace_state)).get("wb_upgraded_at") == 2


def test_the_switch_iteration_is_read_from_the_answer():
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        st = session._snapshot_from_answer(PID, {"snapshot": {"id": SID, "manifestSha256": snap.manifest_sha256},
                                                 "upgradedAfterIterations": 4})
        assert st.snapshot is not None and st.upgraded_after == 4
        st = session._snapshot_from_answer(PID, {"snapshot": {"id": SID, "manifestSha256": snap.manifest_sha256}})
        assert st.upgraded_after is None


def test_the_tier1_block_is_byte_stable_across_turns():
    """The brief block is fenced once when built: re-fencing it per turn (a fresh nonce) would change
    Tier 1 on every turn and void the prompt cache."""
    from code_intel import prompting
    from code_intel_fakes import bound
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, FLASK_APP)
        brief.write_index_block(snap, snap.index())
        st = session._snapshot_from_answer(PID, {"snapshot": {"id": SID, "manifestSha256": snap.manifest_sha256}})
        assert st.snapshot.brief_block
        token = session.bind(st)
        try:
            first, second = prompting.tier1(), prompting.tier1()
        finally:
            session.reset(token)
        assert first == second and st.snapshot.brief_block in first
