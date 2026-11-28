"""White-box snapshot jobs: a cancel before `ready` throws the half-built snapshot away; a cancel
after it (onAccessReduced stopping the brief of the person who attached the code) stops only the
brief and keeps the files every pinned session reads."""
import asyncio
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel_fakes import FLASK_APP, PID, SID, tmp, workspace, write_tree  # noqa: E402
from code_intel import jobs, session, store  # noqa: E402


@pytest.fixture(autouse=True)
def _key(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "k" * 64)


def _spec():
    return jobs.SnapshotSpec(project_id=PID, snapshot_id=SID, kind="workspace", path="app-src", label="lab/app")


async def _start_and_wait(reports, *, until):
    assert jobs.start(_spec())
    for _ in range(200):
        await asyncio.sleep(0.02)
        if until(reports):
            return
    raise AssertionError(f"never reached the state; reports={reports}")


def _run(_unused, *, cancel_when):
    reports = []

    async def fake_report(sid, pid, **fields):
        reports.append(fields)

    async def scenario():
        await _start_and_wait(reports, until=cancel_when)
        jobs.cancel(SID)
        for _ in range(100):
            await asyncio.sleep(0.02)
            if SID not in jobs._jobs:
                break

    with mock.patch.object(jobs, "report", fake_report), _slow_brief_model():
        asyncio.run(scenario())
    return reports


async def _slow_build(snap, llm, label=""):
    await asyncio.sleep(30)


def _slow_brief_model():
    """The real brief path, with a model that never finishes (patch targets exist since b6cef775)."""
    from contextlib import ExitStack
    stack = ExitStack()
    stack.enter_context(mock.patch.object(jobs, "_brief_llm", lambda pid: (object(), "fake-model")))
    stack.enter_context(mock.patch.object(jobs.brief_mod, "build", _slow_build))
    return stack


def test_a_cancel_after_ready_stops_the_brief_and_keeps_the_snapshot():
    with tmp() as d, workspace(d):
        write_tree(Path(d) / PID / "app-src", FLASK_APP)
        reports = _run(None, cancel_when=lambda r: any(x.get("briefStatus") == "building" for x in r))
        assert store.snapshot_dir(PID, SID).is_dir() and (store.src_dir(PID, SID) / "app.py").is_file()
        assert not any(x.get("status") == "failed" for x in reports), reports
        assert reports[-1] == {"briefStatus": "failed", "error": "The brief was cancelled."}
        # The snapshot still verifies, so pinned sessions keep their code tools.
        manifest = store.read_manifest(PID, SID)
        store.verify_files(PID, SID, manifest)


def test_a_cancel_before_ready_throws_the_snapshot_away():
    with tmp() as d, workspace(d):
        write_tree(Path(d) / PID / "app-src", FLASK_APP)
        real = jobs._materialize

        async def slow_materialize(spec, token):
            await asyncio.sleep(30)
            return await real(spec, token)

        with mock.patch.object(jobs, "_materialize", slow_materialize):
            reports = _run(None, cancel_when=lambda r: any(x.get("status") == "materializing" for x in r))
        assert not store.snapshot_dir(PID, SID).exists()
        assert reports[-1] == {"status": "failed", "error": "Cancelled."}


def test_a_cancelled_standalone_brief_says_so():
    with tmp() as d, workspace(d):
        write_tree(Path(d) / PID / "app-src", FLASK_APP)
        reports = []

        async def fake_report(sid, pid, **fields):
            reports.append(fields)

        snap = session.BoundSnapshot(project_id=PID, snapshot_id=SID, label="x", commit_sha="", manifest_sha256="0" * 64, files=1)

        async def scenario():
            assert jobs.start_brief(snap, True)
            await asyncio.sleep(0.1)
            jobs.cancel(SID)
            await asyncio.sleep(0.1)

        with mock.patch.object(jobs, "report", fake_report), _slow_brief_model():
            asyncio.run(scenario())
        assert reports[-1] == {"briefStatus": "failed", "error": "The brief was cancelled."}


# --- review 2026-11-28: a refused token never blocks a public repository -----------------------------

def test_a_refused_github_token_falls_back_to_an_anonymous_fetch(tmp_path):
    from code_intel import materialize
    seen = []

    async def fake(owner, repo, ref, subpath, token, dest_dir, cancel_event=None):
        seen.append(bool(token))
        if token:
            raise materialize.MaterializeError("auth_failed", "GitHub: auth_failed")
        return {"commitSha": "a" * 40, "ref": ref, "private": False, "subpath": ""}

    with mock.patch.object(materialize, "_fetch_github", fake):
        got = asyncio.run(materialize.fetch_github("o", "r", "main", "", "ghp_" + "x" * 36, tmp_path / "out"))
    assert seen == [True, False] and got["tokenRefused"] is True and got["commitSha"] == "a" * 40


def test_a_private_repository_keeps_the_token_refusal_as_its_error(tmp_path):
    from code_intel import materialize

    async def fake(owner, repo, ref, subpath, token, dest_dir, cancel_event=None):
        raise materialize.MaterializeError("auth_failed" if token else "not_found")

    with mock.patch.object(materialize, "_fetch_github", fake):
        with pytest.raises(materialize.MaterializeError) as e:
            asyncio.run(materialize.fetch_github("o", "r", "main", "", "ghp_" + "x" * 36, tmp_path / "out"))
    assert e.value.code == "auth_failed"
    with mock.patch.object(materialize, "_fetch_github", fake):
        with pytest.raises(materialize.MaterializeError) as e:
            asyncio.run(materialize.fetch_github("o", "r", "main", "", "", tmp_path / "out"))
    assert e.value.code == "not_found"   # no token, no retry
