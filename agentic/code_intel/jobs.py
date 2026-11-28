"""The snapshot job: materialize -> index -> ready -> brief, reported to the webapp at each step.

Started by the webapp (`POST /code-intel/snapshots`, master key) after it authorized the
person and wrote the CodeSnapshot row. The GitHub token arrives in that request and lives
only in this job's closure. Each step is reported to
`POST /api/internal/code-intel/snapshots/<id>` so the Source Code tab can show it; the
webapp makes a snapshot the project's current one only once it is `ready`.

The brief runs on the project's agent model with the owner's keys (the same settings a
chat run loads). It never runs on the loop model: no chat run exists for a driver to
answer in, so a project whose model is `loop/...` keeps the index-only block
(`briefStatus: loop_deferred`) until someone picks a provider model and rebuilds it.
"""
from __future__ import annotations

import asyncio
import logging
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from code_intel import brief as brief_mod, index as index_mod, materialize, session, store

logger = logging.getLogger(__name__)

WEBAPP_API_URL = os.environ.get("WEBAPP_API_URL", "http://webapp:3000")
_jobs: dict[str, asyncio.Task] = {}
_cancelled: set[str] = set()
#: job key -> its project, so deleting a project's code stops the jobs still spending its model.
_job_project: dict[str, str] = {}


@dataclass
class SnapshotSpec:
    project_id: str
    snapshot_id: str
    kind: str                              # workspace | github
    path: str = ""                         # workspace: folder relative to the project's workspace
    owner: str = ""
    repo: str = ""
    ref: str = ""
    subpath: str = ""
    avoid: list = field(default_factory=list)
    label: str = ""
    build_brief: bool = True
    actor_id: str = ""


async def report(snapshot_id: str, project_id: str, **fields) -> None:
    key = os.environ.get("INTERNAL_API_KEY", "")
    if not key:
        return
    import httpx

    body = {"projectId": project_id, **{k: v for k, v in fields.items() if v is not None}}
    for attempt in range(3):
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.post(f"{WEBAPP_API_URL}/api/internal/code-intel/snapshots/{snapshot_id}",
                                      json=body, headers={"X-Internal-Key": key})
            if r.status_code < 500:
                return
        except Exception as e:
            logger.warning("[white-box] status report failed (%s), attempt %s", type(e).__name__, attempt + 1)
        await asyncio.sleep(1.5 * (attempt + 1))


def _bound(spec: SnapshotSpec, manifest: dict, brief_status: str = "none") -> session.BoundSnapshot:
    idx = session.load_index(spec.project_id, spec.snapshot_id, manifest["manifestSha256"])
    return session.BoundSnapshot(
        project_id=spec.project_id, snapshot_id=spec.snapshot_id, label=spec.label or "source",
        commit_sha=str(manifest.get("commitSha") or ""), manifest_sha256=manifest["manifestSha256"],
        files=int((manifest.get("stats") or {}).get("files") or 0), stack=tuple((idx.get("frameworks") or [])[:8]),
        brief_status=brief_status)


async def _materialize(spec: SnapshotSpec, github_token: str) -> dict:
    cancel = lambda: spec.snapshot_id in _cancelled  # noqa: E731
    avoid = store.clean_globs(spec.avoid)
    if spec.kind == "workspace":
        folder = materialize.workspace_source_path(spec.project_id, spec.path)
        source = {"kind": "workspace", "path": spec.path or ".", **materialize.workspace_provenance(spec.project_id, folder)}
        return await asyncio.to_thread(materialize.build_snapshot_from_dir, spec.project_id, spec.snapshot_id,
                                       folder, source=source, avoid=avoid, cancel=cancel)
    if spec.kind == "github":
        parent = store.project_dir(spec.project_id)
        parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="gh-", dir=str(parent)))
        try:
            got = await materialize.fetch_github(spec.owner, spec.repo, spec.ref, spec.subpath, github_token, tmp / "out")
            source = {"kind": "github", "owner": spec.owner, "repo": spec.repo, "ref": got["ref"],
                      "subpath": got["subpath"], "commitSha": got["commitSha"], "private": bool(got["private"]),
                      "tokenRefused": bool(got.get("tokenRefused"))}
            return await asyncio.to_thread(materialize.build_snapshot_from_dir, spec.project_id, spec.snapshot_id,
                                           tmp / "out", source=source, avoid=avoid, cancel=cancel)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    raise materialize.MaterializeError("invalid_source", f"Unknown source kind {spec.kind!r}.")


def _brief_llm(project_id: str):
    """(llm, model id) for the project's agent model with the owner's keys, or (None, reason)."""
    from agent_in_the_loop import is_loop_model
    from orchestrator_helpers.llm_setup import _build_llm_from_settings
    from project_settings import fetch_agent_settings

    settings = fetch_agent_settings(project_id, WEBAPP_API_URL)
    model = settings.get("OPENAI_MODEL") or ""
    if not model:
        return None, "no_model"
    if is_loop_model(model):
        return None, "loop_deferred"
    return _build_llm_from_settings(model, settings), model


async def run_brief(snap: session.BoundSnapshot, *, force: bool = False) -> None:
    try:
        await _run_brief(snap, force=force)
    except asyncio.CancelledError:
        # Stopped (the person who started it lost access, or the code is being removed): say so,
        # or the tab shows "building" forever. The snapshot itself is untouched.
        await report(snap.snapshot_id, snap.project_id, briefStatus="failed", error="The brief was cancelled.")
        raise


async def _run_brief(snap: session.BoundSnapshot, *, force: bool = False) -> None:
    pid, sid = snap.project_id, snap.snapshot_id
    if not force:
        model = await asyncio.to_thread(brief_mod.reuse_cached, snap)
        if model is not None:
            await report(sid, pid, briefStatus="ready", briefModel=model)
            return
    await report(sid, pid, briefStatus="building")
    try:
        llm, model = await asyncio.to_thread(_brief_llm, pid)
    except Exception as e:
        logger.warning("[white-box] brief model unavailable for %s: %s", pid, type(e).__name__)
        await report(sid, pid, briefStatus="failed", error=f"The project's model could not be built: {type(e).__name__}")
        return
    if llm is None:
        await report(sid, pid, briefStatus=model if model == "loop_deferred" else "failed",
                     error="" if model == "loop_deferred" else "The project has no agent model.")
        return
    try:
        result = await brief_mod.build(snap, llm, label=f"code_brief {pid}/{sid}")
        await asyncio.to_thread(brief_mod.store_brief, snap, result, model)
        await report(sid, pid, briefStatus="ready", briefModel=model, briefStats=result.get("stats"))
    except asyncio.CancelledError:
        raise
    except Exception as e:
        logger.exception("[white-box] brief failed for %s/%s", pid, sid)
        await report(sid, pid, briefStatus="failed", error=f"The brief could not be built: {type(e).__name__}")


async def run_snapshot(spec: SnapshotSpec, github_token: str = "") -> None:
    pid, sid = spec.project_id, spec.snapshot_id
    ready = False
    try:
        await report(sid, pid, status="materializing")
        manifest = await _materialize(spec, github_token)
        github_token = ""
        await report(sid, pid, status="indexing", commitSha=manifest.get("commitSha", ""))
        src = store.src_dir(pid, sid)
        idx = await asyncio.to_thread(index_mod.build_index, src, manifest["files"])
        store.write_json(store.snapshot_dir(pid, sid) / "index.json", idx)
        snap = _bound(spec, manifest)
        await asyncio.to_thread(brief_mod.write_index_block, snap, idx)
        await report(sid, pid, status="ready", commitSha=manifest.get("commitSha", ""),
                     manifestSha256=manifest["manifestSha256"],
                     stats={**manifest.get("stats", {}), "routes": len(idx.get("routes") or []),
                            "leads": len(idx.get("leads") or []), "deps": len(idx.get("deps") or []),
                            "frameworks": idx.get("frameworks") or []},
                     excluded=manifest.get("excluded", {}))
        # From here the snapshot may be the project's current code, pinned by sessions: a cancel
        # or a brief failure must stop the brief only, never delete what sessions read.
        ready = True
        if spec.build_brief:
            await run_brief(snap)
    except asyncio.CancelledError:
        if not ready:
            store.delete_snapshot(pid, sid)
            await report(sid, pid, status="failed", error="Cancelled.")
        raise
    except store.SnapshotError as e:
        if ready:
            logger.warning("[white-box] after-ready step failed for %s/%s: %s", pid, sid, e.code)
            await report(sid, pid, briefStatus="failed", error=str(e)[:500])
        else:
            store.delete_snapshot(pid, sid)
            await report(sid, pid, status="failed", error=str(e)[:500])
    except Exception as e:
        logger.exception("[white-box] snapshot %s/%s failed", pid, sid)
        if ready:
            await report(sid, pid, briefStatus="failed", error=f"The brief failed: {type(e).__name__}")
        else:
            store.delete_snapshot(pid, sid)
            await report(sid, pid, status="failed", error=f"The snapshot failed: {type(e).__name__}")
    finally:
        _jobs.pop(sid, None)
        _cancelled.discard(sid)


def start(spec: SnapshotSpec, github_token: str = "") -> bool:
    if spec.snapshot_id in _jobs:
        return False
    task = asyncio.get_running_loop().create_task(run_snapshot(spec, github_token))
    _jobs[spec.snapshot_id] = task
    _job_project[spec.snapshot_id] = spec.project_id
    task.add_done_callback(lambda _t, k=spec.snapshot_id: _job_project.pop(k, None))
    return True


def start_brief(snap: session.BoundSnapshot, force: bool) -> bool:
    key = f"brief:{snap.snapshot_id}"
    if key in _jobs:
        return False

    async def _run():
        try:
            await run_brief(snap, force=force)
        finally:
            _jobs.pop(key, None)

    task = asyncio.get_running_loop().create_task(_run())
    _jobs[key] = task
    _job_project[key] = snap.project_id
    task.add_done_callback(lambda _t, k=key: _job_project.pop(k, None))
    return True


def cancel(snapshot_id: str) -> bool:
    hit = False
    for key in (snapshot_id, f"brief:{snapshot_id}"):
        task = _jobs.get(key)
        if task is not None:
            _cancelled.add(snapshot_id)
            task.cancel()
            hit = True
    return hit


def cancel_project(project_id: str) -> int:
    """Stop every snapshot and brief job of a project (its code is being deleted)."""
    keys = [k for k, pid in list(_job_project.items()) if pid == project_id]
    for key in keys:
        sid = key.split(":", 1)[1] if key.startswith("brief:") else key
        _cancelled.add(sid)
        task = _jobs.get(key)
        if task is not None:
            task.cancel()
    return len(keys)


def running(snapshot_id: str) -> bool:
    return snapshot_id in _jobs or f"brief:{snapshot_id}" in _jobs
