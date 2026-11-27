"""Master-key routes the webapp calls for project source code (never the browser).

The webapp decides who may attach, refresh, remove or rebuild (project:source_code plus
workspace:import / workspace:read, audited) and writes the CodeSnapshot row first; these
routes only run the work on the agent, where the workspace and the importer live.
"""
from __future__ import annotations

import logging
import re
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from code_intel import jobs, session, store, white_box_enabled
from llm_guard import require_configured_master_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/code-intel", tags=["White-box"],
                   dependencies=[Depends(require_configured_master_auth)])

_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


class SourceBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    kind: str
    path: str = ""
    owner: str = ""
    repo: str = ""
    ref: str = ""
    subpath: str = ""


class SnapshotBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    projectId: str
    snapshotId: str
    source: SourceBody
    avoid: list[str] = Field(default_factory=list)
    label: str = ""
    buildBrief: bool = True
    actorId: str = ""
    githubToken: str = ""


class BriefBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    projectId: str
    label: str = ""
    force: bool = True


class CancelBody(BaseModel):
    model_config = ConfigDict(extra="ignore")
    projectId: str
    snapshotIds: list[str] = Field(default_factory=list)


def _bad(code: str, msg: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": msg, "code": code}, status_code=status)


@router.post("/snapshots")
async def create_snapshot(body: SnapshotBody):
    if not white_box_enabled():
        return _bad("white_box_disabled", "White-box mode is turned off on this deployment.", 503)
    if not (store.valid_id(body.projectId) and store.valid_id(body.snapshotId)):
        return _bad("invalid_id", "Invalid project or snapshot id.")
    src = body.source
    if src.kind == "workspace":
        if ".." in (src.path or "").split("/") or "\x00" in (src.path or ""):
            return _bad("invalid_path", "The folder must be inside the project's workspace.")
    elif src.kind == "github":
        if not (_NAME.match(src.owner or "") and _NAME.match(src.repo or "")):
            return _bad("invalid_repo", "owner and repo must be GitHub names.")
        if len(src.ref) > 200 or len(src.subpath) > 300 or ".." in src.subpath.split("/"):
            return _bad("invalid_ref", "The ref or subfolder is not valid.")
    else:
        return _bad("invalid_source", "kind must be workspace or github.")
    spec = jobs.SnapshotSpec(project_id=body.projectId, snapshot_id=body.snapshotId, kind=src.kind,
                             path=src.path, owner=src.owner, repo=src.repo, ref=src.ref, subpath=src.subpath,
                             avoid=body.avoid, label=body.label[:120], build_brief=body.buildBrief, actor_id=body.actorId)
    if not jobs.start(spec, body.githubToken):
        return _bad("already_running", "This snapshot is already being built.", 409)
    return JSONResponse({"started": True, "snapshotId": body.snapshotId}, status_code=202)


@router.post("/snapshots/{snapshot_id}/brief")
async def rebuild_brief(snapshot_id: str, body: BriefBody):
    if not (store.valid_id(body.projectId) and store.valid_id(snapshot_id)):
        return _bad("invalid_id", "Invalid project or snapshot id.")
    try:
        manifest = store.read_manifest(body.projectId, snapshot_id)
    except store.SnapshotError as e:
        return _bad(e.code, str(e), 404 if e.code == "snapshot_missing" else 409)
    snap = jobs._bound(jobs.SnapshotSpec(project_id=body.projectId, snapshot_id=snapshot_id, kind="",
                                         label=body.label), manifest)
    if not jobs.start_brief(snap, body.force):
        return _bad("already_running", "The brief is already being built.", 409)
    return JSONResponse({"started": True}, status_code=202)


@router.get("/snapshots/{snapshot_id}/brief")
async def read_brief(snapshot_id: str, projectId: str = Query(...)):
    if not (store.valid_id(projectId) and store.valid_id(snapshot_id)):
        return _bad("invalid_id", "Invalid project or snapshot id.")
    root = store.snapshot_dir(projectId, snapshot_id)
    md = root / "brief.md"
    data = store.read_json(root / "brief.json")
    idx = store.read_json(root / "index.json", default={}) or {}
    return {
        "markdown": md.read_text(encoding="utf-8") if md.is_file() else "",
        "brief": data,
        "index": {"frameworks": idx.get("frameworks") or [], "routes": (idx.get("routes") or [])[:300],
                  "leads": (idx.get("leads") or [])[:200], "deps": len(idx.get("deps") or []),
                  "files": len(idx.get("files") or [])},
    }


@router.delete("/snapshots/{snapshot_id}")
async def delete_snapshot(snapshot_id: str, projectId: str = Query(...)):
    if not (store.valid_id(projectId) and store.valid_id(snapshot_id)):
        return _bad("invalid_id", "Invalid project or snapshot id.")
    jobs.cancel(snapshot_id)
    removed = store.delete_snapshot(projectId, snapshot_id)
    return {"removed": removed}


@router.delete("/projects/{project_id}")
async def delete_project_code(project_id: str):
    if not store.valid_id(project_id):
        return _bad("invalid_id", "Invalid project id.")
    cancelled = jobs.cancel_project(project_id)
    return {"removed": store.delete_project(project_id), "cancelled": cancelled}


@router.post("/cancel")
async def cancel_jobs(body: CancelBody):
    """onAccessReduced: stop the brief and snapshot jobs a person started on a project."""
    cancelled = [sid for sid in body.snapshotIds[:200] if store.valid_id(sid) and jobs.cancel(sid)]
    return {"cancelled": cancelled}
