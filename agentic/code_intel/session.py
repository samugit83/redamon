"""Which snapshot this run may read, bound once per run from the webapp's answer.

The browser never says a session is white-box: the WebSocket InitMessage carries no mode.
At the start of every run the agent asks `POST /api/internal/agent/testing-mode`, which
re-authorizes the run's person (`agent:white_box`, read fresh), checks the session row is
theirs and on this project, and names the pinned snapshot. The agent then verifies the
signed manifest against the database's manifestSha256 and binds the snapshot to the run's
task. Every node and Fireteam member task inherits the binding; every code tool reads its
root from here, never from an argument.

Fail closed: no answer, a refusal, or a manifest that does not verify leaves the session
white-box in name (the code it already read is still in its context) but binds no
snapshot, so the tools and the brief disappear and a one-line notice says why.
"""
from __future__ import annotations

import logging
import os
import threading
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from code_intel import white_box_enabled, store

logger = logging.getLogger(__name__)

WEBAPP_API_URL = os.environ.get("WEBAPP_API_URL", "http://webapp:3000")
MODE_TIMEOUT_S = 6.0


@dataclass(frozen=True)
class BoundSnapshot:
    project_id: str
    snapshot_id: str
    label: str
    commit_sha: str
    manifest_sha256: str
    files: int
    stack: tuple = ()
    brief_status: str = "none"
    brief_block: str = ""

    @property
    def root(self) -> Path:
        return store.snapshot_dir(self.project_id, self.snapshot_id)

    @property
    def src(self) -> Path:
        return self.root / "src"

    @property
    def sha7(self) -> str:
        return (self.commit_sha or self.manifest_sha256)[:7]

    def index(self) -> dict:
        return load_index(self.project_id, self.snapshot_id, self.manifest_sha256)


@dataclass(frozen=True)
class ModeState:
    """The run's testing mode. `snapshot` is None in black-box AND when white-box failed closed."""
    mode: str = "black_box"
    snapshot: Optional[BoundSnapshot] = None
    notice: str = ""
    #: Iterations the conversation had when its person switched it to white-box (the webapp's
    #: record): 0 = white-box from the start, more = a Grey-box upgrade, None = not reported.
    upgraded_after: Optional[int] = None


current_mode: ContextVar[ModeState] = ContextVar("current_code_mode", default=ModeState())

_index_cache: dict = {}
_index_lock = threading.Lock()


def load_index(project_id: str, snapshot_id: str, manifest_sha256: str) -> dict:
    key = (project_id, snapshot_id, manifest_sha256)
    with _index_lock:
        hit = _index_cache.get(key)
    if hit is not None:
        return hit
    data = store.read_json(store.snapshot_dir(project_id, snapshot_id) / "index.json", default={}) or {}
    with _index_lock:
        if len(_index_cache) > 16:
            _index_cache.clear()
        _index_cache[key] = data
    return data


def bound() -> Optional[BoundSnapshot]:
    """The snapshot this run may read, or None (black-box, switch off, or failed closed)."""
    if not white_box_enabled():
        return None
    return current_mode.get().snapshot


def mode() -> ModeState:
    return current_mode.get() if white_box_enabled() else ModeState()


def is_white_box() -> bool:
    """White-box by the session's mode, even when its snapshot could not be bound."""
    return white_box_enabled() and current_mode.get().mode == "white_box"


def bind(state: ModeState):
    return current_mode.set(state)


def reset(token) -> None:
    try:
        current_mode.reset(token)
    except Exception:
        pass


def _upgraded_after(data: dict) -> Optional[int]:
    v = data.get("upgradedAfterIterations")
    return max(0, int(v)) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _snapshot_from_answer(project_id: str, data: dict) -> ModeState:
    snap = data.get("snapshot") or {}
    after = _upgraded_after(data)
    sid = snap.get("id") or ""
    expected = snap.get("manifestSha256") or ""
    label = str(snap.get("label") or "source")[:120]
    try:
        manifest = store.read_manifest(project_id, sid, expected_hash=expected)
        store.verify_files(project_id, sid, manifest)
        store.verify_derived(project_id, sid)
    except store.SnapshotError as e:
        logger.warning("[white-box] snapshot %s does not verify: %s", sid, e.code)
        return ModeState("white_box", None, f"White-box code tools are off for this run: {e}", after)
    except OSError as e:
        logger.warning("[white-box] snapshot %s cannot be read: %s", sid, type(e).__name__)
        return ModeState("white_box", None, "White-box code tools are off for this run: the snapshot cannot be read.",
                         after)
    brief_path = store.snapshot_dir(project_id, sid) / "brief_block.txt"
    brief_block = ""
    if brief_path.is_file():
        try:
            brief_block = brief_path.read_text(encoding="utf-8")[:12000]
        except OSError:
            brief_block = ""
    idx = load_index(project_id, sid, expected)
    return ModeState("white_box", BoundSnapshot(
        project_id=project_id, snapshot_id=sid, label=label,
        commit_sha=str(manifest.get("commitSha") or ""), manifest_sha256=expected,
        files=int((manifest.get("stats") or {}).get("files") or 0),
        stack=tuple((idx.get("frameworks") or [])[:8]),
        brief_status="ready" if brief_block else str(snap.get("briefStatus") or "none"),
        brief_block=brief_block,
    ), upgraded_after=after)


async def fetch_mode(user_id: str, project_id: str, session_id: str, actor_id: Optional[str] = None) -> ModeState:
    """Ask the webapp for this session's mode. Never raises."""
    if not white_box_enabled() or not (user_id and project_id and session_id):
        return ModeState()
    key = os.environ.get("INTERNAL_API_KEY", "")
    if not key:
        return ModeState()
    import httpx

    body = {"userId": user_id, "projectId": project_id, "sessionId": session_id}
    if actor_id and actor_id != user_id:
        body["actorId"] = actor_id
    try:
        async with httpx.AsyncClient(timeout=MODE_TIMEOUT_S) as client:
            resp = await client.post(f"{WEBAPP_API_URL}/api/internal/agent/testing-mode", json=body,
                                     headers={"X-Internal-Key": key})
        data = resp.json() if resp.content else {}
    except Exception as e:
        # A session the webapp never answered for: black-box unless it is known white-box.
        logger.warning("[white-box] testing-mode unreachable (%s); code tools off for this run", type(e).__name__)
        return ModeState("unknown", None, "")
    if resp.status_code != 200 or not isinstance(data, dict):
        return ModeState()
    if data.get("mode") != "white_box":
        return ModeState()
    refused = data.get("refused")
    if isinstance(refused, dict):
        msg = str(refused.get("message") or "access to the project's source code was withdrawn")[:300]
        return ModeState("white_box", None, f"White-box code tools are off for this run: {msg}", _upgraded_after(data))
    # Hashing the snapshot's files can take a moment on a large one: never on the event loop.
    import asyncio

    return await asyncio.to_thread(_snapshot_from_answer, project_id, data)


async def bind_for_run(user_id: str, project_id: str, session_id: str, actor_id: Optional[str] = None):
    """Fetch and bind this run's mode in the CURRENT task. Returns the reset token."""
    state = await fetch_mode(user_id, project_id, session_id, actor_id)
    if state.mode == "white_box":
        logger.info("[white-box] session %s bound to snapshot %s (%s)", session_id,
                    state.snapshot.snapshot_id if state.snapshot else "-", "ok" if state.snapshot else "failed closed")
    return bind(state)
