"""The scan log archiver: saves every scan container's output under its project.

Each of the seven scan spawns names its entry first (`plan()`, which also makes
the entry's detail folder at Verbose or Debug, for the spawn to bind), then hands
the container to `track()`. One asyncio task then reads every tracked container
every POLL_INTERVAL_S, on its own single-thread executor (never the docker-op or
log-stream pools, so capture and status calls cannot starve each other), and
appends the new lines to the entry.
A container is finalized when the poll sees it exit, in `finalize_sync()` (which
`_discard` runs before every removal, on the caller's thread), or as
`interrupted` when it has vanished. Capture never depends on anyone having a
live drawer open.

Reads stream (`logs(stream=True, follow=False, timestamps=True)`), so a large log
is never held in memory. docker-py takes `since` in whole seconds, so each read
asks again for the last second already read, and a cursor of (the newest stamp
seen, how many lines carried it) drops what was already written: a plain `<=`
on the stamp would drop a later line that shares it.

After an orchestrator restart `adopt()` takes the labelled scan containers back
and resumes each entry from the stamp of its log file's last lines.

Only one archiver per process: the orchestrator runs one uvicorn worker, and the
archiver stays off when WEB_CONCURRENCY says otherwise.
"""
from __future__ import annotations

import asyncio
import calendar
import logging
import os
import re
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from docker.errors import APIError, NotFound

from . import layout, policy
from .writer import LogWriter

logger = logging.getLogger(__name__)

POLL_INTERVAL_S = 2.0
READ_BATCH_LINES = 1000
# A "line" that grows past this without a newline is written as it is, so one
# endless line cannot grow the buffer without bound.
MAX_PENDING_BYTES = 1024 * 1024
_WARN_INTERVAL_S = 60.0

EXITED = ("exited", "dead")
LIVE = ("running", "paused", "restarting")

# The run kind each spawn labels its container with (container_manager.run_labels).
KIND_GROUPS = {
    "full_recon": "recon",
    "partial_recon": "partial_recon",
    "ai_attack": "ai_attack",
    "gvm": "gvm",
    "github_hunt": "github_hunt",
    "supply_chain": "supply_chain",
    "trufflehog": "trufflehog",
}
# The name each kind's container starts with (the _get_*_container_name helpers
# of container_manager; tests/test_log_archiver.py pins the two together). A
# container whose name does not match its kind is never adopted: run labels are
# advisory, and a compromised recon container can have the broker create a
# container with any label.
KIND_PREFIXES = {
    "full_recon": "redamon-recon-",
    "partial_recon": "redamon-partial-recon-",
    "ai_attack": "redamon-ai-attack-",
    "gvm": "redamon-gvm-",
    "github_hunt": "redamon-github-hunt-",
    "supply_chain": "redamon-supply-chain-",
    "trufflehog": "redamon-trufflehog-",
}
# Kinds with no run id of their own (TruffleHog's is its source, repeated across
# runs): the spawn makes a log id, and the entry is named by it.
LOG_ID_KINDS = {"gvm", "github_hunt", "supply_chain", "trufflehog"}
# Kinds whose stem carries a tool (partial recon, AI attack) or a source (TruffleHog).
TOOL_KINDS = frozenset({"partial_recon", "ai_attack", "trufflehog"})


def register_kind(kind: str, group: str, name_prefix: str) -> None:
    """Archive a Core plugin's job kind. Before `adopt()`, which skips a kind it does not know."""
    if kind in KIND_GROUPS:
        raise ValueError(f"the run kind {kind} exists")
    KIND_GROUPS[kind] = group
    KIND_PREFIXES[kind] = name_prefix
    LOG_ID_KINDS.add(kind)


_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

# Where the AI attack scanner writes garak's reports, one folder per run id.
AI_ATTACK_OUTPUT_ROOT = "/app/ai_attack_surface_scan/output"
ARTIFACT_SUFFIXES = (".report.jsonl", ".hitlog.jsonl")
MAX_ARTIFACTS = 200


def _cm():
    # The stamp helpers and the label names live in container_manager, which
    # imports this package, so it is imported at call time.
    import container_manager
    return container_manager


def make_stem(kind: str, started: datetime, ident: str, tool: Optional[str] = None) -> str:
    parts = [layout.utc_stamp(started)]
    if kind in TOOL_KINDS:
        parts.append(layout.safe_part(tool or "unknown"))
    parts.append(layout.safe_part(ident))
    return "_".join(parts)


def _ids(kind: str, ident: str, tool: Optional[str]) -> dict:
    if kind in LOG_ID_KINDS:
        return {"run_id": tool if kind == "trufflehog" else None, "log_id": ident}
    return {"run_id": ident, "log_id": None}


def exit_status(exit_code, stopping: bool) -> str:
    """A deliberate stop reads `stopped` whatever the code: recon exits 143,
    GVM turns the SIGTERM into a KeyboardInterrupt and exits 130, GitHub hunt
    catches it and may exit 0, and the grace's SIGKILL is 137."""
    if stopping:
        return "stopped"
    return "completed" if exit_code == 0 else "failed"


def _since_seconds(key: str) -> Optional[int]:
    if not key:
        return None
    try:
        return calendar.timegm(time.strptime(key[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None


def _docker_time(value) -> Optional[datetime]:
    """A Docker State time, or None for an absent or zero ("0001-...") one."""
    if not isinstance(value, str) or len(value) < 19 or value.startswith("0001-"):
        return None
    try:
        return datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _name(container) -> Optional[str]:
    name = getattr(container, "name", None)
    return name if isinstance(name, str) else None


def _cursor_from_tail(lines) -> tuple:
    """(newest stamp key, how many lines carry it) among a log's last lines."""
    stamp_key = _cm()._stamp_key
    top, count = "", 0
    for line in lines:
        key = stamp_key(line.partition(" ")[0])
        if key is None:
            continue
        if key > top:
            top, count = key, 1
        elif key == top:
            count += 1
    return top, count


def _driver_cannot_read(err: APIError) -> bool:
    return getattr(err, "status_code", None) == 501 or "does not support reading" in str(err)


@dataclass(frozen=True)
class EntryPlan:
    """A scan's entry, named before its container exists, so the spawn can bind
    the entry's detail folder and tell the scan its level. Built by
    LogArchiver.plan; NO_ENTRY when nothing will be archived."""
    kind: Optional[str] = None
    project_id: Optional[str] = None
    run_id: Optional[str] = None
    tool: Optional[str] = None
    group: Optional[str] = None
    stem: Optional[str] = None
    started: Optional[datetime] = None
    enabled: bool = False
    # What the scan is told: `normal` unless its detail folder is bound.
    level: str = "normal"
    # The detail folder's path on the Docker host; empty when none is bound.
    detail_host_path: str = ""

    @property
    def detail(self) -> str:
        return "raw" if self.detail_host_path else "none"

    @property
    def environment(self) -> dict:
        if not self.detail_host_path:
            return {"REDAMON_LOG_LEVEL": "normal"}
        return {"REDAMON_LOG_LEVEL": self.level,
                "REDAMON_DETAIL_DIR": layout.DETAIL_MOUNT,
                "LOGS_DETAIL_MAX_FILE_MB": str(layout.detail_max_file_mb()),
                "LOGS_DETAIL_MAX_RUN_MB": str(layout.detail_max_run_mb())}

    @property
    def volumes(self) -> dict:
        if not self.detail_host_path:
            return {}
        return {self.detail_host_path: {"bind": layout.DETAIL_MOUNT, "mode": "rw"}}

    def matches(self, kind: str, project_id: str, run_id: str) -> bool:
        return self.stem is not None and (self.kind, self.project_id, self.run_id) == \
            (kind, project_id, run_id)


NO_ENTRY = EntryPlan()


class _Tracked:
    __slots__ = ("container", "kind", "project_id", "group", "stem", "writer",
                 "last_key", "n_at_last_key", "stopping", "done", "detail")

    def __init__(self, container, kind, project_id, group, stem, writer,
                 last_key: str = "", n_at_last_key: int = 0):
        self.container = container
        self.kind = kind
        self.project_id = project_id
        self.group = group
        self.stem = stem
        self.writer = writer
        self.last_key = last_key
        self.n_at_last_key = n_at_last_key
        self.stopping = False
        self.done = False
        self.detail = writer.meta().get("detail") == "raw"

    @property
    def entry_id(self) -> str:
        return f"{self.group}/{self.stem}"

    def lock(self):
        return layout.entry_lock(self.project_id, self.group, self.stem)


class LogArchiver:
    def __init__(self, client, root: str, *, host_root: str = "",
                 interval: float = POLL_INTERVAL_S):
        self.client = client
        self.root = root
        # The root's path on the Docker host, for binding a run's detail folder
        # into a scan container (phase 4). Empty when it could not be detected.
        self.host_root = host_root
        self.interval = interval
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="log-archive")
        self._tracked: dict = {}
        self._registry = threading.Lock()
        self._task: Optional[asyncio.Task] = None
        self._last_warnings: dict = {}
        # Set when an entry with detail ends, for the sweeper's next one-minute look.
        self._detail_ended = threading.Event()

    # --- Who is tracked ------------------------------------------------------------

    def _snapshot(self) -> list:
        with self._registry:
            return list(self._tracked.values())

    def _lookup(self, container) -> Optional[_Tracked]:
        cid = getattr(container, "id", None)
        with self._registry:
            return self._tracked.get(cid)

    def _forget(self, t: _Tracked) -> None:
        with self._registry:
            for cid, other in list(self._tracked.items()):
                if other is t:
                    del self._tracked[cid]

    def is_tracked(self, project_id: str, group: str, stem: str) -> bool:
        return any(t.project_id == project_id and t.group == group and t.stem == stem
                   for t in self._snapshot())

    def tracked_ids(self, project_id: Optional[str] = None) -> set:
        """The ids (`<group>/<stem>`) of the entries a live container still
        writes, of one project or of all."""
        return {t.entry_id for t in self._snapshot()
                if project_id is None or t.project_id == project_id}

    def detail_running(self) -> bool:
        """A tracked scan writes a detail folder: the sweeper redacts it once the
        scan ends, so it checks every minute meanwhile."""
        return any(t.detail and not t.done for t in self._snapshot())

    def take_detail_ended(self) -> bool:
        """An entry with detail ended since the last call. A scan shorter than
        the sweeper's minute is neither running nor waiting at its next look,
        so without this it would wait for the hourly sweep."""
        if self._detail_ended.is_set():
            self._detail_ended.clear()
            return True
        return False

    def live_runs(self) -> Optional[dict]:
        """{project id: run ids} of every labelled scan container Docker lists as
        live now (running, paused or restarting), or None when Docker cannot be
        asked. The sweeper never redacts the detail of a live run, whether or not
        this archive tracks it. Broker-owned containers count too: a wrong label
        only delays a redaction."""
        cm = _cm()
        try:
            listed = self.client.containers.list(
                all=True, filters={"label": cm.RUN_KIND_LABEL, "status": list(LIVE)},
                ignore_removed=True)
        except Exception as e:  # noqa: BLE001
            self._warn("live-runs", f"[logs] could not list the live scan containers ({e}); "
                                    f"no detail is redacted until they can be")
            return None
        runs: dict = {}
        for container in listed:
            labels = getattr(container, "labels", None) or {}
            pid, run_id = labels.get(cm.RUN_PROJECT_LABEL), labels.get(cm.RUN_ID_LABEL)
            if isinstance(pid, str) and isinstance(run_id, str):
                runs.setdefault(pid, set()).add(run_id)
        return runs

    # --- Spawn, stop, removal --------------------------------------------------------

    def plan(self, kind: str, project_id: str, run_id: str, *, tool: Optional[str] = None,
             owner_uid: Optional[int] = None) -> EntryPlan:
        """Name a scan's entry before its container is spawned. At Verbose or
        Debug, and only when the logs root's host path is known, make the
        entry's empty detail folder (given to `owner_uid` for a scan that runs as
        that non-root user) so the spawn binds it: Docker would otherwise create a
        missing bind source itself, root-owned and empty. In every other case the
        scan runs at `normal` with nothing bound. Hand the result to track().
        Never raises."""
        group = KIND_GROUPS.get(kind)
        if group is None or not layout.valid_pid(project_id) \
                or not isinstance(run_id, str) or not _ID_RE.fullmatch(run_id):
            return NO_ENTRY
        gp = policy.group_policy(project_id, group)
        started = datetime.now(timezone.utc)
        base = {"kind": kind, "project_id": project_id, "run_id": run_id, "tool": tool,
                "group": group, "stem": make_stem(kind, started, run_id, tool),
                "started": started, "enabled": gp.enabled}
        if not gp.enabled or gp.level not in layout.DETAIL_LEVELS:
            return EntryPlan(**base)
        if not self.host_root:
            self._warn("detail-host", f"[logs] the host path of {layout.LOGS_MOUNT} is unknown: "
                                      f"Verbose and Debug scans run at normal, with no detail "
                                      f"folder (set LOGS_PATH for the recon-orchestrator)")
            return EntryPlan(**base)
        try:
            layout.make_detail_dir(self.root, project_id, group, base["stem"], owner_uid=owner_uid)
        except OSError as e:
            self._warn("detail-dir", f"[logs] could not make a detail folder for a {kind} scan "
                                     f"of {project_id} ({e}); it runs at normal")
            return EntryPlan(**base)
        host = _cm().join_host_path(self.host_root, *layout.entry_dir_parts(project_id, group),
                                    f"{base['stem']}{layout.DETAIL_SUFFIX}")
        return EntryPlan(**base, level=gp.level, detail_host_path=host)

    def track(self, container, kind: str, project_id: str, run_id: str,
              actor_user_id: Optional[str] = None, *, tool: Optional[str] = None,
              plan: Optional[EntryPlan] = None) -> Optional[str]:
        """Start saving a just-spawned scan container's output. `run_id` is the
        run's id, or the log id the spawn made for the kinds that have none
        (LOG_ID_KINDS); `tool` is the partial or AI attack tool, or TruffleHog's
        source. `plan` is what plan() gave the spawn: the entry keeps its stem,
        its policy decision, the level the scan was told and whether a detail
        folder was bound. Without one the entry is named now, at the policy's
        level, with no detail. Nothing is tracked when the group is off. Touches
        no disk: the entry is opened by the next poll. Returns the entry's id,
        or None."""
        group = KIND_GROUPS.get(kind)
        cid = getattr(container, "id", None)
        if group is None or not cid or not layout.valid_pid(project_id) \
                or not isinstance(run_id, str) or not _ID_RE.fullmatch(run_id):
            self._warn("track", f"[logs] not archiving a {kind} container: kind, project or run id "
                                f"is not one the archive can name")
            return None
        if plan is not None and plan.matches(kind, project_id, run_id):
            if not plan.enabled:
                return None
            started, stem, level, detail = plan.started, plan.stem, plan.level, plan.detail
        else:
            gp = policy.group_policy(project_id, group)
            if not gp.enabled:
                return None
            started = datetime.now(timezone.utc)
            stem, level, detail = make_stem(kind, started, run_id, tool), gp.level, "none"
        meta = {"kind": kind, **_ids(kind, run_id, tool), "container": _name(container),
                "actor_user_id": actor_user_id or None, "level": level, "detail": detail,
                "started_at": layout.iso_utc(started)}
        t = _Tracked(container, kind, project_id, group, stem,
                     LogWriter(self.root, project_id, group, stem, meta=meta))
        with self._registry:
            existing = self._tracked.get(cid)
            if existing is not None:
                return existing.entry_id
            self._tracked[cid] = t
        return t.entry_id

    def mark_stopping(self, container) -> None:
        """The container is being stopped on purpose: its end then reads
        `stopped`, whatever its exit code. Never raises."""
        try:
            t = self._lookup(container)
            if t is not None:
                t.stopping = True
        except Exception:  # noqa: BLE001
            pass

    def finalize_sync(self, container) -> None:
        """One last read, then the exit code, OOM flag and status, and the entry
        stops being tracked. Runs on the caller's thread, right before the
        container is removed. A no-op for a container that is not tracked (tool
        containers, sidecars, CodeFix sandboxes) or already finalized. Never raises."""
        try:
            t = self._lookup(container)
            if t is None:
                return
            with t.lock():
                if t.done:
                    return
                t.writer.open()
                try:
                    t.container.reload()
                except NotFound:
                    self._finalize_locked(t, gone=True)
                    return
                except APIError as e:
                    self._warn("inspect", f"[logs] could not inspect {t.entry_id} before its removal: {e}")
                try:
                    self._read_new(t, final=True)
                except NotFound:
                    self._finalize_locked(t, gone=True)
                    return
                except APIError as e:
                    self._read_failed(t, e)
                self._finalize_locked(t)
        except Exception as e:  # noqa: BLE001 - a removal must never fail on the archive
            self._warn("finalize", f"[logs] could not finalize a scan log: {type(e).__name__}: {e}")

    def untrack_project(self, project_id: str) -> list:
        """Stop tracking every entry of a project whose logs are being deleted,
        without writing to them again. Returns their ids."""
        ids = []
        for t in [t for t in self._snapshot() if t.project_id == project_id]:
            with t.lock():
                t.done = True
                t.writer.close()
            self._forget(t)
            ids.append(t.entry_id)
        return ids

    # --- The poll ---------------------------------------------------------------------

    def tick(self) -> None:
        """One pass over every tracked container. Blocking: runs on `executor`."""
        for t in self._snapshot():
            try:
                self._poll_one(t)
            except Exception as e:  # noqa: BLE001 - one entry must not stop the others
                self._warn("poll", f"[logs] poll of {t.entry_id} failed: {type(e).__name__}: {e}")

    def _poll_one(self, t: _Tracked) -> None:
        with t.lock():
            if t.done:
                return
            t.writer.open()
            try:
                t.container.reload()
            except NotFound:
                self._finalize_locked(t, gone=True)
                return
            except APIError as e:
                self._warn("inspect", f"[logs] could not inspect {t.entry_id}: {e}")
                return
            exited = getattr(t.container, "status", None) in EXITED
            try:
                self._read_new(t, final=exited)
            except NotFound:
                self._finalize_locked(t, gone=True)
                return
            except APIError as e:
                self._read_failed(t, e)
                if not exited:
                    return
            if exited:
                self._finalize_locked(t)
                return
            t.writer.write_meta()

    def _read_failed(self, t: _Tracked, err: APIError) -> None:
        if _driver_cannot_read(err):
            t.writer.mark_unavailable("the container's log driver cannot be read back")
        else:
            self._warn("read", f"[logs] could not read {t.entry_id}: {err}")

    def _read_new(self, t: _Tracked, *, final: bool) -> None:
        """Append the lines the container wrote since the cursor. On a final read
        (the container has exited) a last line with no newline is complete;
        otherwise it is left for the next read, which will see it whole."""
        if t.writer.truncated or t.writer.unavailable:
            return
        stamp_key = _cm()._stamp_key
        kwargs = {"stream": True, "follow": False, "timestamps": True}
        since = _since_seconds(t.last_key)
        if since is not None:
            kwargs["since"] = since
        k0, n0 = t.last_key, t.n_at_last_key
        state = {"eq_seen": 0, "top": "", "top_count": 0, "prev_kept": not k0}
        batch: list = []

        def handle(raw: bytes) -> None:
            line = raw.decode("utf-8", "replace")
            if line.endswith("\r"):
                line = line[:-1]
            stamp, _, text = line.partition(" ")
            key = stamp_key(stamp)
            if key is None:
                # Belongs with the stamped line before it: kept or skipped with it.
                if state["prev_kept"]:
                    batch.append((None, line))
                return
            if key < k0:
                keep = False
            elif key == k0:
                state["eq_seen"] += 1
                keep = state["eq_seen"] > n0
            else:
                keep = True
            if key > state["top"]:
                state["top"], state["top_count"] = key, 1
            elif key == state["top"]:
                state["top_count"] += 1
            state["prev_kept"] = keep
            if keep:
                batch.append((stamp, text))

        stream = t.container.logs(**kwargs)
        pending = b""
        try:
            for chunk in stream:
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                pending += chunk
                if b"\n" in chunk:
                    *complete, pending = pending.split(b"\n")
                    for raw in complete:
                        handle(raw)
                if len(pending) > MAX_PENDING_BYTES:
                    handle(pending)
                    pending = b""
                if len(batch) >= READ_BATCH_LINES:
                    t.writer.append(batch)
                    batch.clear()
            if pending and final:
                handle(pending)
        finally:
            if batch:
                t.writer.append(batch)
            # Every handled line was written (or dropped by the cap), so the
            # cursor moves past them even when the read stopped half way.
            if state["top"] > k0:
                t.last_key, t.n_at_last_key = state["top"], state["top_count"]
            elif state["top"] and state["top"] == k0:
                t.n_at_last_key = max(n0, state["top_count"])
            close = getattr(stream, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001
                    pass

    def _finalize_locked(self, t: _Tracked, *, gone: bool = False) -> None:
        if gone:
            status, exit_code, oom, finished = "interrupted", None, None, None
        else:
            attrs = getattr(t.container, "attrs", None) or {}
            st = attrs.get("State") if isinstance(attrs, dict) else None
            st = st if isinstance(st, dict) else {}
            if (st.get("Status") or getattr(t.container, "status", None)) in LIVE:
                # Removed by force while it still ran.
                status, exit_code, oom, finished = "stopped", None, None, None
            else:
                exit_code = st.get("ExitCode")
                oom = st.get("OOMKilled") is True
                status = exit_status(exit_code, t.stopping)
                finished = _docker_time(st.get("FinishedAt"))
        artifacts = self._artifacts(t) if t.group == "ai_attack" else None
        t.writer.finalize(status, exit_code=exit_code, oom_killed=oom,
                          finished_at=finished, artifacts=artifacts)
        t.done = True
        self._forget(t)
        if t.detail:
            self._detail_ended.set()

    def _artifacts(self, t: _Tracked) -> list:
        """garak's report and hit log of an AI attack run, relative to the
        scanner's output root. Listed, never copied. The scan container writes
        that folder, so the walk holds a descriptor per folder and lists regular
        files only: a planted link is neither followed nor listed, nor is a name
        outside the safe characters (layout.safe_name), nor anything under one."""
        run_id = t.writer.meta().get("run_id")
        if not isinstance(run_id, str) or not _ID_RE.fullmatch(run_id):
            return []
        root = AI_ATTACK_OUTPUT_ROOT
        found = []
        try:
            for dirpath, dirs, files, dir_fd in os.fwalk(os.path.join(root, run_id),
                                                         follow_symlinks=False):
                dirs[:] = sorted(d for d in dirs if layout.safe_name(d))
                for name in sorted(files):
                    if not name.endswith(ARTIFACT_SUFFIXES) or not layout.safe_name(name):
                        continue
                    try:
                        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode):
                        found.append(os.path.relpath(os.path.join(dirpath, name), root)
                                     .replace(os.sep, "/"))
                        if len(found) >= MAX_ARTIFACTS:
                            return found
        except OSError:
            pass
        return found

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                await loop.run_in_executor(self.executor, self.tick)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - the loop must outlive one bad tick
                self._warn("tick", f"[logs] archiver tick failed: {type(e).__name__}: {e}")
            await asyncio.sleep(self.interval)

    def start(self) -> asyncio.Task:
        """Start the poll loop on the running event loop."""
        if self._task is None or self._task.done():
            self._task = asyncio.get_running_loop().create_task(self._run())
        return self._task

    async def stop(self) -> None:
        """Stop the poll loop, flush every entry still tracked, and let go."""
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        try:
            await asyncio.get_running_loop().run_in_executor(self.executor, self.flush_all)
        finally:
            self.executor.shutdown(wait=False)
            uninstall(self)

    def flush_all(self) -> None:
        """At shutdown: one last read and a meta write per tracked container.
        The entries stay `running`, for the next start to adopt. Blocking."""
        for t in self._snapshot():
            try:
                with t.lock():
                    if t.done:
                        continue
                    t.writer.open()
                    try:
                        self._read_new(t, final=False)
                    except (NotFound, APIError) as e:
                        self._warn("flush", f"[logs] last read of {t.entry_id} failed: {e}")
                    t.writer.write_meta(force=True)
                    t.writer.close()
            except Exception as e:  # noqa: BLE001
                self._warn("flush", f"[logs] could not flush {t.entry_id}: {type(e).__name__}: {e}")

    # --- Adoption ---------------------------------------------------------------------

    def adopt(self) -> dict:
        """At startup, before anything can remove a scan container: take back the
        labelled scan containers, resume each entry where its log file ends, and
        turn every `running` meta left without a container `interrupted`.
        Blocking; run it on `executor`."""
        cm = _cm()
        summary = {"resumed": 0, "created": 0, "skipped": 0, "interrupted": 0}
        try:
            listed = self.client.containers.list(all=True, filters={"label": cm.RUN_KIND_LABEL})
        except Exception as e:  # noqa: BLE001
            # Without the listing nothing can tell a live entry from a dead one,
            # so none is marked interrupted.
            logger.warning(f"[logs] adoption skipped, containers could not be listed: {e}")
            return summary
        for container in listed:
            try:
                summary[self._adopt_one(container)] += 1
            except Exception as e:  # noqa: BLE001
                summary["skipped"] += 1
                logger.warning(f"[logs] could not adopt {_name(container)}: {type(e).__name__}: {e}")
        summary["interrupted"] = self._interrupt_stale()
        return summary

    def _adopt_one(self, container) -> str:
        cm = _cm()
        labels = getattr(container, "labels", None) or {}
        if cm.BROKER_OWNED_LABEL in labels:
            return "skipped"
        kind = labels.get(cm.RUN_KIND_LABEL)
        group = KIND_GROUPS.get(kind)
        if group is None or not (_name(container) or "").startswith(KIND_PREFIXES[kind]):
            return "skipped"
        project_id, run_id = labels.get(cm.RUN_PROJECT_LABEL), labels.get(cm.RUN_ID_LABEL)
        if not layout.valid_pid(project_id) or not isinstance(run_id, str) \
                or not _ID_RE.fullmatch(run_id):
            return "skipped"
        if self._lookup(container) is not None:
            return "skipped"
        found = self._find_entry(project_id, group, run_id)
        if found is not None:
            # Resumed whatever the group's switch says now: the switch decides
            # new entries, and an entry left untracked while its scan runs would
            # look finished to the sweeper, which would redact a detail folder
            # the scan still writes into.
            stem, meta = found
            if meta is not None and meta.get("status") != "running":
                return "skipped"
            outcome = "resumed"
            meta = meta or {"kind": kind, **_ids(kind, run_id, None), "container": _name(container)}
        elif getattr(container, "status", None) not in LIVE \
                or not policy.group_policy(project_id, group).enabled:
            # A finished container with no entry may be one whose log a person
            # deleted while it waited for its status poll to remove it: a new
            # entry would bring the deleted log back.
            return "skipped"
        else:
            attrs = getattr(container, "attrs", None) or {}
            st = attrs.get("State") if isinstance(attrs, dict) else None
            started = (_docker_time((st or {}).get("StartedAt")) if isinstance(st, dict) else None) \
                or _docker_time(attrs.get("Created") if isinstance(attrs, dict) else None) \
                or datetime.now(timezone.utc)
            stem = make_stem(kind, started, run_id, None)
            outcome = "created"
            meta = {"kind": kind, **_ids(kind, run_id, None), "container": _name(container),
                    "level": policy.group_policy(project_id, group).level,
                    "started_at": layout.iso_utc(started)}
        t = _Tracked(container, kind, project_id, group, stem,
                     LogWriter(self.root, project_id, group, stem, meta=meta))
        with t.lock():
            if outcome == "resumed":
                t.last_key, t.n_at_last_key = _cursor_from_tail(t.writer.resume())
            if not t.writer.open():
                return "skipped"
            t.writer.write_meta(force=True)
        with self._registry:
            self._tracked.setdefault(container.id, t)
        return outcome

    def _find_entry(self, project_id: str, group: str, run_id: str) -> Optional[tuple]:
        """The newest entry of a group whose stem ends with the run's id, with
        its meta (None when missing or unreadable), or None."""
        suffix = f"_{run_id}"
        try:
            dir_fd = layout.open_entry_dir(self.root, project_id, group)
        except OSError:
            return None
        try:
            stems = set()
            for name in os.listdir(dir_fd):
                for ext in (".meta.json", ".log"):
                    if name.endswith(ext):
                        stem = name[:-len(ext)]
                        if stem.endswith(suffix) and layout.valid_stem(stem):
                            stems.add(stem)
            if not stems:
                return None
            stem = max(stems)
            return stem, layout.read_json_nofollow(dir_fd, f"{stem}.meta.json")
        finally:
            os.close(dir_fd)

    def _interrupt_stale(self) -> int:
        """Every scan entry whose meta still says `running` but that no live
        container writes any more becomes `interrupted`."""
        changed = 0
        try:
            projects_fd = layout.open_dir_nofollow(self.root, ("projects",))
        except OSError:
            return 0
        try:
            for project_id in sorted(os.listdir(projects_fd)):
                if not layout.valid_pid(project_id):
                    continue
                for group in layout.SCAN_GROUPS:
                    try:
                        dir_fd = layout.open_dir_nofollow(projects_fd, (project_id, group))
                    except OSError:
                        continue
                    try:
                        changed += self._interrupt_stale_in(dir_fd, project_id, group)
                    finally:
                        os.close(dir_fd)
        finally:
            os.close(projects_fd)
        return changed

    def _interrupt_stale_in(self, dir_fd: int, project_id: str, group: str) -> int:
        changed = 0
        for name in sorted(os.listdir(dir_fd)):
            if not name.endswith(".meta.json"):
                continue
            stem = name[:-len(".meta.json")]
            if not layout.valid_stem(stem) or self.is_tracked(project_id, group, stem):
                continue
            with layout.entry_lock(project_id, group, stem):
                meta = layout.read_json_nofollow(dir_fd, name)
                if not meta or meta.get("status") != "running":
                    continue
                try:
                    st = os.stat(f"{stem}.log", dir_fd=dir_fd, follow_symlinks=False)
                    meta["bytes"] = st.st_size
                    finished = datetime.fromtimestamp(st.st_mtime, timezone.utc)
                except OSError:
                    finished = None
                meta["status"] = "interrupted"
                meta["finished_at"] = layout.iso_utc(finished)
                try:
                    layout.write_json_atomic(dir_fd, name, meta, root=self.root)
                    changed += 1
                except OSError as e:
                    self._warn("interrupt", f"[logs] could not mark {group}/{stem} interrupted: {e}")
        return changed

    # --- Warnings ---------------------------------------------------------------------

    def _warn(self, kind: str, message: str) -> None:
        now = time.monotonic()
        if now - self._last_warnings.get(kind, float("-inf")) >= _WARN_INTERVAL_S:
            self._last_warnings[kind] = now
            logger.warning(message)


# --- The process's archiver -------------------------------------------------------------

_current: Optional[LogArchiver] = None


def current() -> Optional[LogArchiver]:
    """The running archiver, or None when the archive is off."""
    return _current


def install(archiver: LogArchiver) -> None:
    global _current
    _current = archiver


def uninstall(archiver: Optional[LogArchiver] = None) -> None:
    global _current
    if archiver is None or _current is archiver:
        _current = None


def _single_worker() -> bool:
    raw = (os.environ.get("WEB_CONCURRENCY") or "").strip()
    try:
        return (int(raw) if raw else 1) <= 1
    except ValueError:
        return True


_UNSET = object()


async def start(client, *, root=_UNSET, host_root: str = "",
                reference: str = "/app/recon") -> Optional[LogArchiver]:
    """Repair the root's owner, adopt the scan containers already running, then
    start the poll loop, and make the archiver current. Returns None (and the
    archive stays off) when the logs root is not mounted, or when more than one
    worker would run an archiver each over the same files."""
    if not _single_worker():
        logger.error("[logs] WEB_CONCURRENCY is above 1: the scan log archiver stays off, "
                     "because each worker would archive every scan into the same files")
        return None
    root = layout.LOGS_ROOT if root is _UNSET else root
    if root is None:
        logger.warning(f"[logs] {layout.LOGS_MOUNT} is not mounted: scan logs are not saved. "
                       f"Add './logs:{layout.LOGS_MOUNT}:rw' to the recon-orchestrator volumes.")
        return None
    archiver = LogArchiver(client, root, host_root=host_root)
    # Before adoption, which asks each scan's group policy too. Only a running archive
    # (and the sweeper beside it) consults the policies, so only it installs the fetch.
    policy.set_fetcher(policy.fetch_from_webapp)
    loop = asyncio.get_running_loop()
    try:
        await loop.run_in_executor(archiver.executor, layout.repair_root_owner, root, reference)
        summary = await loop.run_in_executor(archiver.executor, archiver.adopt)
        logger.info(f"[logs] scan log archiver adopted: {summary}")
    except Exception as e:  # noqa: BLE001 - capture of new scans still works
        logger.warning(f"[logs] scan log adoption failed: {type(e).__name__}: {e}")
    install(archiver)
    archiver.start()
    return archiver
