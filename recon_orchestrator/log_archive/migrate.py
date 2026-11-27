"""The one-time move of the agent's old flat logs into the logs root (LOGS_MANAGEMENT §11).

Before the logs root the agent wrote everything flat in agentic/logs:
`agent.<sid>.log` (rotated `.1`…`.N`), `agent.<sid>.events.jsonl` (rotated
too), and `agent.log` / `agent.events.jsonl` for the records of no session. The
orchestrator mounts that folder at /app/legacy-agent-logs for one release and,
once, in a background task at startup:

- asks the webapp which project each session belongs to (batches of 500),
  retrying every RETRY_S until it answers;
- moves a mapped session to projects/<pid>/agent/<sid>/ as session.log (rotated
  suffixes kept) and events.jsonl, with `migrated: true` and `migrated_at` in
  its meta.json, and an unmapped one to unassigned/agent/<sid>/ with `moved_at`
  as well, so retention empties it 30 days after the upgrade;
- moves the session-less files to system/agent/legacy/, and with them the
  `triage.<logId>.log*` and `codefix.<sid>.log*` that the agent writes in this
  folder when the logs root is not writable (its flat fallback);
- names a mapped session's folder `layout.route_key(sid)`, as the agent names it,
  always; a key-shaped name (`h--` and 40 hex) is never asked about and goes to
  unassigned/agent/<name>/ as it is;
- leaves everything else alone: the MCP presets keep their data there
  (mcp_memory.json, sandbox/, a SQLite file);
- writes the marker <root>/.migrated-agent-logs-v1, after which a run is a no-op.

The two folders are different mounts, so a rename fails with EXDEV: each file is
copied to a temp name beside its destination, fsynced, put in place without
overwriting, and only then unlinked from the source. The live agent may already
have written a session's folder, so a taken name gets a `.legacy` infix
(session.legacy.log, events.legacy.jsonl). A run cut short resumes file by file:
a destination identical to its source only needs the source removed. The agent
writes both folders and this process runs as root, so every path is opened by
descriptor and no link is followed or copied.
"""
from __future__ import annotations

import asyncio
import errno
import logging
import os
import re
import secrets
import stat
import time
from datetime import datetime, timezone
from typing import Callable, Optional

from . import layout, service, webapp

logger = logging.getLogger(__name__)

LEGACY_DIR = "/app/legacy-agent-logs"
MARKER = ".migrated-agent-logs-v1"
RETRY_S = 60.0
MAX_LEGACY_NAMES = 99

# The old PerSessionRoutingHandler named a session `_SAFE.sub("_", sid)[:120]`, so
# a session id holds no dot: `agent.log.1` is the rotated session-less log, never
# a session called `log`.
_SID = r"(?P<sid>[A-Za-z0-9_-]{1,120})"
_SUFFIX = r"(?P<suffix>\.[1-9][0-9]{0,5})?"
_SESSION_LOG = re.compile(rf"^agent\.{_SID}\.log{_SUFFIX}$")
_SESSION_EVENTS = re.compile(rf"^agent\.{_SID}\.events\.jsonl{_SUFFIX}$")
_SESSIONLESS = re.compile(r"^agent\.(?:log|events\.jsonl)(?:\.[1-9][0-9]{0,5})?$")
# The agent's flat fallback for a Triage or CodeFix run (`<stream>.<key>.log`,
# agentic/logging_config.py `_RouteBook.target`): one run's log, with no project
# in its name, so it can only go to the legacy folder.
_FLAT_RUN = re.compile(r"^(?:triage|codefix)\.[A-Za-z0-9_-]{1,160}\.log(?:\.[1-9][0-9]{0,5})?$")
# A key-shaped name: the new agent's flat fallback writes route_key(raw), whose raw
# id is lost, and an older agent wrote a raw id of that very shape as it was. The
# webapp's lookup matches raw ids, so asking about such a name could file one
# conversation's log under another id's key: it goes to unassigned/ unasked.
_KEY_NAME = re.compile(rf"^{re.escape(layout.ROUTE_KEY_PREFIX)}[0-9a-f]{{40}}$")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_NO_HARD_LINKS = {errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EMLINK, errno.EXDEV}


def classify(name: str) -> Optional[tuple]:
    """(None, name) for a file bound for system/agent/legacy/, (sid, destination
    name) for a session's, None for anything else (left alone)."""
    if _SESSIONLESS.fullmatch(name) or _FLAT_RUN.fullmatch(name):
        return None, name
    for pattern, base in ((_SESSION_LOG, service.SESSION_LOG), (_SESSION_EVENTS, "events.jsonl")):
        m = pattern.fullmatch(name)
        if m is not None:
            return m.group("sid"), base + (m.group("suffix") or "")
    return None


def legacy_names(name: str):
    """`name`, then the same with a `.legacy` infix, then numbered ones."""
    base, _dot, rest = name.partition(".")
    yield name
    yield f"{base}.legacy.{rest}"
    for n in range(2, MAX_LEGACY_NAMES + 1):
        yield f"{base}.legacy{n}.{rest}"


def _iso(epoch: float) -> str:
    return layout.iso_utc(datetime.fromtimestamp(epoch, timezone.utc))


class _Run:
    def __init__(self, root: str, root_fd: int, src_fd: int, clock: Callable[[], float]):
        self.root = root
        self.root_fd = root_fd
        self.src_fd = src_fd
        self.now = _iso(clock())
        self.summary = {"sessions": 0, "unassigned": 0, "system": 0, "files": 0,
                        "already": 0, "errors": 0, "case_clashes": 0}

    def _failed(self, what: str, err: Exception) -> None:
        if not self.summary["errors"]:
            logger.warning(f"[logs] migration: could not move {what}: {type(err).__name__}: {err}")
        self.summary["errors"] += 1

    # --- Moving one file ---------------------------------------------------------

    def _dest(self, parts: tuple) -> int:
        return layout.open_dir_nofollow(
            self.root_fd, parts, create=True,
            on_create=lambda fd: layout.chown_to_root_owner(fd, root=self.root))

    @staticmethod
    def _same(src: int, dst_fd: int, name: str, size: int) -> bool:
        fd = service.open_file(dst_fd, name)
        if fd is None:
            return False
        try:
            if os.fstat(fd).st_size != size:
                return False
            pos = 0
            while pos < size:
                a = os.pread(src, service.CHUNK, pos)
                if not a or a != os.pread(fd, len(a), pos):
                    return False
                pos += len(a)
            return True
        finally:
            os.close(fd)

    @staticmethod
    def _place(dst_fd: int, tmp: str, name: str) -> str:
        """Give the finished copy the first free name, never replacing one: a
        hard link fails on a taken name where a rename would overwrite it."""
        for cand in legacy_names(name):
            try:
                os.link(tmp, cand, src_dir_fd=dst_fd, dst_dir_fd=dst_fd, follow_symlinks=False)
            except FileExistsError:
                continue
            except OSError as e:
                if e.errno not in _NO_HARD_LINKS:
                    raise
                # A filesystem without hard links: a rename after a check.
                if service.lstat_at(dst_fd, cand) is not None:
                    continue
                os.rename(tmp, cand, src_dir_fd=dst_fd, dst_dir_fd=dst_fd)
                return cand
            os.unlink(tmp, dir_fd=dst_fd)
            return cand
        raise FileExistsError(errno.EEXIST, f"no free name for {name}")

    def move(self, src_name: str, dst_fd: int, dst_name: str) -> Optional[str]:
        """Copy, fsync, place, then unlink the source. Returns the name used, or
        None when the source is no regular file (left alone). Raises OSError."""
        src = service.open_file(self.src_fd, src_name)
        if src is None:
            return None
        tmp = f".migrate.{dst_name}.{secrets.token_hex(4)}.tmp"
        try:
            st = os.fstat(src)
            for cand in legacy_names(dst_name):
                if service.lstat_at(dst_fd, cand) is None:
                    break
                if self._same(src, dst_fd, cand, st.st_size):
                    os.unlink(src_name, dir_fd=self.src_fd)
                    self.summary["already"] += 1
                    return cand
            out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                          layout.FILE_MODE, dir_fd=dst_fd)
            try:
                pos = 0
                while True:
                    chunk = os.pread(src, service.CHUNK, pos)
                    if not chunk:
                        break
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(out, view):]
                    pos += len(chunk)
                os.fchmod(out, layout.FILE_MODE)
                layout.chown_to_root_owner(out, root=self.root)
                os.utime(out, ns=(st.st_atime_ns, st.st_mtime_ns))
                os.fsync(out)
            finally:
                os.close(out)
            final = self._place(dst_fd, tmp, dst_name)
            os.fsync(dst_fd)
            os.unlink(src_name, dir_fd=self.src_fd)
            self.summary["files"] += 1
            return final
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=dst_fd)
            except OSError:
                pass
            raise
        finally:
            os.close(src)

    # --- Sessions and the session-less files -----------------------------------------

    def system_files(self, names: list) -> None:
        if not names:
            return
        try:
            dst_fd = self._dest(("system", "agent", "legacy"))
        except OSError as e:
            self._failed("system/agent/legacy", e)
            return
        try:
            for name in names:
                try:
                    if self.move(name, dst_fd, name) is not None:
                        self.summary["system"] += 1
                except OSError as e:
                    self._failed(name, e)
        finally:
            os.close(dst_fd)

    def session(self, sid: str, files: list, project_id: Optional[str]) -> None:
        """Move one session's files (pairs of source and destination names) to
        projects/<pid>/agent/<route_key(sid)>/, under the project's lock, with no
        exception: any other folder could be another id's. To unassigned/ when
        it has no project, or its project was deleted while the migration ran
        (its folder must not be made again)."""
        folder = layout.route_key(sid)
        if layout.valid_pid(project_id):
            with layout.project_lock(project_id):
                if not layout.project_gone(project_id) and self._session_to(
                        ("projects", project_id, "agent", folder), project_id, sid, folder, files):
                    self.summary["sessions"] += 1
                    return
        self._unassigned(sid, folder, files)

    def keyed_session(self, name: str, files: list) -> None:
        """A session whose file name is already key-shaped: unassigned/agent/<name>/,
        never asked about (see _KEY_NAME); its raw id is unknown."""
        self._unassigned(None, name, files)

    def _unassigned(self, sid: Optional[str], folder: str, files: list) -> None:
        if self._session_to(("unassigned", "agent", folder), None, sid, folder, files):
            self.summary["unassigned"] += 1
            return
        # A case variant holds the folder there too: the files keep their old
        # names in the legacy folder rather than join another session's.
        self.summary["case_clashes"] += 1
        self.system_files([src for src, _dst in files])

    def _session_folder(self, parts: tuple) -> Optional[int]:
        """The descriptor of a session's folder, made when missing; None when only
        a case variant of its name exists (CONTRACTS §1): on a case-insensitive
        disk the open would reach another session's folder. Raises OSError."""
        parent = self._dest(parts[:-1])
        try:
            name = parts[-1]
            # Over a case variant the mkdir fails and the open reaches the
            # variant, which nothing has changed yet: the check after refuses it.
            fd = layout.open_dir_nofollow(
                parent, (name,), create=True, leaf_mode=layout.DIR_MODE,
                on_create=lambda made: layout.chown_to_root_owner(made, root=self.root))
            if not layout.exact_name(parent, name):
                os.close(fd)
                return None
            return fd
        finally:
            os.close(parent)

    def _session_to(self, parts: tuple, project_id: Optional[str], sid: Optional[str], folder: str,
                    files: list) -> bool:
        """Move the session's files into `parts`. False only when a case variant
        holds that folder name; a failure of the disk is counted and is True."""
        with layout.entry_lock(project_id or "", "agent", folder):
            try:
                dst_fd = self._session_folder(parts)
            except OSError as e:
                self._failed("/".join(parts), e)
                return True
            if dst_fd is None:
                return False
            try:
                # The meta first: a run cut short still leaves migrated_at, so
                # retention never ages the moved files by their old mtimes.
                self._write_meta(dst_fd, sid, folder, project_id, files)
                for src_name, dst_name in files:
                    try:
                        self.move(src_name, dst_fd, dst_name)
                    except OSError as e:
                        self._failed(src_name, e)
            except OSError as e:
                self._failed(f"the meta of {'/'.join(parts)}", e)
            finally:
                os.close(dst_fd)
        return True

    def _write_meta(self, dst_fd: int, sid: Optional[str], folder: str, project_id: Optional[str],
                    files: list) -> None:
        meta = layout.read_json_nofollow(dst_fd, service.AGENT_META) or {}
        started = None
        for src_name, _dst in files:
            st = service.lstat_at(self.src_fd, src_name)
            if st is not None:
                started = st.st_mtime if started is None else min(started, st.st_mtime)
        streams = [s for s in meta.get("streams") or [] if isinstance(s, str)]
        for base in (service.SESSION_LOG, "events.jsonl"):
            if base not in streams and any(dst.startswith(base) for _src, dst in files):
                streams.append(base)
        meta.setdefault("schema", 1)
        meta.setdefault("id", f"agent/{folder}")
        meta.setdefault("project_id", project_id)
        meta.setdefault("group", "agent")
        meta.setdefault("session_id", sid)
        meta.setdefault("started_at", _iso(started) if started is not None else self.now)
        meta["streams"] = streams
        meta["migrated"] = True
        meta.setdefault("migrated_at", self.now)
        if project_id is None:
            meta.setdefault("moved_at", self.now)
        layout.write_json_atomic(dst_fd, service.AGENT_META, meta, root=self.root)


def collect(src_fd: int) -> tuple:
    """({sid: [(source name, destination name)]}, [session-less names]) of the
    regular files in the old folder; anything else is not listed."""
    sessions: dict = {}
    system: list = []
    for name in sorted(os.listdir(src_fd)):
        parsed = classify(name)
        if parsed is None:
            continue
        st = service.lstat_at(src_fd, name)
        if st is None or not stat.S_ISREG(st.st_mode):
            continue
        sid, dest = parsed
        if sid is None:
            system.append(name)
        else:
            sessions.setdefault(sid, []).append((name, dest))
    return sessions, system


def run_once(root: str, *, source: str = LEGACY_DIR,
             lookup: Optional[Callable[..., Optional[dict]]] = None,
             clock: Callable[[], float] = time.time) -> Optional[dict]:
    """One migration attempt. None when the webapp did not answer (try again
    later); otherwise what was done. The marker is written only when every file
    moved. Blocking."""
    lookup = lookup or webapp.lookup
    try:
        root_fd = service.open_root(root)
    except service.Unavailable:
        logger.warning(f"[logs] migration skipped: the logs root {root} cannot be opened")
        return {"skipped": "root"}
    try:
        if service.lstat_at(root_fd, MARKER) is not None:
            return {"skipped": "done"}
        try:
            src_fd = os.open(source, _DIR_FLAGS)
        except FileNotFoundError:
            logger.info(f"[logs] no old agent logs to migrate ({source} is not mounted)")
            return {"skipped": "no_source"}
        except OSError as e:
            logger.warning(f"[logs] migration skipped: {source} cannot be opened ({e})")
            return {"skipped": "source"}
        try:
            run = _Run(root, root_fd, src_fd, clock)
            sessions, system = collect(src_fd)
            run.system_files(system)
            asked = sorted(sid for sid in sessions if not _KEY_NAME.fullmatch(sid))
            for name in sorted(set(sessions) - set(asked)):
                run.keyed_session(name, sessions[name])
            if asked:
                answer = lookup(session_ids=asked)
                if answer is None:
                    return None
                owners = answer["sessions"]
                for sid in asked:
                    run.session(sid, sessions[sid], owners.get(sid))
            summary = dict(run.summary)
            if summary["errors"]:
                logger.warning(f"[logs] migration left {summary['errors']} file(s) in {source}; "
                               f"the next orchestrator start tries them again")
                return summary
            layout.write_json_atomic(root_fd, MARKER, {"migrated_at": run.now, **summary}, root=root)
            logger.info(f"[logs] old agent logs migrated: {summary}")
            return summary
        finally:
            os.close(src_fd)
    finally:
        os.close(root_fd)


async def run(root: str, *, source: str = LEGACY_DIR, retry_s: float = RETRY_S,
              lookup: Optional[Callable[..., Optional[dict]]] = None) -> Optional[dict]:
    """Run the migration in a thread, retrying every `retry_s` while the webapp
    does not answer. Never raises."""
    warned = False
    while True:
        try:
            result = await asyncio.to_thread(run_once, root, source=source, lookup=lookup)
        except Exception as e:  # noqa: BLE001 - a failed migration must not touch startup
            logger.warning(f"[logs] migration failed: {type(e).__name__}: {e}")
            return None
        if result is not None:
            return result
        if not warned:
            warned = True
            logger.warning(f"[logs] migration waits for the webapp's lookup; retrying every {retry_s:.0f} s")
        await asyncio.sleep(retry_s)


def start(root: Optional[str], **kwargs) -> Optional[asyncio.Task]:
    """The migration as a background task over a mounted root; None without one."""
    if root is None:
        return None
    return asyncio.get_running_loop().create_task(run(root, **kwargs))
