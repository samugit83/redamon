"""The log file service (log_archive.service) and its routes in api.py.

Only the orchestrator turns a log id into a file, and it runs as root with the
Docker socket while the agent writes under the same root: every id is checked
against its pattern, every path is walked by descriptor, and a link anywhere on
the way is a 404. The routes are driven through the ASGI app (the image has no
httpx, so no TestClient), so the key middleware, the route order and the error
answers are the real ones.
"""
import asyncio
import errno
import gzip
import io
import json
import os
import re
import shutil
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import api
from log_archive import archiver as arch
from log_archive import layout, service

REPO = Path(__file__).resolve().parents[2]
KEY = "orchestrator-test-key"
PID = "cmprojectaaaaaaaaaaaaaaaaa"
OTHER = "cmprojectbbbbbbbbbbbbbbbbb"
STEM = "20260102T030405Z_run0001"
RUN_ID = "0f0e0d0c-0b0a-4908-8706-050403020100"
AI_STEM = f"20260102T030405Z_garak_{RUN_ID}"
LINES = b"".join(f"2026-01-02T03:04:{i:02d}.000000000Z line {i}\n".encode() for i in range(10))


class FakeArchiver:
    def __init__(self):
        self.tracked = set()
        self.untracked = []
        self.root = None

    def is_tracked(self, project_id, group, stem):
        return (project_id, group, stem) in self.tracked

    def tracked_ids(self, project_id=None):
        return {f"{g}/{s}" for p, g, s in self.tracked if project_id is None or p == project_id}

    def untrack_project(self, project_id):
        folder = os.path.join(self.root, "projects", project_id)
        self.untracked.append((project_id, os.path.isdir(folder)))
        self.tracked = {t for t in self.tracked if t[0] != project_id}
        return []


async def asgi(method, path, *, query=b"", body=None, key=KEY):
    """One request through the ASGI app: (status, headers, body bytes)."""
    raw = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    headers = [(b"content-type", b"application/json")]
    if key is not None:
        headers.append((b"x-orchestrator-key", key.encode()))
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
             "method": method, "scheme": "http", "path": path, "raw_path": path.encode(),
             "query_string": query, "root_path": "", "headers": headers,
             "client": ("127.0.0.1", 40000), "server": ("orchestrator", 8010)}
    pending = [{"type": "http.request", "body": raw, "more_body": False}]

    async def receive():
        if pending:
            return pending.pop(0)
        await asyncio.Event().wait()

    sent = []

    async def send(message):
        sent.append(message)

    await api.app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    hdrs = {k.decode().lower(): v.decode() for k, v in start["headers"]}
    data = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], hdrs, data


def call(method, path, **kw):
    return asyncio.run(asgi(method, path, **kw))


class _Root(unittest.TestCase):
    """A logs root in a temp folder, an archive with nothing tracked."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.outside = tempfile.mkdtemp(prefix="logs-outside-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(shutil.rmtree, self.outside, True)
        self.arch = FakeArchiver()
        self.arch.root = self.root
        for target, name, value in ((layout, "LOGS_ROOT", self.root), (arch, "_current", self.arch),
                                    (api, "ORCHESTRATOR_API_KEY", KEY)):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        forget = mock.patch.dict(layout._deleted, clear=True)
        forget.start()
        self.addCleanup(forget.stop)

    def group_dir(self, group, pid=PID) -> Path:
        path = Path(self.root, "projects", pid, group)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def scan_entry(self, group="recon", stem=STEM, text=LINES, *, meta=None, gz=False, pid=PID):
        d = self.group_dir(group, pid)
        if gz:
            (d / f"{stem}.log.gz").write_bytes(gzip.compress(text))
        elif text is not None:
            (d / f"{stem}.log").write_bytes(text)
        if meta is not False:
            m = {"schema": 1, "id": f"{group}/{stem}", "group": group, "status": "completed",
                 "finished_at": "2026-01-02T03:05:00Z", "detail": "none"}
            m.update(meta or {})
            (d / f"{stem}.meta.json").write_text(json.dumps(m))
        return d

    def agent_entry(self, sid="session_1", files=None, pid=PID):
        d = self.group_dir("agent", pid) / sid
        d.mkdir()
        for name, data in (files or {"session.log": LINES, "events.jsonl": b"{}\n",
                                     "meta.json": json.dumps({"session_id": sid}).encode()}).items():
            (d / name).write_bytes(data)
        return d

    def tree(self) -> set:
        out = set()
        for top, dirs, files in os.walk(self.root):
            for name in dirs + files:
                out.add(os.path.relpath(os.path.join(top, name), self.root))
        return out


# --- Ids and the descriptor walk ------------------------------------------------------

class TestIdsAreCheckedAndLinksAreNeverFollowed(_Root):
    def test_a_pid_group_or_stem_outside_its_pattern_is_invalid(self):
        self.scan_entry()
        for pid, group, stem in (("..", "recon", STEM), ("../" + PID, "recon", STEM),
                                 ("/etc", "recon", STEM), (PID, "../recon", STEM),
                                 (PID, "system", STEM), (PID, "recon", ".."),
                                 (PID, "recon", "../../etc/passwd"), (PID, "recon", "/etc/passwd"),
                                 (PID, "recon", STEM + ".log"), (PID, "recon", "")):
            with self.subTest(pid=pid, group=group, stem=stem):
                with self.assertRaises(service.InvalidId):
                    service.read_content(pid, group, stem)

    def test_the_routes_answer_400_invalid_id(self):
        self.scan_entry()
        for path in (f"/logs/projects/{PID}/recon/../content",
                     f"/logs/projects/{PID}/system/{STEM}/content",
                     f"/logs/projects/../recon/{STEM}/content",
                     f"/logs/projects/a.b/recon/{STEM}/download",
                     "/logs/projects/..",
                     f"/logs/projects/{PID}/agent/"):
            method = "DELETE" if path.endswith("..") or path.endswith("/agent/") else "GET"
            with self.subTest(path=path):
                status, _h, body = call(method, path)
                self.assertEqual((status, json.loads(body)), (400, {"detail": "invalid_id"}))

    def test_an_encoded_separator_never_reaches_a_stem(self):
        self.scan_entry()
        status, _h, _b = call("GET", f"/logs/projects/{PID}/recon/../../x/content")
        self.assertEqual(status, 404)

    def test_a_link_at_the_leaf_is_404(self):
        secret = Path(self.outside, "secret.txt")
        secret.write_text("not a log\n")
        d = self.group_dir("recon")
        os.symlink(secret, d / f"{STEM}.log")
        with self.assertRaises(service.NotFound):
            service.read_content(PID, "recon", STEM)
        with self.assertRaises(service.NotFound):
            service.open_download(PID, "recon", STEM)
        status, _h, body = call("GET", f"/logs/projects/{PID}/recon/{STEM}/content")
        self.assertEqual((status, json.loads(body)), (404, {"detail": "not_found"}))

    def test_a_link_at_an_intermediate_folder_is_404(self):
        elsewhere = Path(self.outside, "recon")
        elsewhere.mkdir()
        (elsewhere / f"{STEM}.log").write_bytes(LINES)
        Path(self.root, "projects", PID).mkdir(parents=True)
        os.symlink(elsewhere, Path(self.root, "projects", PID, "recon"))
        with self.assertRaises(service.NotFound):
            service.read_content(PID, "recon", STEM)
        # The project folder itself as a link.
        Path(self.outside, "proj", "recon").mkdir(parents=True)
        (Path(self.outside, "proj", "recon") / f"{STEM}.log").write_bytes(LINES)
        os.symlink(Path(self.outside, "proj"), Path(self.root, "projects", OTHER))
        with self.assertRaises(service.NotFound):
            service.read_content(OTHER, "recon", STEM)
        self.assertEqual([e["id"] for e in service.list_project(OTHER)["entries"]], [])

    def test_an_agent_session_folder_that_is_a_link_is_404(self):
        Path(self.outside, "s").mkdir()
        (Path(self.outside, "s") / "session.log").write_bytes(LINES)
        os.symlink(Path(self.outside, "s"), self.group_dir("agent") / "s")
        with self.assertRaises(service.NotFound):
            service.read_content(PID, "agent", "s")

    def test_a_foreign_pid_does_not_reach_another_projects_entry(self):
        self.scan_entry(pid=PID)
        with self.assertRaises(service.NotFound):
            service.read_content(OTHER, "recon", STEM)
        status, _h, _b = call("GET", f"/logs/projects/{OTHER}/recon/{STEM}/download")
        self.assertEqual(status, 404)

    def test_a_missing_root_answers_503(self):
        with mock.patch.object(layout, "LOGS_ROOT", None):
            for method, path in (("GET", f"/logs/projects/{PID}"), ("GET", "/logs/usage"),
                                 ("GET", f"/logs/projects/{PID}/recon/{STEM}/content"),
                                 ("DELETE", f"/logs/projects/{PID}")):
                with self.subTest(path=path):
                    status, _h, body = call(method, path)
                    self.assertEqual((status, json.loads(body)), (503, {"detail": "logs_unavailable"}))

    def test_the_routes_need_the_orchestrator_key(self):
        status, _h, _b = call("GET", f"/logs/projects/{PID}", key=None)
        self.assertEqual(status, 401)


# --- Listing and usage ----------------------------------------------------------------

class TestListing(_Root):
    def test_every_group_kind_is_listed_with_its_bytes_and_state(self):
        self.scan_entry("recon", STEM)
        self.scan_entry("gvm", "20260102T030405Z_ab12", gz=True)
        partial = self.scan_entry("partial_recon", "20260102T030405Z_nuclei_r1")
        (partial / "20260102T030405Z_nuclei_r1.meta.json").write_text("{not json")
        detail = self.scan_entry("github_hunt", "20260102T030405Z_cd34", meta={"detail": "raw"})
        (detail / "20260102T030405Z_cd34.detail").mkdir()
        (detail / "20260102T030405Z_cd34.detail" / "scanner.log").write_bytes(b"x" * 7)
        agent = self.agent_entry("session_1")
        triage = self.group_dir("triage")
        for name, size in (("20260102T030405Z_t1.log", 11), ("20260102T030405Z_t1.log.1", 13),
                           ("20260102T030405Z_t1.meta.json", 2)):
            (triage / name).write_bytes(b"{}" if name.endswith(".json") else b"t" * size)
        # Never entries: a writer's temp file, a link, a name no stem matches.
        (triage / ".20260102T030405Z_t1.meta.json.ab12.tmp").write_text("{}")
        os.symlink(Path(self.outside), self.group_dir("recon") / "linked.log")
        (self.group_dir("recon") / "notes.txt").write_text("hello")
        self.arch.tracked.add((PID, "recon", STEM))

        answer = service.list_project(PID)
        by_id = {e["id"]: e for e in answer["entries"]}
        self.assertEqual(set(by_id), {f"recon/{STEM}", "gvm/20260102T030405Z_ab12",
                                      "partial_recon/20260102T030405Z_nuclei_r1",
                                      "github_hunt/20260102T030405Z_cd34", "agent/session_1",
                                      "triage/20260102T030405Z_t1"})
        recon = by_id[f"recon/{STEM}"]
        self.assertEqual(set(recon), {"id", "group", "stem", "bytes", "in_use", "compressed", "detail", "meta"})
        self.assertTrue(recon["in_use"])
        self.assertEqual(recon["meta"]["status"], "completed")
        self.assertTrue(by_id["gvm/20260102T030405Z_ab12"]["compressed"])
        self.assertIsNone(by_id["partial_recon/20260102T030405Z_nuclei_r1"]["meta"])
        self.assertEqual(by_id["github_hunt/20260102T030405Z_cd34"]["detail"], "raw")
        agent_bytes = sum(p.stat().st_size for p in agent.iterdir())
        self.assertEqual(by_id["agent/session_1"]["bytes"], agent_bytes)
        self.assertFalse(by_id["agent/session_1"]["in_use"])
        self.assertEqual(by_id["agent/session_1"]["meta"], {"session_id": "session_1"})
        self.assertEqual(by_id["triage/20260102T030405Z_t1"]["bytes"], 11 + 13 + 2)
        disk = sum(p.stat().st_size for p in Path(self.root, "projects", PID).rglob("*")
                   if p.is_file() and not p.is_symlink())
        self.assertEqual(answer["usage_bytes"], disk)
        self.assertTrue(answer["available"])
        self.assertEqual(answer["project_id"], PID)

    def test_the_route_answers_the_same(self):
        self.scan_entry()
        status, _h, body = call("GET", f"/logs/projects/{PID}")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), service.list_project(PID))

    def test_a_project_with_no_folder_is_empty_and_another_projects_entries_stay_out(self):
        self.scan_entry(pid=OTHER)
        self.assertEqual(service.list_project(PID)["entries"], [])
        self.assertEqual(service.list_project(PID)["usage_bytes"], 0)

    def test_available_is_false_when_the_archive_is_off(self):
        with mock.patch.object(arch, "_current", None):
            self.assertFalse(service.list_project(PID)["available"])

    def test_no_log_content_is_read_for_a_listing(self):
        self.scan_entry()
        real_open = os.open
        opened = []

        def spy(path, flags, *a, **kw):
            opened.append(path)
            return real_open(path, flags, *a, **kw)
        with mock.patch.object(os, "open", spy):
            service.list_project(PID)
        self.assertNotIn(f"{STEM}.log", opened)

    def test_usage_counts_the_whole_root_and_each_project(self):
        self.scan_entry(pid=PID)
        self.scan_entry(pid=OTHER, text=b"x" * 100)
        Path(self.root, "system", "agent").mkdir(parents=True)
        Path(self.root, "system", "agent", "agent.log").write_bytes(b"s" * 50)
        answer = service.usage(1234)
        per = {pid: sum(p.stat().st_size for p in Path(self.root, "projects", pid).rglob("*") if p.is_file())
               for pid in (PID, OTHER)}
        self.assertEqual(answer["projects"], per)
        self.assertEqual(answer["total_bytes"], sum(per.values()) + 50)
        self.assertEqual(answer["quota_bytes"], 1234)
        with mock.patch.dict(os.environ, {"LOGS_QUOTA_GB": "2"}):
            status, _h, body = call("GET", "/logs/usage")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["quota_bytes"], 2 * 1024 ** 3)


# --- Content ---------------------------------------------------------------------------

class TestContent(_Root):
    def test_tail_and_offset_on_a_plain_log(self):
        self.scan_entry()
        text, nxt = service.read_content(PID, "recon", STEM, tail=3)
        self.assertEqual(text, b"".join(LINES.splitlines(keepends=True)[-3:]))
        self.assertEqual(nxt, len(LINES))
        text, nxt = service.read_content(PID, "recon", STEM, offset=0, limit=100)
        self.assertTrue(text.endswith(b"\n") and len(text) <= 100)
        self.assertEqual(text, LINES[:len(text)])
        rest, end = service.read_content(PID, "recon", STEM, offset=nxt)
        self.assertEqual(text + rest, LINES)
        self.assertEqual(end, len(LINES))
        self.assertEqual(service.read_content(PID, "recon", STEM, offset=end), (b"", end))

    def test_the_same_answers_from_a_compressed_log(self):
        self.scan_entry(gz=True)
        plain_tail = b"".join(LINES.splitlines(keepends=True)[-3:])
        self.assertEqual(service.read_content(PID, "recon", STEM, tail=3), (plain_tail, len(LINES)))
        text, nxt = service.read_content(PID, "recon", STEM, offset=50, limit=100)
        self.assertEqual(text, LINES[50:50 + len(text)])
        self.assertTrue(text.endswith(b"\n"))
        self.assertEqual(nxt, 50 + len(text))
        self.assertEqual(service.read_content(PID, "recon", STEM, offset=0), (LINES, len(LINES)))

    def test_limit_and_tail_are_capped(self):
        big = b"".join(b"%06d %s\n" % (i, b"x" * 90) for i in range(30000))  # about 3 MB
        self.scan_entry(text=big)
        text, nxt = service.read_content(PID, "recon", STEM, offset=0, limit=10 ** 9)
        self.assertLessEqual(len(text), service.MAX_LIMIT)
        self.assertEqual(text, big[:nxt])
        text, _ = service.read_content(PID, "recon", STEM, tail=10 ** 6)
        self.assertEqual(len(text.splitlines()), service.MAX_TAIL_LINES)
        with mock.patch.object(service, "MAX_LIMIT", 1000):
            text, end = service.read_content(PID, "recon", STEM, tail=5000)
            self.assertLessEqual(len(text), 1000)
            self.assertEqual(end, len(big))
            # A capped tail starts at a whole line.
            self.assertTrue(big[end - len(text) - 1:end - len(text)] == b"\n")
            self.assertTrue(text.endswith(b"\n"))

    def test_a_tail_wider_than_the_cap_on_a_compressed_log_starts_at_a_whole_line(self):
        big = b"".join(b"%06d %s\n" % (i, b"y" * 40) for i in range(20000))
        self.scan_entry(text=big, gz=True)
        with mock.patch.object(service, "MAX_LIMIT", 4096):
            text, end = service.read_content(PID, "recon", STEM, tail=5000)
        self.assertEqual(end, len(big))
        self.assertTrue(big.endswith(text) and 0 < len(text) <= 4096)
        self.assertEqual(big[len(big) - len(text) - 1:len(big) - len(text)], b"\n")

    def test_a_running_entry_is_served_up_to_its_last_whole_line(self):
        self.scan_entry(text=LINES + b"2026-01-02T03:05:00.0Z half a li", meta={"status": "running"})
        self.arch.tracked.add((PID, "recon", STEM))
        self.assertEqual(service.read_content(PID, "recon", STEM), (LINES, len(LINES)))
        last = LINES.splitlines(keepends=True)[-1]
        self.assertEqual(service.read_content(PID, "recon", STEM, tail=1), (last, len(LINES)))
        # Finished, the same file is served whole.
        self.arch.tracked.clear()
        self.assertTrue(service.read_content(PID, "recon", STEM)[0].endswith(b"half a li"))

    def test_agent_entries_serve_session_log(self):
        self.agent_entry("session_1", {"session.log": b"one\ntwo\n", "events.jsonl": b"{}\n",
                                       "session.log.1": b"old\n"})
        self.assertEqual(service.read_content(PID, "agent", "session_1"), (b"one\ntwo\n", 8))
        self.assertEqual(service.read_content(PID, "agent", "session_1", tail=1), (b"two\n", 8))

    def test_an_entry_with_no_log_yet_reads_empty(self):
        self.scan_entry(text=None, meta={"status": "running"})
        self.assertEqual(service.read_content(PID, "recon", STEM), (b"", 0))

    def test_the_route_sends_text_and_the_next_offset(self):
        self.scan_entry()
        status, headers, body = call("GET", f"/logs/projects/{PID}/recon/{STEM}/content",
                                     query=b"offset=0&limit=60")
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/plain"))
        self.assertIn("charset=utf-8", headers["content-type"])
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(int(headers["x-log-next-offset"]), len(body))
        self.assertEqual(body, LINES[:len(body)])
        status, headers, body = call("GET", f"/logs/projects/{PID}/recon/{STEM}/content", query=b"tail=2")
        self.assertEqual(body, b"".join(LINES.splitlines(keepends=True)[-2:]))
        self.assertEqual(int(headers["x-log-next-offset"]), len(LINES))
        for bad in (b"tail=0", b"limit=0", b"offset=-1", b"tail=abc"):
            with self.subTest(query=bad):
                self.assertEqual(call("GET", f"/logs/projects/{PID}/recon/{STEM}/content", query=bad)[0], 400)


# --- Downloads and zips -------------------------------------------------------------------

def _unzip(data: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


class TestDownloadsAndZips(_Root):
    def test_download_sends_the_stored_file(self):
        self.scan_entry()
        status, headers, body = call("GET", f"/logs/projects/{PID}/recon/{STEM}/download")
        self.assertEqual((status, body), (200, LINES))
        self.assertEqual(headers["content-disposition"], f'attachment; filename="{STEM}.log"')
        self.assertEqual(int(headers["content-length"]), len(LINES))
        self.scan_entry("gvm", "20260102T030405Z_ab12", gz=True)
        status, headers, body = call("GET", f"/logs/projects/{PID}/gvm/20260102T030405Z_ab12/download",
                                     query=b"bundle=0")
        self.assertEqual(headers["content-type"], "application/gzip")
        self.assertEqual(gzip.decompress(body), LINES)
        self.agent_entry("session_1")
        status, _h, body = call("GET", f"/logs/projects/{PID}/agent/session_1/download")
        self.assertEqual((status, body), (200, LINES))

    def test_a_download_never_read_still_closes_its_file(self):
        self.scan_entry()
        _name, _media, size, chunks = service.open_download(PID, "recon", STEM)
        fd = chunks._fd
        os.fstat(fd)
        del chunks
        with self.assertRaises(OSError):
            os.fstat(fd)
        _name, _media, size, chunks = service.open_download(PID, "recon", STEM)
        self.assertEqual(b"".join(chunks), LINES[:size])
        self.assertIsNone(chunks._fd)

    def test_a_bundle_holds_the_files_the_redacted_detail_and_the_own_artifacts(self):
        out_root = Path(self.outside, "ai-output")
        (out_root / RUN_ID / "garak").mkdir(parents=True)
        (out_root / RUN_ID / "garak" / "x.report.jsonl").write_bytes(b"report\n")
        (out_root / RUN_ID / "garak" / "x.other.txt").write_bytes(b"not listed\n")
        os.symlink("/etc/hostname", out_root / RUN_ID / "garak" / "l.hitlog.jsonl")
        other_run = "11111111-2222-4333-8444-555555555555"
        (out_root / other_run).mkdir()
        (out_root / other_run / "y.report.jsonl").write_bytes(b"another run\n")
        d = self.scan_entry("ai_attack", AI_STEM, meta={
            "detail": "redacted",
            "artifacts": [f"{RUN_ID}/garak/x.report.jsonl", f"{RUN_ID}/garak/l.hitlog.jsonl",
                          f"{other_run}/y.report.jsonl", f"{RUN_ID}/../{other_run}/y.report.jsonl",
                          f"{RUN_ID}/garak/x.other.txt"]})
        (d / f"{AI_STEM}.detail").mkdir()
        (d / f"{AI_STEM}.detail" / "scanner.log").write_bytes(b"redacted detail\n")
        with mock.patch.object(arch, "AI_ATTACK_OUTPUT_ROOT", str(out_root)):
            status, headers, body = call("GET", f"/logs/projects/{PID}/ai_attack/{AI_STEM}/download",
                                         query=b"bundle=1")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/zip")
        members = _unzip(body)
        self.assertEqual(set(members), {f"{AI_STEM}.log", f"{AI_STEM}.meta.json",
                                        f"{AI_STEM}.detail/scanner.log",
                                        f"{AI_STEM}.artifacts/{RUN_ID}/garak/x.report.jsonl"})
        self.assertEqual(members[f"{AI_STEM}.log"], LINES)
        self.assertEqual(members[f"{AI_STEM}.artifacts/{RUN_ID}/garak/x.report.jsonl"], b"report\n")

    def test_raw_detail_is_left_out_with_a_note(self):
        d = self.scan_entry("recon", STEM, meta={"detail": "raw"})
        (d / f"{STEM}.detail").mkdir()
        (d / f"{STEM}.detail" / "tools.jsonl").write_bytes(b'{"argv": "secret"}\n')
        entries = service.plan_zip(PID, [f"recon/{STEM}"])
        members = _unzip(b"".join(service.stream_zip(PID, entries)))
        self.assertNotIn(f"recon/{STEM}.detail/tools.jsonl", members)
        self.assertIn(f"recon/{STEM}.detail.txt", members)
        self.assertIn(b"'raw'", members[f"recon/{STEM}.detail.txt"])
        self.assertNotIn(b"secret", b"".join(members.values()))

    def bundle(self, group="recon", stem=STEM) -> dict:
        status, headers, body = call("GET", f"/logs/projects/{PID}/{group}/{stem}/download", query=b"bundle=1")
        self.assertEqual((status, headers["content-type"]), (200, "application/zip"))
        return _unzip(body)

    def test_a_bundle_leaves_raw_detail_out_with_a_note_and_carries_redacted_detail(self):
        d = self.scan_entry("gvm", STEM, meta={"detail": "raw"})
        (d / f"{STEM}.detail").mkdir()
        (d / f"{STEM}.detail" / "scanner.log").write_bytes(b"Cookie: sid=not-redacted-yet\n")
        members = self.bundle("gvm")
        self.assertEqual(set(members), {f"{STEM}.log", f"{STEM}.meta.json", f"{STEM}.detail.txt"})
        self.assertNotIn(b"not-redacted-yet", b"".join(members.values()))
        meta = json.loads((d / f"{STEM}.meta.json").read_text())
        meta["detail"] = "redacted"
        (d / f"{STEM}.meta.json").write_text(json.dumps(meta))
        (d / f"{STEM}.detail" / "scanner.log").write_bytes(b"Cookie: [REDACTED]\n")
        members = self.bundle("gvm")
        self.assertEqual(members[f"{STEM}.detail/scanner.log"], b"Cookie: [REDACTED]\n")
        self.assertNotIn(f"{STEM}.detail.txt", members)

    def test_an_oversize_detail_is_listed_as_such_and_never_served(self):
        d = self.scan_entry("recon", STEM, meta={"detail": "oversize"})
        (d / f"{STEM}.detail").mkdir()
        (d / f"{STEM}.detail" / "big.out").write_bytes(b"raw\n")
        (entry,) = service.list_project(PID)["entries"]
        self.assertEqual(entry["detail"], "oversize")
        members = self.bundle()
        self.assertNotIn(f"{STEM}.detail/big.out", members)
        self.assertIn(b"LOGS_DETAIL_MAX_RUN_MB", members[f"{STEM}.detail.txt"])

    def test_a_tracked_entry_never_serves_its_detail_whatever_its_meta_says(self):
        d = self.scan_entry("recon", STEM, meta={"detail": "redacted", "status": "running"})
        (d / f"{STEM}.detail").mkdir()
        (d / f"{STEM}.detail" / "tools.jsonl").write_bytes(b'{"stderr_tail": "Cookie: sid=still-raw"}\n')
        self.arch.tracked.add((PID, "recon", STEM))
        members = self.bundle()
        self.assertNotIn(f"{STEM}.detail/tools.jsonl", members)
        self.assertIn(b"still running", members[f"{STEM}.detail.txt"])
        self.assertNotIn(b"still-raw", b"".join(members.values()))

    def test_the_zip_skips_unsafe_names_and_paths_deeper_than_allowed(self):
        d = self.scan_entry("recon", STEM, meta={"detail": "redacted"})
        folder = d / f"{STEM}.detail"
        folder.mkdir()
        for name in ("ok.out", "..\\..\\Startup\\x.bat", "a b.out", ".hidden"):
            (folder / name).write_bytes(b"x\n")
        (folder / "bad dir").mkdir()
        (folder / "bad dir" / "in.out").write_bytes(b"x\n")
        (folder / "l1" / "l2" / "l3").mkdir(parents=True)
        (folder / "l1" / "one.out").write_bytes(b"x\n")
        (folder / "l1" / "l2" / "two.out").write_bytes(b"x\n")
        (folder / "l1" / "l2" / "l3" / "three.out").write_bytes(b"x\n")
        with mock.patch.object(layout, "DETAIL_MAX_DEPTH", 2):
            members = self.bundle()
        self.assertEqual(sorted(n for n in members if n.startswith(f"{STEM}.detail/")),
                         [f"{STEM}.detail/l1/l2/two.out", f"{STEM}.detail/l1/one.out",
                          f"{STEM}.detail/ok.out"])

    def test_an_artifact_with_an_unsafe_name_is_never_served(self):
        bad = [f"{RUN_ID}/garak/..\\..\\x.report.jsonl", f"{RUN_ID}/bad dir/y.report.jsonl",
               f"{RUN_ID}/garak/a b.hitlog.jsonl"]
        self.assertEqual(service.artifact_paths({"artifacts": bad + [f"{RUN_ID}/garak/ok.report.jsonl"]},
                                                AI_STEM),
                         [[RUN_ID, "garak", "ok.report.jsonl"]])

    def test_a_redacted_folder_over_the_run_cap_is_refused_too(self):
        d = self.scan_entry("recon", STEM, meta={"detail": "redacted"})
        (d / f"{STEM}.detail").mkdir()
        (d / f"{STEM}.detail" / "big.out").write_bytes(b"x" * 2048)
        with mock.patch.object(layout, "detail_oversize_bytes", return_value=1024):
            (entry,) = service.list_project(PID)["entries"]
            members = self.bundle()
        self.assertEqual(entry["detail"], "oversize")
        self.assertNotIn(f"{STEM}.detail/big.out", members)
        self.assertIn(f"{STEM}.detail.txt", members)

    def test_a_running_member_is_cut_at_the_size_read_when_it_starts(self):
        big = b"".join(b"%07d %s\n" % (i, b"z" * 60) for i in range(10000))  # over one read chunk
        d = self.scan_entry(text=big, meta={"status": "running"})
        self.arch.tracked.add((PID, "recon", STEM))
        self.scan_entry("gvm", "20260102T030405Z_ab12")
        entries = service.plan_zip(PID, [f"recon/{STEM}", "gvm/20260102T030405Z_ab12"])
        stream = service.stream_zip(PID, entries)
        first = next(stream)
        with open(d / f"{STEM}.log", "ab") as fh:
            fh.write(b"written after the member started\n")
        members = _unzip(first + b"".join(stream))
        self.assertEqual(members[f"recon/{STEM}.log"], big)
        self.assertEqual(members["gvm/20260102T030405Z_ab12.log"], LINES)

    def test_the_zip_route_streams_every_entry_and_leaves_no_file(self):
        self.scan_entry()
        self.agent_entry("session_1")
        before = self.tree()
        status, headers, body = call("POST", f"/logs/projects/{PID}/zip",
                                     body={"ids": [f"recon/{STEM}", "agent/session_1", f"recon/{STEM}"]})
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-disposition"], f'attachment; filename="logs_{PID}.zip"')
        members = _unzip(body)
        self.assertEqual(set(members), {f"recon/{STEM}.log", f"recon/{STEM}.meta.json",
                                        "agent/session_1/session.log", "agent/session_1/events.jsonl",
                                        "agent/session_1/meta.json"})
        self.assertEqual(self.tree(), before)

    def test_a_missing_or_invalid_id_fails_the_whole_zip_before_any_byte(self):
        self.scan_entry()
        status, headers, body = call("POST", f"/logs/projects/{PID}/zip",
                                     body={"ids": [f"recon/{STEM}", "recon/20990101T000000Z_gone"]})
        self.assertEqual((status, json.loads(body)), (404, {"detail": "not_found"}))
        self.assertNotIn("content-disposition", headers)
        status, _h, body = call("POST", f"/logs/projects/{PID}/zip", body={"ids": [f"recon/{STEM}", "../x"]})
        self.assertEqual((status, json.loads(body)), (400, {"detail": "invalid_id"}))
        status, _h, _b = call("POST", f"/logs/projects/{PID}/zip",
                              body={"ids": [f"recon/{STEM}"] * (service.MAX_IDS + 1)})
        self.assertEqual(status, 400)
        self.assertEqual(call("POST", f"/logs/projects/{PID}/zip", body={"ids": "recon/x"})[0], 400)


# --- Deleting -------------------------------------------------------------------------------

class TestDeletingEntries(_Root):
    def test_each_id_is_answered_on_its_own(self):
        running = self.scan_entry("recon", STEM)
        self.arch.tracked.add((PID, "recon", STEM))
        done = self.scan_entry("gvm", "20260102T030405Z_ab12", meta={"detail": "redacted"})
        (done / "20260102T030405Z_ab12.detail").mkdir()
        (done / "20260102T030405Z_ab12.detail" / "scanner.log").write_text("d")
        agent = self.agent_entry("session_1")
        triage = self.group_dir("triage")
        for name in ("20260102T030405Z_t1.log", "20260102T030405Z_t1.log.1", "20260102T030405Z_t1.meta.json"):
            (triage / name).write_text("{}")
        ids = [f"recon/{STEM}", "gvm/20260102T030405Z_ab12", "agent/session_1",
               "triage/20260102T030405Z_t1", "codefix/20260102T030405Z_none", "recon/../x",
               "nogroup/x", "gvm/20260102T030405Z_ab12"]
        answer = service.delete_entries(PID, ids)
        self.assertEqual(answer, {
            "deleted": ["gvm/20260102T030405Z_ab12", "agent/session_1", "triage/20260102T030405Z_t1"],
            "refused": [{"id": f"recon/{STEM}", "reason": "log_in_use"},
                        {"id": "codefix/20260102T030405Z_none", "reason": "not_found"},
                        {"id": "recon/../x", "reason": "invalid_id"},
                        {"id": "nogroup/x", "reason": "invalid_id"}]})
        self.assertTrue((running / f"{STEM}.log").exists())
        self.assertEqual(list(done.iterdir()), [])
        self.assertFalse(agent.exists())
        self.assertEqual(list(triage.iterdir()), [])

    def test_a_delete_waits_for_the_entry_lock(self):
        d = self.scan_entry()
        answers = []
        with layout.entry_lock(PID, "recon", STEM):
            worker = threading.Thread(target=lambda: answers.append(
                service.delete_entries(PID, [f"recon/{STEM}"])))
            worker.start()
            worker.join(0.5)
            self.assertTrue(worker.is_alive(), "the delete ran while the entry lock was held")
            self.assertTrue((d / f"{STEM}.log").exists())
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(answers, [{"deleted": [f"recon/{STEM}"], "refused": []}])
        self.assertFalse((d / f"{STEM}.log").exists())

    def test_a_link_in_an_entry_is_removed_never_followed(self):
        precious = Path(self.outside, "precious")
        precious.mkdir()
        (precious / "keep.txt").write_text("keep")
        d = self.scan_entry()
        os.symlink(precious, d / f"{STEM}.detail")
        os.symlink(precious, self.group_dir("agent") / "session_x")
        service.delete_entries(PID, [f"recon/{STEM}", "agent/session_x"])
        self.assertTrue((precious / "keep.txt").exists())

    def test_a_removal_the_disk_refuses_is_refused_io_error_and_the_call_still_answers(self):
        self.scan_entry("recon", STEM)
        self.scan_entry("gvm", "20260102T030405Z_ab12")
        real = os.unlink

        def refusing(path, *a, **kw):
            if str(path).startswith(STEM):
                raise OSError(errno.EROFS, "Read-only file system")
            return real(path, *a, **kw)
        with mock.patch.object(os, "unlink", refusing):
            status, _h, body = call("DELETE", f"/logs/projects/{PID}/entries",
                                    body={"ids": [f"recon/{STEM}", "gvm/20260102T030405Z_ab12"]})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"deleted": ["gvm/20260102T030405Z_ab12"],
                                            "refused": [{"id": f"recon/{STEM}", "reason": "io_error"}]})
        self.assertTrue((self.group_dir("recon") / f"{STEM}.log").exists())
        self.assertEqual(list(self.group_dir("gvm").iterdir()), [])

    def test_the_route_answers_the_contract_shape(self):
        self.scan_entry()
        status, _h, body = call("DELETE", f"/logs/projects/{PID}/entries",
                                body={"ids": [f"recon/{STEM}", "recon/20990101T000000Z_gone"]})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"deleted": [f"recon/{STEM}"],
                                            "refused": [{"id": "recon/20990101T000000Z_gone",
                                                         "reason": "not_found"}]})
        self.assertEqual(call("DELETE", f"/logs/projects/{PID}/entries", body={"ids": [1]})[0], 400)
        self.assertEqual(call("DELETE", f"/logs/projects/{PID}/entries", body=b"not json")[0], 400)


# CONTRACTS §1 route_key, pinned as literals: the agent, this process and the
# webapp must all give exactly these.
ROUTE_KEY_VECTORS = {
    "session_00000000000000000000000000000000": "session_00000000000000000000000000000000",
    "session_abc": "session_abc",
    "session.abc": "h--e1a188054395dc9325e80e33b3d99d3501484862",
    "h--" + "a" * 40: "h--ea4ae3e0b125e09b88ee707b6679d33ee63c895b",
    "h--abc": "h--7b611c7f5cdb69ccdeb226517ca37af5f5cceb6f",
    "x" * 120: "x" * 120,
    "x" * 121: "h--79072a47bfaa54e6057a9ee21e0dea64b9edbfd1",
    "sessione-è": "h--6653519c77c592d8089e2e5bec698d061efd8bf0",
    "chat.2026/../x y": "h--9c2f22dfbf867f7122643274b729caa639244282",
}


def _agent_route_key():
    """The agent's own route_key, lifted out of its source with the module-level
    names it uses (its image cannot be imported here), or None while the agent
    does not define one."""
    import ast
    import hashlib
    for path in sorted((REPO / "agentic").glob("*.py")):
        src = path.read_text()
        if "def route_key(" not in src:
            continue
        tree = ast.parse(src)
        top = {}
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                top[node.name] = node
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                    if isinstance(target, ast.Name):
                        top[target.id] = node
        if "route_key" not in top:
            continue
        wanted, queue = [], ["route_key"]
        while queue:
            name = queue.pop()
            node = top.get(name)
            if node is None or node in wanted:
                continue
            wanted.append(node)
            queue += [n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)]
        scope = {"re": re, "hashlib": hashlib, "__name__": "agent_route_key"}
        for node in sorted(wanted, key=lambda n: n.lineno):
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), scope)
        return scope["route_key"]
    return None


class TestDeletingASession(_Root):
    def test_the_raw_id_is_mapped_by_route_key(self):
        raw = "chat.2026/../x y"
        folder = self.agent_entry(ROUTE_KEY_VECTORS[raw])
        # What the old lossy sanitiser would have named it: someone else's folder.
        other = self.agent_entry("chat_2026____x_y")
        status, _h, body = call("DELETE", f"/logs/projects/{PID}/agent/chat.2026/../x y")
        self.assertEqual((status, json.loads(body)), (200, {"success": True, "removed": True}))
        self.assertFalse(folder.exists())
        self.assertTrue(other.exists())
        self.agent_entry("session_1")
        self.assertEqual(service.delete_agent_session(PID, "session_1"), {"success": True, "removed": True})

    def test_two_ids_the_old_sanitiser_merged_never_reach_each_others_folder(self):
        victim = self.agent_entry("session_abc")
        self.assertEqual(service.delete_agent_session(PID, "session.abc"), {"success": True, "removed": False})
        self.assertTrue(victim.exists())
        # A caller who passes a key instead of an id reaches a different folder.
        hashed = self.agent_entry(ROUTE_KEY_VECTORS["session.abc"])
        self.assertEqual(service.delete_agent_session(PID, ROUTE_KEY_VECTORS["session.abc"]),
                         {"success": True, "removed": False})
        self.assertTrue(hashed.exists())
        long_safe = self.agent_entry("x" * 120)
        self.assertEqual(service.delete_agent_session(PID, "x" * 121), {"success": True, "removed": False})
        self.assertTrue(long_safe.exists())

    def test_an_absent_folder_is_removed_false(self):
        self.assertEqual(service.delete_agent_session(PID, "session_none"), {"success": True, "removed": False})
        self.group_dir("agent")
        status, _h, body = call("DELETE", f"/logs/projects/{PID}/agent/session_none")
        self.assertEqual((status, json.loads(body)), (200, {"success": True, "removed": False}))

    def test_an_id_that_names_no_folder_is_refused(self):
        with self.assertRaises(service.InvalidId):
            service.delete_agent_session(PID, "")
        status, _h, body = call("DELETE", f"/logs/projects/{PID}/agent/")
        self.assertEqual((status, json.loads(body)), (400, {"detail": "invalid_id"}))

    def test_a_link_in_place_of_the_folder_is_not_followed(self):
        precious = Path(self.outside, "precious")
        precious.mkdir()
        (precious / "keep.txt").write_text("keep")
        os.symlink(precious, self.group_dir("agent") / "session_1")
        self.assertEqual(service.delete_agent_session(PID, "session_1"), {"success": True, "removed": False})
        self.assertTrue((precious / "keep.txt").exists())


class TestRouteKey(unittest.TestCase):
    def test_the_contract_vectors(self):
        for raw, key in ROUTE_KEY_VECTORS.items():
            with self.subTest(raw=raw):
                self.assertEqual(layout.route_key(raw), key)
                self.assertTrue(layout.valid_stem(key))
        self.assertNotEqual(layout.route_key("session.abc"), layout.route_key("session_abc"))

    def test_the_agent_maps_ids_the_same_way(self):
        agent = _agent_route_key()
        if agent is None:
            self.skipTest("agentic/ defines no route_key yet (track P1b-B); the vectors above pin the rule")
        for raw, key in ROUTE_KEY_VECTORS.items():
            with self.subTest(raw=raw):
                self.assertEqual(agent(raw), key)


class _CaseInsensitiveView:
    """The disk as a case-insensitive filesystem shows it when each of `names`
    is stored with its case swapped: an open by the name still succeeds, but
    the folder's listing holds only the variant."""

    def __init__(self, *names):
        self.names = set(names)
        self.real = os.listdir

    def listdir(self, path="."):
        return [n.swapcase() if n in self.names else n for n in self.real(path)]

    def __enter__(self):
        self._patch = mock.patch.object(os, "listdir", self.listdir)
        self._patch.start()
        return self

    def __exit__(self, *exc):
        self._patch.stop()
        return False


class TestExactNamesOnCaseInsensitiveDisks(_Root):
    """CONTRACTS §1: route_key keeps `SESSION_X` and `session_x` apart, a
    case-insensitive disk does not. A name only a case variant matches is
    another person's entry: never served, never deleted."""

    def assert_not_found(self, method, path, **kw):
        status, _h, body = call(method, path, **kw)
        self.assertEqual((status, json.loads(body)), (404, {"detail": "not_found"}), path)

    def test_an_agent_folder_only_a_case_variant_matches(self):
        folder = self.agent_entry("victim_sess")
        before = sorted(p.name for p in folder.iterdir())
        with _CaseInsensitiveView("victim_sess"):
            self.assert_not_found("GET", f"/logs/projects/{PID}/agent/victim_sess/content")
            self.assert_not_found("GET", f"/logs/projects/{PID}/agent/victim_sess/download")
            self.assert_not_found("GET", f"/logs/projects/{PID}/agent/victim_sess/download", query=b"bundle=1")
            self.assert_not_found("POST", f"/logs/projects/{PID}/zip", body={"ids": ["agent/victim_sess"]})
            status, _h, body = call("DELETE", f"/logs/projects/{PID}/entries", body={"ids": ["agent/victim_sess"]})
            self.assertEqual(json.loads(body), {"deleted": [], "refused": [
                {"id": "agent/victim_sess", "reason": "not_found"}]})
            status, _h, body = call("DELETE", f"/logs/projects/{PID}/agent/victim_sess")
            self.assertEqual((status, json.loads(body)), (200, {"success": True, "removed": False}))
        self.assertEqual(sorted(p.name for p in folder.iterdir()), before)

    def test_scan_and_triage_files_only_a_case_variant_matches(self):
        d = self.scan_entry("recon", STEM)
        triage = self.group_dir("triage")
        for name in ("20260102T030405Z_t1.log", "20260102T030405Z_t1.log.1", "20260102T030405Z_t1.meta.json"):
            (triage / name).write_text("{}")
        hidden = [f"{STEM}.log", f"{STEM}.meta.json", "20260102T030405Z_t1.log",
                  "20260102T030405Z_t1.log.1", "20260102T030405Z_t1.meta.json"]
        with _CaseInsensitiveView(*hidden):
            for group, stem in (("recon", STEM), ("triage", "20260102T030405Z_t1")):
                with self.subTest(group=group):
                    self.assert_not_found("GET", f"/logs/projects/{PID}/{group}/{stem}/content")
                    self.assert_not_found("GET", f"/logs/projects/{PID}/{group}/{stem}/download")
                    self.assert_not_found("POST", f"/logs/projects/{PID}/zip", body={"ids": [f"{group}/{stem}"]})
            answer = service.delete_entries(PID, [f"recon/{STEM}", "triage/20260102T030405Z_t1"])
        self.assertEqual(answer["deleted"], [])
        self.assertEqual({r["reason"] for r in answer["refused"]}, {"not_found"})
        self.assertEqual(sorted(p.name for p in d.iterdir()), [f"{STEM}.log", f"{STEM}.meta.json"])
        self.assertEqual(len(list(triage.iterdir())), 3)

    def test_a_detail_folder_only_a_case_variant_matches_is_not_the_entrys(self):
        d = self.scan_entry("recon", STEM, meta={"detail": "redacted"})
        (d / f"{STEM}.detail").mkdir()
        (d / f"{STEM}.detail" / "tools.jsonl").write_text("{}")
        with _CaseInsensitiveView(f"{STEM}.detail"):
            members = _unzip(b"".join(service.stream_zip(PID, service.plan_zip(PID, [f"recon/{STEM}"]))))
            self.assertEqual(set(members), {f"recon/{STEM}.log", f"recon/{STEM}.meta.json"})
            self.assertEqual(service.delete_entries(PID, [f"recon/{STEM}"])["deleted"], [f"recon/{STEM}"])
        self.assertEqual(sorted(p.name for p in d.iterdir()), [f"{STEM}.detail"])

    def test_a_project_folder_only_a_case_variant_matches(self):
        self.scan_entry()
        with _CaseInsensitiveView(PID):
            self.assertEqual(service.list_project(PID)["entries"], [])
            self.assertEqual(service.delete_project(PID), {"success": True, "removed": False, "bytes": 0})
            self.assert_not_found("GET", f"/logs/projects/{PID}/recon/{STEM}/content")
        self.assertTrue((self.group_dir("recon") / f"{STEM}.log").exists())

    def test_the_helpers(self):
        self.agent_entry("Session_X")
        agent = os.open(self.group_dir("agent"), os.O_RDONLY)
        try:
            self.assertTrue(layout.exact_name(agent, "Session_X"))
            self.assertFalse(layout.exact_name(agent, "session_x"))
            with _CaseInsensitiveView("Session_X"):
                self.assertFalse(layout.exact_name(agent, "Session_X"))
                with self.assertRaises(FileNotFoundError):
                    layout.open_dir_exact(agent, ("Session_X",))
            os.close(layout.open_dir_exact(agent, ("Session_X",)))
        finally:
            os.close(agent)


class TestDeletingAPluginsGroup(_Root):
    GROUP = "example_jobs"

    def folder(self, pid=PID):
        folder = Path(self.root, "projects", pid, self.GROUP)
        folder.mkdir(parents=True)
        (folder / f"{STEM}.log").write_text("x")
        return folder

    def test_only_its_folder_in_that_project_goes_also_when_the_plugin_is_gone(self):
        mine, others, recon = self.folder(), self.folder(OTHER), self.scan_entry()
        self.assertNotIn(self.GROUP, layout.GROUPS)
        for removed in (True, False):
            status, _h, body = call("DELETE", f"/logs/projects/{PID}/plugin-groups/{self.GROUP}")
            self.assertEqual((status, json.loads(body)), (200, {"success": True, "removed": removed}))
        self.assertFalse(mine.exists())
        self.assertTrue(others.exists() and recon.exists())

    def test_a_group_of_the_core_or_a_name_that_is_none(self):
        self.scan_entry()
        self.agent_entry("session_1")
        for group in ("recon", "agent", "codefix", "..", ".", "Example", "a/b", "", "x" * 41):
            with self.assertRaises(service.InvalidId, msg=group):
                service.delete_plugin_group(PID, group)
        self.assertEqual(call("DELETE", f"/logs/projects/{PID}/plugin-groups/recon")[0], 400)
        self.assertTrue((self.group_dir("recon") / f"{STEM}.log").exists())

    def test_not_while_a_container_writes_to_it(self):
        folder = self.folder()
        self.arch.tracked.add((PID, self.GROUP, STEM))
        self.assertEqual(call("DELETE", f"/logs/projects/{PID}/plugin-groups/{self.GROUP}")[0], 409)
        self.assertTrue((folder / f"{STEM}.log").exists())
        self.arch.tracked = {(OTHER, self.GROUP, STEM), (PID, "recon", STEM)}
        self.assertEqual(service.delete_plugin_group(PID, self.GROUP), {"success": True, "removed": True})

    def test_a_link_in_its_place_is_unlinked_and_a_case_variant_stays(self):
        elsewhere = self.scan_entry(pid=OTHER)
        Path(self.root, "projects", PID).mkdir()
        Path(self.root, "projects", PID, self.GROUP).symlink_to(elsewhere)
        self.assertTrue(service.delete_plugin_group(PID, self.GROUP)["removed"])
        self.assertTrue((elsewhere / f"{STEM}.log").exists())
        folder = self.folder()
        with _CaseInsensitiveView(self.GROUP):
            self.assertFalse(service.delete_plugin_group(PID, self.GROUP)["removed"])
        self.assertTrue(folder.exists())


class TestDeletingAProject(_Root):
    def test_its_containers_are_untracked_before_its_tree_goes(self):
        self.scan_entry()
        self.agent_entry("session_1")
        self.arch.tracked.add((PID, "recon", STEM))
        self.scan_entry(pid=OTHER)
        size = sum(p.stat().st_size for p in Path(self.root, "projects", PID).rglob("*") if p.is_file())
        status, _h, body = call("DELETE", f"/logs/projects/{PID}")
        self.assertEqual((status, json.loads(body)), (200, {"success": True, "removed": True, "bytes": size}))
        self.assertEqual(self.arch.untracked, [(PID, True)])
        self.assertFalse(Path(self.root, "projects", PID).exists())
        self.assertTrue(Path(self.root, "projects", OTHER).exists())

    def test_an_absent_project_is_removed_false(self):
        self.assertEqual(service.delete_project(PID), {"success": True, "removed": False, "bytes": 0})

    def test_a_file_made_during_the_removal_gets_a_second_pass(self):
        recon = self.scan_entry()
        real = shutil.rmtree
        passes = []

        def racing(path, *a, **kw):
            passes.append(path)
            if len(passes) == 1:
                # A writer that takes no project lock (a gzip, a late agent
                # record) makes a file after the walk listed the folder.
                (recon / f".{STEM}.log.gz.0badc0de.tmp").write_bytes(b"\x1f\x8b")
                raise OSError(errno.ENOTEMPTY, "Directory not empty")
            return real(path, *a, **kw)
        with mock.patch.object(service.shutil, "rmtree", racing):
            status, _h, body = call("DELETE", f"/logs/projects/{PID}")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["removed"], True)
        self.assertEqual(passes, [PID, PID])
        self.assertFalse(Path(self.root, "projects", PID).exists())

    def test_a_deleted_project_counts_as_gone(self):
        self.scan_entry(pid=OTHER)
        self.assertFalse(layout.project_gone(OTHER))
        service.delete_project(OTHER)
        self.assertTrue(layout.project_gone(OTHER))
        self.assertFalse(layout.project_deleting(OTHER))


if __name__ == "__main__":
    unittest.main()
