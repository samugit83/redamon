"""The one-time migration of the old flat agent logs (log_archive.migrate).

Sessions the webapp maps go to their project's folder, the others to
unassigned/, the session-less files to system/agent/legacy/, and everything else
(the MCP presets' data) stays. The two folders are different mounts in the
container, so a rename across them fails with EXDEV; a name the live agent
already took is never overwritten; a run cut short resumes file by file; a
second run is a no-op. The file names are placeholders, never real sessions.
"""
import asyncio
import errno
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from log_archive import layout, migrate

PID = "cmprojectaaaaaaaaaaaaaaaaa"
VICTIM = "cmprojectbbbbbbbbbbbbbbbbb"
OLD = 1_700_000_000


class _Folders(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="logs-root-")
        self.src = tempfile.mkdtemp(prefix="legacy-agent-logs-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(shutil.rmtree, self.src, True)
        self.lookups = []
        self.owners = {}
        for patcher in (mock.patch.object(layout, "LOGS_ROOT", self.root),
                        mock.patch.dict(layout._deleted, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def lookup(self, session_ids=(), project_ids=()):
        """Like the webapp route: an exact match of each raw `Conversation.sessionId`."""
        self.lookups.append(sorted(session_ids))
        return {"sessions": {s: p for s, p in self.owners.items() if s in session_ids}, "projects": {}}

    def put(self, name, data=None):
        path = Path(self.src, name)
        path.write_bytes(data if data is not None else f"content of {name}\n".encode())
        os.utime(path, (OLD, OLD))
        return path

    def run_once(self, **kw):
        return migrate.run_once(self.root, source=self.src, lookup=self.lookup, **kw)

    def at(self, *parts) -> Path:
        return Path(self.root, *parts)

    def src_names(self) -> set:
        return set(os.listdir(self.src))


class TestTheMove(_Folders):
    def test_a_mapped_session_lands_in_its_project_with_its_rotations(self):
        for name in ("agent.s1.log", "agent.s1.log.1", "agent.s1.log.5", "agent.s1.events.jsonl",
                     "agent.s1.events.jsonl.2"):
            self.put(name)
        self.owners = {"s1": PID}
        summary = self.run_once()
        folder = self.at("projects", PID, "agent", "s1")
        self.assertEqual(sorted(os.listdir(folder)), ["events.jsonl", "events.jsonl.2", "meta.json",
                                                      "session.log", "session.log.1", "session.log.5"])
        self.assertEqual((folder / "session.log.1").read_bytes(), b"content of agent.s1.log.1\n")
        self.assertEqual((folder / "events.jsonl").read_bytes(), b"content of agent.s1.events.jsonl\n")
        self.assertEqual(int((folder / "session.log").stat().st_mtime), OLD)
        meta = json.loads((folder / "meta.json").read_text())
        self.assertTrue(meta["migrated"])
        self.assertIn("migrated_at", meta)
        self.assertNotIn("moved_at", meta)
        self.assertEqual((meta["project_id"], meta["session_id"], meta["id"], meta["group"]),
                         (PID, "s1", "agent/s1", "agent"))
        self.assertEqual(meta["streams"], ["session.log", "events.jsonl"])
        self.assertEqual(self.src_names(), set())
        self.assertEqual(summary["sessions"], 1)
        self.assertEqual(summary["errors"], 0)
        self.assertEqual(self.lookups, [["s1"]])

    def test_an_unmapped_session_goes_to_unassigned_with_moved_at(self):
        self.put("agent.session_gone.log")
        self.put("agent.session_gone.events.jsonl")
        summary = self.run_once()
        folder = self.at("unassigned", "agent", "session_gone")
        self.assertEqual(sorted(os.listdir(folder)), ["events.jsonl", "meta.json", "session.log"])
        meta = json.loads((folder / "meta.json").read_text())
        self.assertTrue(meta["migrated"])
        self.assertEqual(meta["moved_at"], meta["migrated_at"])
        self.assertIsNone(meta["project_id"])
        self.assertEqual(summary["unassigned"], 1)

    def test_the_session_less_files_go_to_system_legacy_and_are_no_session(self):
        for name in ("agent.log", "agent.log.1", "agent.log.2", "agent.events.jsonl", "agent.events.jsonl.1"):
            self.put(name)
        self.run_once()
        self.assertEqual(sorted(os.listdir(self.at("system", "agent", "legacy"))),
                         ["agent.events.jsonl", "agent.events.jsonl.1", "agent.log", "agent.log.1", "agent.log.2"])
        self.assertFalse(self.at("unassigned").exists())
        self.assertFalse(self.at("projects").exists())
        # Never asked about a session called `log` or `events`.
        self.assertEqual(self.lookups, [])

    def test_the_agents_flat_triage_and_codefix_logs_go_to_system_legacy(self):
        legacy = self.at("system", "agent", "legacy")
        legacy.mkdir(parents=True)
        (legacy / "triage.0a1b2c.log").write_text("copied by someone else\n")
        for name in ("triage.0a1b2c.log", "triage.0a1b2c.log.1", "codefix.session_9.log",
                     "codefix.h--0123456789abcdef0123456789abcdef01234567.log.2"):
            self.put(name)
        self.put("triage.a.b.log")
        summary = self.run_once()
        self.assertEqual(summary["errors"], 0)
        self.assertEqual(summary["system"], 4)
        self.assertEqual(sorted(os.listdir(legacy)), [
            "codefix.h--0123456789abcdef0123456789abcdef01234567.log.2", "codefix.session_9.log",
            "triage.0a1b2c.log", "triage.0a1b2c.log.1", "triage.legacy.0a1b2c.log"])
        self.assertEqual((legacy / "triage.0a1b2c.log").read_text(), "copied by someone else\n")
        self.assertEqual((legacy / "triage.legacy.0a1b2c.log").read_bytes(), b"content of triage.0a1b2c.log\n")
        self.assertEqual(self.src_names(), {"triage.a.b.log"})
        self.assertEqual(self.lookups, [])
        self.assertTrue(self.at(migrate.MARKER).exists())

    def test_a_mapped_session_always_lands_in_the_route_key_of_its_id(self):
        self.put("agent.session_1.log")
        self.put("agent.h--x.log")
        self.owners = {"session_1": PID, "h--x": PID}
        self.run_once()
        self.assertEqual(sorted(os.listdir(self.at("projects", PID, "agent"))),
                         sorted(["session_1", layout.route_key("h--x")]))
        self.assertNotEqual(layout.route_key("h--x"), "h--x")
        # The mapped path itself, for a raw id that is key-shaped: its own key,
        # never the folder of the id whose key it looks like.
        crafted = layout.route_key("chat.1")
        self.put(f"agent.{crafted}.log")
        root_fd, src_fd = os.open(self.root, os.O_RDONLY), os.open(self.src, os.O_RDONLY)
        try:
            migrate._Run(self.root, root_fd, src_fd, lambda: OLD).session(
                crafted, [(f"agent.{crafted}.log", "session.log")], PID)
        finally:
            os.close(root_fd)
            os.close(src_fd)
        self.assertTrue(self.at("projects", PID, "agent", layout.route_key(crafted), "session.log").exists())
        self.assertFalse(self.at("projects", PID, "agent", crafted).exists())

    def test_a_crafted_key_shaped_conversation_never_reaches_the_victims_folder(self):
        victim_key = layout.route_key("chat.1")  # the victim's raw id is `chat.1`
        victim = self.at("projects", VICTIM, "agent", victim_key)
        victim.mkdir(parents=True)
        (victim / "session.log").write_text("the victim's own log\n")
        # A conversation whose raw id is literally the victim's key; the old agent
        # wrote its log under that id as it was.
        self.put(f"agent.{victim_key}.log", b"crafted\n")
        self.put("agent.session_1.log")
        self.owners = {victim_key: PID, "session_1": PID}
        summary = self.run_once()
        self.assertEqual(self.lookups, [["session_1"]])
        self.assertEqual(os.listdir(victim), ["session.log"])
        self.assertEqual((victim / "session.log").read_text(), "the victim's own log\n")
        self.assertEqual(os.listdir(self.at("projects", PID, "agent")), ["session_1"])
        parked = self.at("unassigned", "agent", victim_key)
        self.assertEqual((parked / "session.log").read_bytes(), b"crafted\n")
        meta = json.loads((parked / "meta.json").read_text())
        self.assertIsNone(meta["session_id"])
        self.assertIsNone(meta["project_id"])
        self.assertEqual(summary["errors"], 0)

    def test_a_key_shaped_flat_file_goes_to_unassigned_without_a_lookup(self):
        key = layout.route_key("chat.2")  # what the new agent's flat fallback names a session
        self.put(f"agent.{key}.log")
        self.put(f"agent.{key}.events.jsonl")
        summary = self.run_once()
        self.assertEqual(self.lookups, [])
        folder = self.at("unassigned", "agent", key)
        self.assertEqual(sorted(os.listdir(folder)), ["events.jsonl", "meta.json", "session.log"])
        meta = json.loads((folder / "meta.json").read_text())
        self.assertTrue(meta["migrated"])
        self.assertEqual(meta["moved_at"], meta["migrated_at"])
        self.assertEqual(summary["unassigned"], 1)
        self.assertFalse(self.at("projects").exists())
        self.assertTrue(self.at(migrate.MARKER).exists())

    def test_everything_else_is_left_alone(self):
        keep = {"mcp_memory.json", "data.sqlite", "agent.weird", "notes.txt", "agent..log", "agent.a.b.log"}
        for name in keep:
            self.put(name)
        Path(self.src, "sandbox").mkdir()
        Path(self.src, "sandbox", "agent.s9.log").write_text("inside a folder")
        os.symlink("/etc/hostname", Path(self.src, "agent.s2.log"))
        self.put("agent.s1.log")
        self.owners = {"s1": PID}
        summary = self.run_once()
        self.assertEqual(self.src_names(), keep | {"sandbox", "agent.s2.log"})
        self.assertEqual(Path(self.src, "sandbox", "agent.s9.log").read_text(), "inside a folder")
        self.assertTrue(Path(self.src, "agent.s2.log").is_symlink())
        self.assertFalse(self.at("unassigned", "agent", "s2").exists())
        self.assertEqual(summary["errors"], 0)

    def test_a_name_the_live_agent_took_is_never_overwritten(self):
        live = self.at("projects", PID, "agent", "s1")
        live.mkdir(parents=True)
        (live / "session.log").write_text("written by the live agent\n")
        (live / "events.jsonl").write_text("{\"live\": true}\n")
        (live / "meta.json").write_text(json.dumps({"session_id": "s1", "migrated": False,
                                                    "streams": ["session.log"], "started_at": "x"}))
        self.put("agent.s1.log")
        self.put("agent.s1.events.jsonl")
        self.owners = {"s1": PID}
        self.run_once()
        self.assertEqual((live / "session.log").read_text(), "written by the live agent\n")
        self.assertEqual((live / "session.legacy.log").read_bytes(), b"content of agent.s1.log\n")
        self.assertEqual((live / "events.legacy.jsonl").read_bytes(), b"content of agent.s1.events.jsonl\n")
        meta = json.loads((live / "meta.json").read_text())
        self.assertTrue(meta["migrated"])
        self.assertEqual(meta["started_at"], "x")
        self.assertEqual(meta["streams"], ["session.log", "events.jsonl"])

    def test_two_folders_on_two_mounts_never_rename_across(self):
        real = {"rename": os.rename, "replace": os.replace, "link": os.link}
        crossings = []

        def where(path, dir_fd):
            base = os.readlink(f"/proc/self/fd/{dir_fd}") if dir_fd is not None else ""
            full = os.path.join(base, os.fspath(path))
            return "src" if full.startswith(self.src) else "root"

        def guarded(name):
            def call(src, dst, *, src_dir_fd=None, dst_dir_fd=None, **kw):
                if where(src, src_dir_fd) != where(dst, dst_dir_fd):
                    crossings.append(name)
                    raise OSError(errno.EXDEV, "Invalid cross-device link")
                return real[name](src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, **kw)
            return call
        self.put("agent.s1.log", b"x" * 300000)
        self.put("agent.s1.events.jsonl")
        self.put("agent.log")
        self.owners = {"s1": PID}
        with mock.patch.object(os, "rename", guarded("rename")), \
                mock.patch.object(os, "replace", guarded("replace")), \
                mock.patch.object(os, "link", guarded("link")):
            summary = self.run_once()
        self.assertEqual(summary["errors"], 0)
        self.assertEqual(crossings, [])
        self.assertEqual(self.at("projects", PID, "agent", "s1", "session.log").read_bytes(), b"x" * 300000)
        self.assertTrue(self.at("system", "agent", "legacy", "agent.log").exists())
        self.assertEqual(self.src_names(), set())
        self.assertTrue(self.at(migrate.MARKER).exists())

    def test_a_filesystem_without_hard_links_still_never_overwrites(self):
        live = self.at("projects", PID, "agent", "s1")
        live.mkdir(parents=True)
        (live / "session.log").write_text("live\n")
        self.put("agent.s1.log")
        self.owners = {"s1": PID}
        with mock.patch.object(os, "link", side_effect=OSError(errno.EPERM, "no hard links")):
            summary = self.run_once()
        self.assertEqual(summary["errors"], 0)
        self.assertEqual((live / "session.log").read_text(), "live\n")
        self.assertEqual((live / "session.legacy.log").read_bytes(), b"content of agent.s1.log\n")

    def test_no_temp_file_is_left_behind(self):
        self.put("agent.s1.log")
        self.put("agent.log")
        self.run_once()
        leftovers = [n for _t, _d, files in os.walk(self.root) for n in files if n.endswith(".tmp")]
        self.assertEqual(leftovers, [])


class TestCaseInsensitiveDisks(_Folders):
    """CONTRACTS §1: on a case-insensitive disk a session folder made under a
    name that only a case variant holds would be another session's folder. The
    view below shows a folder's listing with chosen names case-swapped, as such
    a disk does, while an open by the name still succeeds."""

    def view(self, *folders):
        hidden = {os.path.realpath(f) for f in folders}
        real = os.listdir

        def listdir(path="."):
            where = os.readlink(f"/proc/self/fd/{path}") if isinstance(path, int) else os.path.realpath(path)
            names = real(path)
            return [n.swapcase() if where in hidden and n == "victim_s" else n for n in names]
        return mock.patch.object(os, "listdir", listdir)

    def victim(self, *parts) -> Path:
        folder = self.at(*parts, "victim_s")
        folder.mkdir(parents=True)
        (folder / "session.log").write_text("the victim's own log\n")
        return folder

    def test_a_case_clash_in_the_project_sends_the_session_to_unassigned(self):
        victim = self.victim("projects", PID, "agent")
        self.put("agent.victim_s.log", b"incoming\n")
        self.owners = {"victim_s": PID}
        with self.view(self.at("projects", PID, "agent")):
            summary = self.run_once()
        self.assertEqual(sorted(os.listdir(victim)), ["session.log"])
        self.assertEqual((victim / "session.log").read_text(), "the victim's own log\n")
        self.assertEqual(self.at("unassigned", "agent", "victim_s", "session.log").read_bytes(), b"incoming\n")
        self.assertEqual((summary["sessions"], summary["unassigned"], summary["errors"]), (0, 1, 0))

    def test_a_case_clash_everywhere_keeps_the_files_flat_in_the_legacy_folder(self):
        in_project = self.victim("projects", PID, "agent")
        in_unassigned = self.victim("unassigned", "agent")
        self.put("agent.victim_s.log", b"incoming\n")
        self.owners = {"victim_s": PID}
        with self.view(self.at("projects", PID, "agent"), self.at("unassigned", "agent")):
            summary = self.run_once()
        for folder in (in_project, in_unassigned):
            self.assertEqual(sorted(os.listdir(folder)), ["session.log"])
            self.assertEqual((folder / "session.log").read_text(), "the victim's own log\n")
        self.assertEqual(self.at("system", "agent", "legacy", "agent.victim_s.log").read_bytes(), b"incoming\n")
        self.assertEqual((summary["case_clashes"], summary["errors"]), (1, 0))
        self.assertEqual(self.src_names(), set())
        self.assertTrue(self.at(migrate.MARKER).exists())


class TestRunsAndResumes(_Folders):
    def test_the_marker_makes_a_second_run_a_no_op(self):
        self.put("agent.s1.log")
        self.owners = {"s1": PID}
        self.run_once()
        self.assertTrue(self.at(migrate.MARKER).is_file())
        self.put("agent.s2.log")
        self.assertEqual(self.run_once(), {"skipped": "done"})
        self.assertEqual(self.src_names(), {"agent.s2.log"})
        self.assertEqual(self.lookups, [["s1"]])

    def test_a_run_cut_short_resumes_file_by_file(self):
        self.put("agent.s1.log")
        self.put("agent.s1.log.1")
        self.owners = {"s1": PID}
        # The first run had copied session.log but not yet removed its source.
        folder = self.at("projects", PID, "agent", "s1")
        folder.mkdir(parents=True)
        shutil.copy2(Path(self.src, "agent.s1.log"), folder / "session.log")
        summary = self.run_once()
        self.assertEqual(sorted(os.listdir(folder)), ["meta.json", "session.log", "session.log.1"])
        self.assertEqual(self.src_names(), set())
        self.assertEqual((summary["already"], summary["files"]), (1, 1))

    def test_a_webapp_outage_writes_nothing_and_is_retried(self):
        self.put("agent.s1.log")
        self.put("agent.log")
        answers = [None, {"sessions": {"s1": PID}, "projects": {}}]
        asked = []

        def flaky(session_ids=(), project_ids=()):
            asked.append(sorted(session_ids))
            return answers.pop(0)
        self.assertIsNone(migrate.run_once(self.root, source=self.src, lookup=lambda **kw: None))
        self.assertFalse(self.at(migrate.MARKER).exists())
        self.assertIn("agent.s1.log", self.src_names())
        result = asyncio.run(migrate.run(self.root, source=self.src, retry_s=0, lookup=flaky))
        self.assertEqual(asked, [["s1"], ["s1"]])
        self.assertEqual(result["sessions"], 1)
        self.assertTrue(self.at("projects", PID, "agent", "s1", "session.log").exists())
        self.assertTrue(self.at(migrate.MARKER).exists())

    def test_a_missing_source_does_nothing_and_writes_no_marker(self):
        with self.assertLogs(migrate.logger, "INFO") as logged:
            result = migrate.run_once(self.root, source=os.path.join(self.src, "absent"), lookup=self.lookup)
        self.assertEqual(result, {"skipped": "no_source"})
        self.assertFalse(self.at(migrate.MARKER).exists())
        self.assertEqual(len(logged.records), 1)

    def test_a_file_that_cannot_move_keeps_the_marker_away(self):
        self.put("agent.s1.log")
        self.put("agent.s2.log")
        self.owners = {"s1": PID, "s2": PID}
        real = migrate._Run.move

        def failing(run, src_name, dst_fd, dst_name):
            if src_name == "agent.s2.log":
                raise OSError(errno.EIO, "disk error")
            return real(run, src_name, dst_fd, dst_name)
        with mock.patch.object(migrate._Run, "move", failing):
            summary = self.run_once()
        self.assertEqual(summary["errors"], 1)
        self.assertFalse(self.at(migrate.MARKER).exists())
        self.assertEqual(self.src_names(), {"agent.s2.log"})
        summary = self.run_once()
        self.assertEqual(summary["errors"], 0)
        self.assertTrue(self.at(migrate.MARKER).exists())

    def test_no_root_no_migration(self):
        self.assertIsNone(migrate.start(None))

    def test_a_project_deleted_meanwhile_gets_its_sessions_in_unassigned(self):
        from log_archive import service
        self.put("agent.s1.log")
        self.owners = {"s1": PID}
        service.delete_project(PID)
        summary = self.run_once()
        self.assertEqual((summary["sessions"], summary["unassigned"]), (0, 1))
        self.assertFalse(self.at("projects", PID).exists())
        self.assertTrue(self.at("unassigned", "agent", "s1", "session.log").exists())

    def test_a_session_waits_for_its_projects_lock(self):
        import threading
        self.put("agent.s1.log")
        self.owners = {"s1": PID}
        with layout.project_lock(PID):
            worker = threading.Thread(target=self.run_once)
            worker.start()
            worker.join(0.5)
            self.assertTrue(worker.is_alive(), "the migration wrote into a project whose lock was held")
            self.assertFalse(self.at("projects", PID).exists())
        worker.join(5)
        self.assertTrue(self.at("projects", PID, "agent", "s1", "session.log").exists())


class TestNames(unittest.TestCase):
    def test_classification(self):
        cases = {
            "agent.log": (None, "agent.log"), "agent.log.3": (None, "agent.log.3"),
            "agent.events.jsonl": (None, "agent.events.jsonl"),
            "agent.s-1_A.log": ("s-1_A", "session.log"), "agent.s.log.12": ("s", "session.log.12"),
            "agent.log.log": ("log", "session.log"), "agent.events.log": ("events", "session.log"),
            "agent.system.log": ("system", "session.log"),
            "agent.s.events.jsonl.4": ("s", "events.jsonl.4"),
            "triage.0a1b.log": (None, "triage.0a1b.log"), "triage.0a1b.log.3": (None, "triage.0a1b.log.3"),
            "codefix.s_1.log": (None, "codefix.s_1.log"),
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(migrate.classify(name), expected)
        for name in ("mcp_memory.json", "agent.s.log.0", "agent.a.b.log", "agent..log", "agent.s.txt",
                     "agent." + "x" * 121 + ".log", "sandbox", "triage.log", "triage.a.b.log",
                     "codefix..log", "triage.x.log.0"):
            with self.subTest(name=name):
                self.assertIsNone(migrate.classify(name))

    def test_legacy_names(self):
        names = list(migrate.legacy_names("session.log.2"))
        self.assertEqual(names[:3], ["session.log.2", "session.legacy.log.2", "session.legacy2.log.2"])
        self.assertEqual(list(migrate.legacy_names("events.jsonl"))[1], "events.legacy.jsonl")


if __name__ == "__main__":
    unittest.main()
