"""DELETE /project/{id}/files removes the project's TruffleHog and supply-chain
outputs too, and nothing of any other project.

The TruffleHog files are `trufflehog_<pid>_<source>.json` (and the old
`trufflehog_<pid>.json`); the supply-chain file is `supply_chain_<pid>.json`.
The separator is an underscore, which a project id may also hold, so a prefix
or glob built from the id would reach a neighbour: `abc` is a prefix of `abcd`,
and `trufflehog_abc_` starts project `abc_def`'s `trufflehog_abc_def_git.json`.
The two shapes meet too: project `abc_github`'s old name is project `abc`'s
GitHub file.
"""
import asyncio
import errno
import json
import os
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from fastapi import HTTPException

import api
import container_manager as cm_mod
from log_archive import archiver as log_archiver

REPO = Path(__file__).resolve().parents[2]

OWNER = "cmownerproject000000000001"
# Ids whose files a prefix match on OWNER would also select.
LONGER = OWNER + "d"
UNDERSCORED = OWNER + "_x"
# Its old one-file name, trufflehog_<OWNER>_github.json, is OWNER's GitHub file.
SOURCE_SUFFIXED = OWNER + "_github"
UNRELATED = "cmotherproject000000000002"

INVALID_IDS = ["*", "[a-z]*", "?" * len(OWNER), "..", "../" + OWNER, OWNER + ".json",
               OWNER + "/x", "a b", "", "-" + OWNER, OWNER + "\n", "con"]


class _OutputDirs(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        root = Path(self._tmp.name)
        self.th = root / "trufflehog"
        self.sc = root / "supply_chain"
        self.th.mkdir()
        self.sc.mkdir()
        patcher = mock.patch.multiple(api, _TRUFFLEHOG_OUTPUT_DIR=str(self.th),
                                      _SUPPLY_CHAIN_OUTPUT_DIR=str(self.sc))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

        self.owned = {
            self.th / f"trufflehog_{OWNER}.json",
            self.th / f"trufflehog_{OWNER}_git.json",
            self.th / f"trufflehog_{OWNER}_github.json",
            self.th / f"trufflehog_{OWNER}_github_experimental.json",
            self.sc / f"supply_chain_{OWNER}.json",
        }
        self.neighbours = {
            self.th / f"trufflehog_{LONGER}.json",
            self.th / f"trufflehog_{LONGER}_git.json",
            self.th / f"trufflehog_{UNDERSCORED}.json",
            self.th / f"trufflehog_{UNDERSCORED}_git.json",
            self.th / f"trufflehog_{UNDERSCORED}_github_experimental.json",
            self.th / f"trufflehog_{SOURCE_SUFFIXED}_git.json",
            self.th / f"trufflehog_{UNRELATED}_git.json",
            self.sc / f"supply_chain_{LONGER}.json",
            self.sc / f"supply_chain_{UNDERSCORED}.json",
            self.sc / f"supply_chain_{SOURCE_SUFFIXED}.json",
            self.sc / f"supply_chain_{UNRELATED}.json",
        }
        for path in self.owned | self.neighbours:
            path.write_text('{"findings": []}')

    def remaining(self) -> set:
        return set(self.th.iterdir()) | set(self.sc.iterdir())

    def delete(self, project_id: str) -> dict:
        return asyncio.run(api.delete_project_files(project_id))


class TestTheProjectsOwnFilesGo(_OutputDirs):
    def test_its_trufflehog_and_supply_chain_files_are_deleted(self):
        result = self.delete(OWNER)
        self.assertTrue(result["success"], result)
        self.assertEqual(result["errors"], [])
        self.assertEqual(set(result["deleted"]), {str(p) for p in self.owned})
        self.assertEqual(self.remaining(), self.neighbours)

    def test_a_neighbours_files_survive(self):
        self.delete(OWNER)
        for path in sorted(self.neighbours):
            with self.subTest(path=path.name):
                self.assertTrue(path.exists())

    def test_the_underscored_neighbour_deletes_only_its_own(self):
        result = self.delete(UNDERSCORED)
        self.assertEqual(set(result["deleted"]), {
            str(self.th / f"trufflehog_{UNDERSCORED}.json"),
            str(self.th / f"trufflehog_{UNDERSCORED}_git.json"),
            str(self.th / f"trufflehog_{UNDERSCORED}_github_experimental.json"),
            str(self.sc / f"supply_chain_{UNDERSCORED}.json"),
        })
        for path in self.owned:
            self.assertTrue(path.exists(), path.name)

    def test_a_project_with_no_files_deletes_nothing(self):
        before = self.remaining()
        result = self.delete("cmnofilesproject0000000003")
        self.assertEqual(result, {"success": True, "deleted": [], "errors": []})
        self.assertEqual(self.remaining(), before)

    def test_every_source_the_registry_knows_is_covered(self):
        for source in cm_mod.th_sources.SOURCE_IDS:
            (self.th / f"trufflehog_{OWNER}_{source}.json").write_text("{}")
        self.delete(OWNER)
        self.assertFalse([p.name for p in self.th.iterdir() if p.name.startswith(f"trufflehog_{OWNER}_")
                          and p not in self.neighbours])

    def test_an_id_ending_in_a_source_keeps_the_other_projects_file(self):
        # SOURCE_SUFFIXED's old name is OWNER's GitHub file: it is not claimed.
        result = self.delete(SOURCE_SUFFIXED)
        self.assertTrue(result["success"], result)
        self.assertEqual(set(result["deleted"]), {
            str(self.th / f"trufflehog_{SOURCE_SUFFIXED}_git.json"),
            str(self.sc / f"supply_chain_{SOURCE_SUFFIXED}.json"),
        })
        self.assertTrue((self.th / f"trufflehog_{OWNER}_github.json").exists())
        for path in self.owned:
            self.assertTrue(path.exists(), path.name)

    def test_the_project_before_the_source_takes_only_its_own_files(self):
        result = self.delete(OWNER)
        self.assertIn(str(self.th / f"trufflehog_{OWNER}_github.json"), result["deleted"])
        self.assertTrue((self.th / f"trufflehog_{SOURCE_SUFFIXED}_git.json").exists())
        self.assertTrue((self.sc / f"supply_chain_{SOURCE_SUFFIXED}.json").exists())

    def test_without_the_registry_every_trufflehog_file_stays_and_it_says_so(self):
        with mock.patch.object(cm_mod, "th_sources", None), \
                self.assertLogs(api.logger, "WARNING") as logged:
            result = self.delete(OWNER)
        self.assertFalse(result["success"])
        self.assertEqual(len(result["errors"]), 1)
        self.assertIn("TruffleHog source registry unavailable", result["errors"][0])
        self.assertEqual(result["deleted"], [str(self.sc / f"supply_chain_{OWNER}.json")])
        for name in (f"trufflehog_{OWNER}.json", f"trufflehog_{OWNER}_git.json"):
            self.assertTrue((self.th / name).exists(), name)
        warnings = [r for r in logged.records if r.levelname == "WARNING"]
        self.assertEqual(len(warnings), 1)
        self.assertIn(OWNER, warnings[0].getMessage())
        self.assertIn("TruffleHog source registry unavailable", warnings[0].getMessage())


class TestAnInvalidIdIsRefused(_OutputDirs):
    def test_it_answers_400_and_deletes_nothing(self):
        before = self.remaining()
        for bad in INVALID_IDS:
            with self.subTest(project_id=bad):
                with self.assertRaises(HTTPException) as caught:
                    self.delete(bad)
                self.assertEqual(caught.exception.status_code, 400)
                self.assertEqual(caught.exception.detail["code"], "invalid_project_id")
                self.assertEqual(self.remaining(), before)

    def test_it_is_refused_before_any_path_is_built(self):
        with mock.patch.object(api, "_recon_output_files") as recon, \
                mock.patch.object(api, "_trufflehog_output_files") as th:
            with self.assertRaises(HTTPException):
                self.delete("../" + OWNER)
        recon.assert_not_called()
        th.assert_not_called()


class TestTheNamesAndFoldersMatchTheWriters(unittest.TestCase):
    def test_no_source_id_ends_in_another_one(self):
        # What keeps whole-name matching unambiguous: were `x_git` a source,
        # project `p`'s `trufflehog_p_x_git.json` would also be project `p_x`'s git file.
        ids = cm_mod.th_sources.SOURCE_IDS
        clashes = [(a, b) for a in ids for b in ids if a != b and a.endswith("_" + b)]
        self.assertEqual(clashes, [])

    def test_the_names_are_the_ones_the_spawn_writes(self):
        self.assertEqual(
            api._trufflehog_output_files("/out", OWNER, ["git", "github_experimental"]),
            [Path(f"/out/trufflehog_{OWNER}.json"), Path(f"/out/trufflehog_{OWNER}_git.json"),
             Path(f"/out/trufflehog_{OWNER}_github_experimental.json")])
        manager = cm_mod.ContainerManager.__new__(cm_mod.ContainerManager)
        spawn_path = manager._trufflehog_output_path(OWNER, "git")
        self.assertEqual(spawn_path, Path(api._TRUFFLEHOG_OUTPUT_DIR) / f"trufflehog_{OWNER}_git.json")

    def test_the_old_name_is_skipped_only_after_an_underscore_and_a_source(self):
        sources = ["git", "github"]
        self.assertEqual(api._trufflehog_output_files("/out", "p_github", sources),
                         [Path("/out/trufflehog_p_github_git.json"),
                          Path("/out/trufflehog_p_github_github.json")])
        self.assertNotIn(Path("/out/trufflehog_p_git.json"),
                         api._trufflehog_output_files("/out", "p_git", sources))
        for kept in ("pgithub", "p_xgit", "p_gith"):
            with self.subTest(project_id=kept):
                self.assertEqual(api._trufflehog_output_files("/out", kept, sources)[0],
                                 Path(f"/out/trufflehog_{kept}.json"))

    def test_the_folders_are_the_orchestrators_rw_mounts(self):
        compose = (REPO / "docker-compose.yml").read_text()
        block = re.search(r"\n  recon-orchestrator:\n(.*?)(?=\n  [a-z][a-z0-9_-]*:\n)", compose, re.S).group(1)
        self.assertIn(f"- ./scanners/trufflehog_scan/output:{api._TRUFFLEHOG_OUTPUT_DIR}:rw", block)
        self.assertIn(f"- ./scanners/supply_chain_scan/output:{api._SUPPLY_CHAIN_OUTPUT_DIR}:rw", block)

    def test_the_supply_chain_scan_writes_the_name_deleted(self):
        src = (REPO / "scanners/supply_chain_scan/main.py").read_text()
        self.assertIn('f"supply_chain_{project_id}.json"', src)


# --- The AI attack run folders (the optional body) ---------------------------------------

RUN_A = "0f0e0d0c-0b0a-4908-8706-050403020100"
RUN_B = "11111111-2222-4333-8444-555555555555"
RUN_OTHER = "99999999-8888-4777-8666-555555555555"
RUN_ABSENT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
KEY = "orchestrator-test-key"
# Before any test patches it.
AI_ATTACK_OUTPUT_DIR = api._AI_ATTACK_OUTPUT_DIR


class _Body:
    """The part of a Starlette Request the route reads."""

    def __init__(self, body):
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()

    async def body(self):
        return self._body


async def _asgi_delete(path, body):
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "DELETE",
             "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
             "root_path": "", "client": ("127.0.0.1", 40000), "server": ("orchestrator", 8010),
             "headers": [(b"content-type", b"application/json"), (b"x-orchestrator-key", KEY.encode())]}
    pending = [{"type": "http.request", "body": json.dumps(body).encode(), "more_body": False}]

    async def receive():
        if pending:
            return pending.pop(0)
        await asyncio.Event().wait()
    sent = []

    async def send(message):
        sent.append(message)
    await api.app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    data = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, json.loads(data)


class TestAiAttackRunFolders(_OutputDirs):
    def setUp(self):
        super().setUp()
        self.ai = Path(self._tmp.name) / "ai_attack"
        self.outside = Path(self._tmp.name) / "outside"
        self.outside.mkdir()
        (self.outside / "keep.txt").write_text("not the project's")
        patcher = mock.patch.object(api, "_AI_ATTACK_OUTPUT_DIR", str(self.ai))
        patcher.start()
        self.addCleanup(patcher.stop)
        for run in (RUN_A, RUN_B, RUN_OTHER):
            (self.ai / run / "garak").mkdir(parents=True)
            (self.ai / run / "garak" / "scan.report.jsonl").write_text("{}")

    def delete_with(self, body):
        return asyncio.run(api.delete_project_files(OWNER, _Body(body)))

    def runs(self) -> set:
        return {p.name for p in self.ai.iterdir()}

    def test_each_named_run_folder_is_deleted(self):
        result = self.delete_with({"ai_attack_run_ids": [RUN_A, RUN_B, RUN_ABSENT]})
        self.assertTrue(result["success"], result)
        self.assertEqual(set(result["deleted"]), {str(p) for p in self.owned}
                         | {f"{self.ai}/{RUN_A}", f"{self.ai}/{RUN_B}"})
        self.assertEqual(self.runs(), {RUN_OTHER})
        self.assertEqual(self.remaining(), self.neighbours)

    def test_anything_but_canonical_uuids_refuses_the_request_and_deletes_nothing(self):
        before, runs = self.remaining(), self.runs()
        for body in ({"ai_attack_run_ids": [RUN_A, "../" + RUN_OTHER]}, {"ai_attack_run_ids": [RUN_A.upper()]},
                     {"ai_attack_run_ids": [RUN_A + "/"]}, {"ai_attack_run_ids": [RUN_A + "0"]},
                     {"ai_attack_run_ids": [RUN_A.replace("-", "")]}, {"ai_attack_run_ids": ["."]},
                     {"ai_attack_run_ids": [1]}, {"ai_attack_run_ids": RUN_A}, [RUN_A], b"not json"):
            with self.subTest(body=body):
                with self.assertRaises(HTTPException) as caught:
                    self.delete_with(body)
                self.assertEqual(caught.exception.status_code, 400)
                self.assertEqual(caught.exception.detail["code"], "invalid_run_id")
                self.assertEqual((self.remaining(), self.runs()), (before, runs))

    def test_a_link_in_place_of_a_run_folder_is_not_followed(self):
        os.symlink(self.outside, self.ai / RUN_ABSENT)
        result = self.delete_with({"ai_attack_run_ids": [RUN_ABSENT]})
        self.assertTrue(result["success"], result)
        self.assertTrue((self.outside / "keep.txt").exists())
        self.assertFalse(os.path.lexists(self.ai / RUN_ABSENT))

    def test_a_folder_the_disk_refuses_is_reported_and_the_rest_go(self):
        real = api.log_service.remove_tree

        def read_only(parent_fd, name):
            if name == RUN_A:
                raise OSError(errno.EROFS, "Read-only file system")
            return real(parent_fd, name)
        with mock.patch.object(api.log_service, "remove_tree", read_only):
            result = self.delete_with({"ai_attack_run_ids": [RUN_A, RUN_B]})
        self.assertFalse(result["success"])
        self.assertEqual(len(result["errors"]), 1)
        self.assertIn(RUN_A, result["errors"][0])
        self.assertEqual(self.runs(), {RUN_A, RUN_OTHER})
        self.assertEqual(self.remaining(), self.neighbours)

    def test_an_unmounted_output_folder_keeps_the_runs_and_says_so(self):
        with mock.patch.object(api, "_AI_ATTACK_OUTPUT_DIR", str(self.ai / "absent")):
            result = self.delete_with({"ai_attack_run_ids": [RUN_A]})
        self.assertFalse(result["success"])
        self.assertIn("1 run folder(s) kept", result["errors"][0])
        self.assertEqual(self.remaining(), self.neighbours)

    def test_an_empty_body_and_an_empty_list_delete_no_run(self):
        for body in (b"", {}, {"ai_attack_run_ids": []}):
            with self.subTest(body=body):
                self.assertTrue(self.delete_with(body)["success"])
                self.assertEqual(self.runs(), {RUN_A, RUN_B, RUN_OTHER})

    def test_the_route_reads_the_body(self):
        with mock.patch.object(api, "ORCHESTRATOR_API_KEY", KEY):
            status, answer = asyncio.run(_asgi_delete(f"/project/{OWNER}/files",
                                                      {"ai_attack_run_ids": [RUN_A]}))
            self.assertEqual(status, 200)
            self.assertIn(f"{self.ai}/{RUN_A}", answer["deleted"])
            self.assertEqual(self.runs(), {RUN_B, RUN_OTHER})
            status, answer = asyncio.run(_asgi_delete(f"/project/{OWNER}/files",
                                                      {"ai_attack_run_ids": ["../x"]}))
        self.assertEqual((status, answer["detail"]["code"]), (400, "invalid_run_id"))

    def test_the_folder_is_the_orchestrators_rw_mount_and_the_archives_root(self):
        self.assertEqual(AI_ATTACK_OUTPUT_DIR, log_archiver.AI_ATTACK_OUTPUT_ROOT)
        compose = (REPO / "docker-compose.yml").read_text()
        block = re.search(r"\n  recon-orchestrator:\n(.*?)(?=\n  [a-z][a-z0-9_-]*:\n)", compose, re.S).group(1)
        self.assertIn(f"- ./scanners/ai_attack_surface_scan/output:{log_archiver.AI_ATTACK_OUTPUT_ROOT}:rw",
                      block)


if __name__ == "__main__":
    unittest.main()
