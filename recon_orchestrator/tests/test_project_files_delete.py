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
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from fastapi import HTTPException

import api
import container_manager as cm_mod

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


if __name__ == "__main__":
    unittest.main()
