"""Variants of GHSA-xmw4-7g84-8cjh on the orchestrator's side: what it binds, reads
and writes in folders a scan container can write to."""
import json
import os
import subprocess
from pathlib import Path

import pytest

import container_manager as cm
from container_manager import ContainerManager

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.setattr(cm, "TRUFFLEHOG_RUN_ROOT", tmp_path / "runs")
    m = ContainerManager.__new__(ContainerManager)
    monkeypatch.setattr(m, "_trufflehog_output_path", lambda p, s: tmp_path / "pub" / "published.json", raising=False)
    run_dir = m._trufflehog_run_dir("p1", "github")
    run_dir.mkdir(parents=True)
    return m, run_dir


def test_trufflehog_run_folders_are_out_of_the_recon_containers_reach():
    run_dir = ContainerManager.__new__(ContainerManager)._trufflehog_run_dir("p1", "github")
    assert Path("/tmp/redamon") not in run_dir.parents
    compose = REPO / "docker-compose.yml"
    if compose.is_file():       # same path on both sides: the daemon binds it by this name
        assert f"- {cm.TRUFFLEHOG_RUN_ROOT}:{cm.TRUFFLEHOG_RUN_ROOT}:rw\n" in compose.read_text()


@pytest.mark.parametrize("plant", ["link", "dangling", "fifo", "folder"])
def test_only_a_plain_result_file_is_published(manager, tmp_path, plant):
    m, run_dir = manager
    secret, out = tmp_path / "orchestrator-secret", run_dir / "out.json"
    secret.write_text('{"status": "completed", "canary": 1}')
    {"link": lambda: out.symlink_to(secret), "dangling": lambda: out.symlink_to("/nonexistent"),
     "fifo": lambda: os.mkfifo(out), "folder": out.mkdir}[plant]()
    assert m._publish_trufflehog_output("p1", "github") is None
    assert not (tmp_path / "pub" / "published.json").exists()


def test_a_linked_result_is_an_error_not_a_clean_scan(manager, tmp_path):
    m, run_dir = manager
    (run_dir / "out.json").symlink_to(tmp_path / "x")
    assert "link" in m._trufflehog_artifact_error("p1", "github")


def test_a_plain_result_is_published(manager):
    m, run_dir = manager
    (run_dir / "out.json").write_text('{"status": "completed"}')
    published = m._publish_trufflehog_output("p1", "github")
    assert json.loads(published.read_text()) == {"status": "completed"}
    assert published.stat().st_mode & 0o777 == 0o644


def test_a_run_folder_is_made_anew_without_following_a_link(tmp_path):
    kept = tmp_path / "kept"
    kept.mkdir()
    (kept / "f").write_text("x")
    link, old = tmp_path / "link", tmp_path / "old"
    link.symlink_to(kept)
    old.mkdir()
    (old / "job.json").symlink_to(kept / "f")
    for path in (link, old, tmp_path / "absent"):
        cm._remove_run_dir(path)
        assert not os.path.lexists(path)
    assert (kept / "f").read_text() == "x"


def test_a_run_config_is_never_written_through_a_planted_file(tmp_path):
    victim, link = tmp_path / "victim", tmp_path / "partial_p1_r1.json"
    victim.write_text("kept")
    link.symlink_to(victim)
    with pytest.raises(FileExistsError):
        cm.write_new_json(link, {"a": 1})
    assert victim.read_text() == "kept"
    cm.write_new_json(tmp_path / "new.json", {"a": 1})
    assert json.loads((tmp_path / "new.json").read_text()) == {"a": 1}


def test_a_recon_container_cannot_rewrite_the_recon_source():
    mounts = cm.recon_source_mounts("/h/recon")
    assert mounts["/h/recon"] == {"bind": "/app/recon", "mode": "ro"}
    assert {v["bind"] for v in mounts.values() if v["mode"] == "rw"} == {
        f"/app/recon/{sub}" for sub in cm.RECON_WRITABLE_DIRS}
    assert cm.recon_source_mounts("C:\\r\\recon")["C:\\r\\recon\\main_recon_modules\\data"]["mode"] == "rw"
    source = (Path(cm.__file__)).read_text()
    assert '"bind": "/app/recon", "mode": "rw"' not in source
    assert source.count("**recon_source_mounts(recon_path)") == 2


@pytest.mark.parametrize("sub", cm.RECON_WRITABLE_DIRS)
def test_every_writable_recon_folder_is_in_git(sub):
    """Docker cannot make a mount point inside the read-only source mount."""
    listed = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(REPO), "ls-files", f"recon/{sub}"],
                            capture_output=True, text=True)
    if listed.returncode:
        pytest.skip("no git checkout here")
    assert listed.stdout.strip(), sub
