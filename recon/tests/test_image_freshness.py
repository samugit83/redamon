"""A scan stops before any tool when its images were built from other code.

The field report: code pulled to a newer release while the recon image and the
docker-broker stayed on the one before. The broker refused tlsx's newly pinned
image ("image not on allowlist") and the partial run still said "completed";
later, with the broker rebuilt but the recon image not, every run printed
fifteen pull errors from the old entrypoint. Now the scan names the mismatch
once and exits 1, and says nothing when it cannot tell (no Docker, an image
built before an input was baked).

The image and the checkout are temporary directories; Docker is a fake.
Run: ./redamon.sh test unit (recon section).
"""
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from recon.helpers import image_freshness as f  # noqa: E402

TLSX = "projectdiscovery/tlsx@sha256:" + "a" * 64
NUCLEI = "projectdiscovery/nuclei@sha256:" + "b" * 64
NAABU = "projectdiscovery/naabu@sha256:" + "c" * 64


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def dirs(tmp_path):
    image, code = tmp_path / "app", tmp_path / "app" / "recon"
    _write(image / "entrypoint.sh", "#!/bin/sh\nv2\n")
    _write(image / ".image-inputs" / "requirements.lock", "pkg==2\n")
    _write(code / "entrypoint.sh", "#!/bin/sh\nv2\n")
    _write(code / "requirements.lock", "pkg==2\n")
    return image, code


# --------------------------------------------------------------------------- the recon image


def test_an_image_built_from_this_code_matches(dirs):
    assert f.stale_image_inputs(*dirs) == []


def test_an_older_entrypoint_or_lock_is_named(dirs):
    image, code = dirs
    _write(image / "entrypoint.sh", "#!/bin/sh\nv1\n")
    assert f.stale_image_inputs(image, code) == ["entrypoint.sh"]
    _write(image / ".image-inputs" / "requirements.lock", "pkg==1\n")
    assert f.stale_image_inputs(image, code) == ["entrypoint.sh", "requirements.lock"]


def test_an_image_from_before_the_lock_was_baked_compares_the_entrypoint_only(dirs):
    image, code = dirs
    (image / ".image-inputs" / "requirements.lock").unlink()
    assert f.stale_image_inputs(image, code) == []
    _write(image / "entrypoint.sh", "#!/bin/sh\nv1\n")
    assert f.stale_image_inputs(image, code) == ["entrypoint.sh"]


def test_outside_the_recon_image_nothing_is_compared(tmp_path):
    assert f.stale_image_inputs(tmp_path / "nothing", tmp_path / "code") == []


# --------------------------------------------------------------------------- the broker


def _docker(stderr="", raises=None, calls=None):
    def run(cmd, **kwargs):
        if calls is not None:
            calls.append(cmd)
        if raises:
            raise raises
        return subprocess.CompletedProcess(cmd, 1 if stderr else 0, "", stderr)
    return run


def test_the_images_the_broker_refuses_are_named(monkeypatch):
    calls = []
    stderr = (f"Error response from daemon: denied by docker-broker: image '{TLSX}' is not a tool image\n"
              f"Error: No such image: {NUCLEI}\n")
    monkeypatch.setattr(f.subprocess, "run", _docker(stderr, calls=calls))
    assert f.broker_refused_images([TLSX, NUCLEI, NAABU]) == [TLSX]
    # One call, through the same allowlist a run goes through; an image not pulled is no refusal.
    assert calls == [["docker", "image", "inspect", "--format", "{{.Id}}", TLSX, NUCLEI, NAABU]]


def test_no_docker_proves_nothing(monkeypatch):
    monkeypatch.setattr(f.subprocess, "run", _docker(raises=FileNotFoundError("docker")))
    assert f.broker_refused_images([TLSX]) == []
    monkeypatch.setattr(f.subprocess, "run", _docker(raises=subprocess.TimeoutExpired("docker", 30)))
    assert f.broker_refused_images([TLSX]) == []
    monkeypatch.setattr(f.subprocess, "run", _docker("Cannot connect to the Docker daemon\n"))
    assert f.broker_refused_images([TLSX]) == []


def test_no_images_asks_nothing(monkeypatch):
    calls = []
    monkeypatch.setattr(f.subprocess, "run", _docker(calls=calls))
    assert f.broker_refused_images([]) == []
    assert calls == []


def test_the_images_asked_about_are_every_pinned_tool_image():
    refs = f.pinned_images()
    assert refs and all("@sha256:" in r for r in refs)
    from recon.helpers.docker_helpers import HELPER_IMAGE
    from recon.project_settings import DEFAULT_SETTINGS
    assert HELPER_IMAGE in refs
    assert DEFAULT_SETTINGS["TLSX_DOCKER_IMAGE"] in refs


# --------------------------------------------------------------------------- the whole check


def test_check_names_both_parts(dirs, monkeypatch):
    image, code = dirs
    _write(image / "entrypoint.sh", "#!/bin/sh\nv1\n")
    monkeypatch.setattr(f.subprocess, "run", _docker(
        f"Error response from daemon: denied by docker-broker: image '{TLSX}' is not a tool image\n"))
    problems = f.check(image, code, images=[TLSX, NUCLEI])
    assert problems == [
        "the recon image was built from other code: entrypoint.sh changed since",
        "the docker-broker was built from other code: it refuses 1 of the 2 tool images this code runs (tlsx)",
    ]


def test_check_is_empty_when_everything_matches(dirs, monkeypatch):
    monkeypatch.setattr(f.subprocess, "run", _docker(f"Error: No such image: {TLSX}\n"))
    assert f.check(*dirs, images=[TLSX]) == []


def test_a_mismatch_ends_the_run_before_any_tool(monkeypatch, capsys):
    monkeypatch.setattr(f, "check", lambda: ["the recon image was built from other code: entrypoint.sh changed since"])
    with pytest.raises(SystemExit) as ei:
        f.require_images_match_code("Partial Recon")
    assert ei.value.code == 1
    out = capsys.readouterr().out
    assert "[!][Partial Recon] This scan's images do not match the RedAmon code it runs:" in out
    assert "[!][Partial Recon]   - the recon image was built from other code" in out
    assert "Nothing was scanned. Run ./redamon.sh update to rebuild them." in out


def test_a_match_says_nothing(monkeypatch, capsys):
    monkeypatch.setattr(f, "check", lambda: [])
    assert f.require_images_match_code("Pipeline") is None
    assert capsys.readouterr().out == ""


def test_both_entrypoints_run_it_before_any_tool():
    main = (PROJECT_ROOT / "recon" / "main.py").read_text()
    partial = (PROJECT_ROOT / "recon" / "partial_recon.py").read_text()
    assert 'require_images_match_code("Pipeline")' in main
    assert main.index('require_images_match_code("Pipeline")') < main.index("from recon.project_settings import")
    assert partial.index('require_images_match_code("Partial Recon")') \
        < partial.index("statuses, completed = _run_tool(tool_id")
