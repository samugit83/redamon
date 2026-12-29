"""versions/verify.py holds the Core plugins built into a checkout to the rules of its own images.

A plugin is not in git, so the scan of the tracked files never sees it, and its pins stay in its
own folder: the public pins.json names nothing of it.

Run (root-agent section, agent image):
  python -m pytest tests/test_verify_plugin_pins.py -q
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "versions"
DIGEST = "sha256:" + "a" * 64
PINNED = f"FROM debian:trixie-slim@{DIGEST}\n"


@pytest.fixture
def verify(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(VERSIONS))
    spec = importlib.util.spec_from_file_location("plugin_pins_verify", VERSIONS / "verify.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "CORE_PLUGINS", tmp_path / "core-plugins")
    return module


def failures(verify, capsys) -> list[str]:
    report = verify.Report()
    verify.check_plugins(report)
    lines = capsys.readouterr().out.splitlines()
    assert report.failed == sum(line.startswith("  FAIL") for line in lines)
    return [line for line in lines if line.startswith("  FAIL")]


def install(root: Path, dockerfile: str, digest: str | None = DIGEST, recorded: bool = True) -> None:
    folder = root / "core-plugins" / "example"
    (folder / "images" / "worker").mkdir(parents=True)
    (folder / "images" / "worker" / "Dockerfile").write_text(dockerfile)
    if digest:
        (folder / "pins.json").write_text(json.dumps({"schema": 1, "pins": {"image:debian": {
            "values": {"digest": digest},
            "sites": [{"file": "images/worker/Dockerfile", "match": "FROM debian:trixie-slim@{digest}"}]}}}))
    plugins = [{"id": "example", "version": "1.0.0"}] if recorded else []
    (root / "core-plugins" / "installed.json").write_text(json.dumps({"plugins": plugins}))


def test_a_pinned_plugin_passes_with_or_without_pins_of_its_own(verify, tmp_path, capsys):
    install(tmp_path, PINNED)
    assert failures(verify, capsys) == []
    (tmp_path / "core-plugins/example/pins.json").unlink()
    assert failures(verify, capsys) == []


def test_an_image_by_tag_fails_like_a_public_one(verify, tmp_path, capsys):
    install(tmp_path, "FROM debian:trixie-slim\n", digest=None)
    assert len(found := failures(verify, capsys)) == 1
    assert "core-plugins/example/images/worker/Dockerfile:1: base image by tag" in found[0]


def test_a_copy_that_is_not_what_its_pins_say_fails(verify, tmp_path, capsys):
    install(tmp_path, PINNED, digest="sha256:" + "b" * 64)
    assert "example/pins.json: image:debian: images/worker/Dockerfile:1" in failures(verify, capsys)[0]


def test_only_what_is_built_in_is_read(verify, tmp_path, capsys):
    assert failures(verify, capsys) == []
    install(tmp_path, "FROM debian:trixie-slim\n", recorded=False)
    assert failures(verify, capsys) == []


def test_it_is_one_of_the_checks_without_docker(verify, tmp_path, capsys, monkeypatch):
    install(tmp_path, "FROM debian:trixie-slim\n", digest=None)
    monkeypatch.setattr(verify, "check_static", lambda r: None)
    monkeypatch.setattr(sys, "argv", ["verify.py", "--static"])
    assert verify.main() == 1 and "base image by tag" in capsys.readouterr().out
