"""Whoever reads one of RedAmon's generated files reads the installed plugins' copy of it, or stops.

Each reader runs in a process of its own, as a service that starts with the plugin installed."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core_plugin_example_tree import EXAMPLE_ID, add_example, write_record

REPO = Path(__file__).resolve().parents[1]
READERS = {
    "registry": "from recon_settings.loader import load_registry; print('example_core_plugin' in load_registry()['tools'])",
    "digest": "import hashlib; from recon_settings.loader import registry_path; print(hashlib.sha256(registry_path().read_bytes()).hexdigest())",
    "roe prompt": "from recon_settings.roe_parse_prompt import ROE_PARSE_REGISTRY_DIGEST as d; print(d)",
    "node filters": "from graph_db.node_filters.catalog import load_catalog; print('vuln.example_core_plugin' in load_catalog().kinds)",
    "schema": "from graph_db.schema_catalog import DOCUMENTED; print('ExampleNote' in DOCUMENTED)",
}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    root = tmp_path_factory.mktemp("core-plugins")
    record = add_example(root)
    subprocess.run([sys.executable, REPO / "tooling/scripts/build_edition.py", "--edition", root / ".edition", "--plugin", root / EXAMPLE_ID],
                   check=True, capture_output=True)
    write_record(root, record)
    name_edition(root)
    return root


def name_edition(root, sha256=None):
    record = json.loads((root / "installed.json").read_text())
    record["edition"] = {"sha256": sha256 or hashlib.sha256((root / ".edition/EDITION.json").read_bytes()).hexdigest()}
    (root / "installed.json").write_text(json.dumps(record))


@pytest.fixture
def installed(built, tmp_path):
    return Path(shutil.copytree(built, tmp_path / "core-plugins"))


def read(reader, root, **env):
    done = subprocess.run([sys.executable, "-c", READERS[reader]], cwd=REPO, capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(REPO), "REDAMON_CORE_PLUGINS_DIR": str(root), **env})
    return done.stdout.strip(), done.stderr


@pytest.mark.parametrize("reader", ["registry", "node filters", "schema"])
def test_it_is_the_plugins_when_one_is_installed(built, tmp_path, reader):
    assert read(reader, built)[0] == "True"
    assert read(reader, tmp_path)[0] == "False"


def test_the_prompt_the_registry_and_the_webapp_have_one_digest(built):
    digest = hashlib.sha256((built / ".edition/recon_settings/registry.json").read_bytes()).hexdigest()
    assert read("digest", built)[0] == read("roe prompt", built)[0] == digest
    assert digest in (built / ".edition/webapp/src/lib/reconSettings/registryDigest.generated.ts").read_text()


@pytest.mark.parametrize("reader, path, error", [
    ("registry", "recon_settings/registry.json", "RegistryUnavailable"), ("roe prompt", "recon_settings/roe_parse_prompt.py", "EditionError"),
    ("node filters", "graph_db/node_filters/catalog.json", "CatalogError"), ("schema", "graph_db/schema_catalog.py", "EditionError"),
])
@pytest.mark.parametrize("damage", ["changed", "gone", "another edition", "no edition"])
def test_a_wrong_one_is_an_error_and_never_the_public_file(installed, reader, path, error, damage):
    file = installed / ".edition" / path
    if damage == "changed":
        file.write_text(file.read_text() + "\n")
    elif damage == "gone":
        file.unlink()
    elif damage == "another edition":
        name_edition(installed, "0" * 64)
    else:
        shutil.rmtree(installed / ".edition")
    out, said = read(reader, installed)
    assert out == "" and error in said.splitlines()[-1], said


@pytest.mark.parametrize("reader, path, error", [
    ("registry", "recon_settings/registry.json", "RegistryUnavailable"), ("node filters", "graph_db/node_filters/catalog.json", "CatalogError"),
    ("schema", "graph_db/schema_catalog.py", "EditionError"),
])
def test_one_made_from_other_public_files_is_an_error(installed, reader, path, error):
    """As after a `git pull` alone, where the containers that mount the checkout read the newer files."""
    at = installed / ".edition/EDITION.json"
    sealed = json.loads(at.read_text())
    sealed["replaces"][path] = "0" * 64
    at.write_text(json.dumps(sealed))
    name_edition(installed)
    said, failed = read(reader, installed)
    assert said == "" and error in failed and "is not the one the installed plugins' edition was built from" in failed


def test_an_edition_no_record_names_is_never_read(installed):
    record = json.loads((installed / "installed.json").read_text())
    (installed / "installed.json").write_text(json.dumps({**record, "edition": None}))
    assert [read(r, installed)[0] for r in ("registry", "node filters", "schema")] == ["False"] * 3
    # No plugin loads from a record that cannot be read, so neither do their files.
    (installed / "installed.json").write_text("{")
    assert [read(r, installed)[0] for r in ("registry", "node filters", "schema")] == ["False"] * 3


def test_a_registry_named_by_hand_still_wins(built):
    assert read("registry", built, RECON_SETTINGS_REGISTRY=str(REPO / "recon_settings/registry.json"))[0] == "False"


def test_a_scanner_image_without_core_hooks_reads_its_own(tmp_path, built):
    """The scanners' images carry graph_db alone, and some recon_settings."""
    for package in ("graph_db", "recon_settings"):
        shutil.copytree(REPO / package, tmp_path / package, ignore=shutil.ignore_patterns("__pycache__"))
    for reader in ("registry", "node filters", "schema"):
        done = subprocess.run([sys.executable, "-c", READERS[reader]], cwd=tmp_path, capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(tmp_path), "REDAMON_CORE_PLUGINS_DIR": str(built)})
        assert done.stdout.strip() == "False", done.stderr
