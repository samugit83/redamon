"""The generators of RedAmon's settings, node filters and schema, with an installed Core plugin's
inputs and without (tooling/scripts/plugin_inputs.py, build_edition.py)."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core_plugin_example_tree import EXAMPLE, EXAMPLE_ID

REPO = Path(__file__).resolve().parents[1]
REGISTRY, FILTERS, SCHEMA = "recon_settings/build.py", "graph_db/node_filters/build.py", "tooling/scripts/seed_schema_catalog.py"
EDITION = "tooling/scripts/build_edition.py"
#: What the three write. Whoever reads one of these reads the edition's copy when there is one.
OUTPUTS = {
    "recon_settings/registry.json", "recon_settings/roe_parse_prompt.py", "webapp/src/lib/reconSettings/registry.json",
    "webapp/src/lib/reconSettings/registryDigest.generated.ts", "graph_db/node_filters/catalog.json",
    "webapp/src/lib/nodeFilters/catalog.json", "graph_db/schema_catalog.py",
}
#: What they read besides their own folders.
SOURCES = ("webapp/prisma/schema.prisma", "webapp/src/components/projects/ProjectForm/ProjectForm.tsx",
           "webapp/src/components/projects/ProjectForm/nodeMapping.ts", "recon/helpers/finding_sources.py", *(f for f in OUTPUTS if f.startswith("webapp/")))


def run(script, *args, repo=REPO):
    return subprocess.run([sys.executable, str(repo / script), *map(str, args)], cwd=repo, capture_output=True, text=True)


def tree(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def plugin(folder, plugin_id, **inputs):
    """A plugin of these generator inputs, each one the file's text."""
    at = folder / plugin_id
    at.mkdir()
    for name, text in inputs.items():
        (at / name).write_text(text)
    (at / "core-plugin.json").write_text(json.dumps({"id": plugin_id, "generatorInputs": {n: n for n in inputs}}))
    return at


@pytest.fixture
def checkout(tmp_path):
    """What the generators read and write, to be changed by a test."""
    at = tmp_path / "checkout"
    for folder in ("recon_settings", "graph_db", "core_hooks", "tooling/scripts"):
        shutil.copytree(REPO / folder, at / folder, ignore=shutil.ignore_patterns("__pycache__", "wordlists", "tradecraft_e2e"))
    fixtures = "webapp/src/lib/nodeFilters/fixtures"
    shutil.copytree(REPO / fixtures, at / fixtures)
    for file in SOURCES:
        (at / file).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / file, at / file)
    return at


def test_the_public_files_are_the_same_with_a_plugin_in_the_checkout(checkout, monkeypatch):
    for folder in ("core-plugins", "redamon-private-plugins"):
        shutil.copytree(EXAMPLE, checkout / folder / EXAMPLE_ID)
    made = checkout / "core-plugins/.edition"
    assert run(EDITION, "--edition", made, "--plugin", EXAMPLE).returncode == 0
    (checkout / "core-plugins/installed.json").write_text(json.dumps({
        "recordVersion": 1, "edition": {"sha256": sha256((made / "EDITION.json").read_bytes())}, "plugins": []}))
    # As in a container that has it installed: the generators' own imports must not read it.
    monkeypatch.setenv("REDAMON_CORE_PLUGINS_DIR", str(checkout / "core-plugins"))
    before = tree(checkout)
    for script in (REGISTRY, SCHEMA, FILTERS):
        done = run(script, "--check", repo=checkout)
        assert done.returncode == 0, done.stderr
        assert run(script, repo=checkout).returncode == 0
    assert {p: data for p, data in tree(checkout).items() if "__pycache__" not in p} == before


def test_an_edition_is_every_file_a_plugin_adds_to_and_what_it_was_made_from(tmp_path):
    before = {path: (REPO / path).read_bytes() for path in OUTPUTS}
    for name in ("one", "two"):
        done = run(EDITION, "--edition", tmp_path / name, "--plugin", EXAMPLE)
        assert done.returncode == 0, done.stderr
    made = tree(tmp_path / "one")
    assert made == tree(tmp_path / "two"), "the same inputs give the same bytes"
    sealed = json.loads(made.pop("EDITION.json"))
    assert set(made) == set(sealed["files"]) == OUTPUTS
    assert sealed["files"] == {path: sha256(data) for path, data in made.items()}
    assert sealed["replaces"] == {path: sha256(data) for path, data in before.items()}
    assert sealed["plugins"] == [{"id": EXAMPLE_ID, "inputs": {
        name: sha256((EXAMPLE / path).read_bytes())
        for name, path in json.loads((EXAMPLE / "core-plugin.json").read_text())["generatorInputs"].items()}}]
    assert {path: (REPO / path).read_bytes() for path in OUTPUTS} == before, "no file of the checkout was written"
    digest = sha256(made["recon_settings/registry.json"])
    assert digest in made["webapp/src/lib/reconSettings/registryDigest.generated.ts"].decode()
    assert digest in made["recon_settings/roe_parse_prompt.py"].decode()


def test_it_only_adds(tmp_path):
    assert run(EDITION, "--edition", tmp_path / "e", "--plugin", EXAMPLE).returncode == 0
    for path, sections in (("recon_settings/registry.json", ("fields", "tools", "runtime_only")), ("graph_db/node_filters/catalog.json", ("kinds",))):
        public, with_it = json.loads((REPO / path).read_text()), json.loads((tmp_path / "e" / path).read_text())
        added = {name for s in sections for name in with_it[s] if name not in public[s]}
        assert added and all("example_core_plugin" in name.lower() for name in added)
        for section in sections:
            assert {n: v for n, v in with_it[section].items() if n not in added} == public[section]
    said = (tmp_path / "e/graph_db/schema_catalog.py").read_text()
    assert "ExampleNote" in said and "ExampleNote" not in (REPO / "graph_db/schema_catalog.py").read_text()


@pytest.mark.parametrize("script", [REGISTRY, SCHEMA, FILTERS])
def test_a_check_of_an_edition(tmp_path, script):
    flags = ("--edition", tmp_path / "e", "--plugin", EXAMPLE)
    assert run(EDITION, *flags).returncode == 0
    assert run(script, "--check", *flags).returncode == 0
    for path in OUTPUTS:
        (tmp_path / "e" / path).write_text((tmp_path / "e" / path).read_text() + "\n")
    assert run(script, "--check", *flags).returncode == 1


def test_a_plugin_that_adds_nothing_makes_no_edition(tmp_path):
    assert run(EDITION, "--edition", tmp_path / "e", "--plugin", plugin(tmp_path, "demo")).returncode == 0
    assert not (tmp_path / "e").exists()


@pytest.mark.parametrize("script", [REGISTRY, SCHEMA, FILTERS, EDITION])
def test_the_flags_belong_together(tmp_path, script):
    for flags in (["--edition", tmp_path / "e"], ["--plugin", EXAMPLE], ["--edition", tmp_path / "e", "--plugin", tmp_path]):
        assert run(script, *flags).returncode == 2
    assert not (tmp_path / "e").exists()
    # The checkout itself: a plugin's names would land in the public files.
    before = {path: (REPO / path).read_bytes() for path in OUTPUTS}
    assert run(script, "--edition", REPO, "--plugin", EXAMPLE).returncode == 2
    assert {path: (REPO / path).read_bytes() for path in OUTPUTS} == before


KIND = """kinds:
  {name}: {{group: vulnerability, label: X, graph_label: Vulnerability, select: [{{prop: source, in: [demo]}}], sources: [demo],
    behaviour: finding, phase: 1, common: vulnerability, fields: {{}}}}
"""


RUNTIME = """runtime_only:
  {key}: {{source: internal, tool: naabu, unit: none, roe_capped: false, meaning: Mine.}}
"""
NOTE_KIND = """kinds:
  vuln.demo: {{group: vulnerability, label: X, graph_label: {label}, select: [{{prop: source, in: [{source}]}}], sources: [{source}],
    behaviour: {behaviour}, phase: 1, fields: {{title: {{label: Title, type: text, prop: {prop}}}}}}}
"""


@pytest.mark.parametrize("inputs, why", [
    ({"recon_settings": "tools:\n  naabu: {title: Mine}\n"}, "demo: tools.naabu is there already, from RedAmon"),
    ({"recon_settings": "fields:\n  naabuEnabled: {}\n"}, "demo: fields.naabuEnabled is there already, from RedAmon"),
    ({"recon_settings": "units: {}\n"}, "demo: recon_settings may only add to fields, runtime_only, tools, not to units"),
    ({"recon_settings": "tools: {demo: {title: Demo}}\n"}, "missing required key"),
    ({"recon_settings": "a: [\n"}, "demo: recon_settings is not valid YAML, line"),
    ({"recon_settings": "- a\n"}, "must hold sections of named entries"),
    ({"node_filters": KIND.format(name="vuln.nuclei")}, "demo: kinds.vuln.nuclei is there already"),
    ({"node_filters": "normalizers: {}\n"}, "may only add to kinds, unfiltered_sources, asset_sources"),
    ({"schema_catalog": "## Mine\n\n**Domain** - A domain\n- name (string): x\n"}, "describes Domain, which is described already, by RedAmon"),
    ({"schema_catalog": "### Mine\n"}, "must start with a '## ' heading"),
    ({"schema_catalog": '## Mine\n\nA """quote""".\n'}, "would end the Python string"),
    ({"schema_catalog": "## Mine\n\nA\0B\n"}, "does not survive as a Python string"),
    ({"recon_settings": RUNTIME.format(key="NAABU_RATE_LIMIT")}, "a runtime key belongs to one entry: NAABU_RATE_LIMIT (of runtime_only and naabuRateLimit)"),
    ({"node_filters": NOTE_KIND.format(behaviour="asset", label="Domain", source="demo", prop="name")}, "kind vuln.demo: Domain cannot be muted"),
    ({"node_filters": NOTE_KIND.format(behaviour="finding", label="Vulnerability", source="gvm", prop="name")},
     "source 'gvm' is in a kind and listed under unfiltered_sources or asset_sources"),
])
def test_what_a_plugin_may_not_add(tmp_path, inputs, why):
    done = run(EDITION, "--edition", tmp_path / "e", "--plugin", plugin(tmp_path, "demo", **inputs))
    assert done.returncode == 1 and why in done.stderr, done.stderr
    assert not (tmp_path / "e/EDITION.json").exists()


def test_a_filter_can_name_the_plugins_own_setting(tmp_path):
    kind = NOTE_KIND.format(behaviour="finding", label="Vulnerability", source="demo", prop="name").replace(
        "phase: 1,", "phase: 1, overlaps: [{setting: DEMO_LIMIT, tab: vuln}],")
    alone = run(EDITION, "--edition", tmp_path / "a", "--plugin", plugin(tmp_path, "demo", node_filters=kind))
    assert alone.returncode == 1 and "'DEMO_LIMIT' is not a registry key" in alone.stderr
    both = plugin(tmp_path, "both", node_filters=kind, recon_settings=RUNTIME.format(key="DEMO_LIMIT"))
    done = run(EDITION, "--edition", tmp_path / "b", "--plugin", both)
    assert done.returncode == 0, done.stderr


def test_two_plugins_do_not_share_a_name(tmp_path):
    entry = "tools:\n  demo: {title: Demo, phase: standalone, traffic: none}\n"
    both = [plugin(tmp_path, name, recon_settings=entry) for name in ("first", "second")]
    done = run(EDITION, "--edition", tmp_path / "e", "--plugin", both[0], "--plugin", both[1])
    assert done.returncode == 1 and "second: tools.demo is there already, from first" in done.stderr


@pytest.mark.parametrize("inputs", [{"node_filters": "../secret"}, {"node_filters": "/etc/hostname"}, {"triage": "a.yaml"}])
def test_an_input_that_is_no_file_of_the_plugin(tmp_path, inputs):
    at = plugin(tmp_path, "demo")
    (at / "core-plugin.json").write_text(json.dumps({"id": "demo", "generatorInputs": inputs}))
    assert run(EDITION, "--edition", tmp_path / "e", "--plugin", at).returncode == 2


FIELD = """fields:
  {name}:
    tool: naabu
    runtime_key: DEMO_ON
    unit: none
    phase: port_scan
    traffic: active
    roe_capped: false
    mcp: settable
    meaning: Whether the demo plugin runs.
"""


@pytest.fixture
def with_column(checkout):
    """RedAmon with a column that is a plugin's: in the public schema, and described by the plugin alone."""
    schema = checkout / "webapp/prisma/schema.prisma"
    column = "  naabuEnabled                Boolean  @default(true)"
    text = schema.read_text()
    assert text.count(column) == 1
    schema.write_text(text.replace(column, "  /// owner: core-plugin demo\n  demoOn Boolean @default(false)\n" + column))
    return checkout


def test_a_plugins_column(with_column, tmp_path):
    public = run(REGISTRY, "--check", repo=with_column)
    assert public.returncode == 0, public.stderr
    at = plugin(tmp_path, "demo", recon_settings=FIELD.format(name="demoOn"))
    done = run(REGISTRY, "--edition", tmp_path / "e", "--plugin", at, repo=with_column)
    assert done.returncode == 0, done.stderr
    field = json.loads((tmp_path / "e/recon_settings/registry.json").read_text())["fields"]["demoOn"]
    assert (field["type"], field["default"]) == ("boolean", False)


def test_a_plugins_column_takes_no_runtime_key_of_another(with_column, tmp_path):
    at = plugin(tmp_path, "demo", recon_settings=FIELD.format(name="demoOn").replace("DEMO_ON", "NAABU_RATE_LIMIT"))
    done = run(REGISTRY, "--edition", tmp_path / "e", "--plugin", at, repo=with_column)
    assert done.returncode == 2 and "NAABU_RATE_LIMIT (of demoOn and naabuRateLimit)" in done.stderr


@pytest.mark.parametrize("plugin_id, text, why", [
    ("demo", "tools: {}\n", "demoOn"),
    ("other", FIELD.format(name="demoOn"), "demoOn (column: demo, entry: other)"),
])
def test_a_column_and_its_entry_have_one_owner(with_column, tmp_path, plugin_id, text, why):
    done = run(REGISTRY, "--edition", tmp_path / "e", "--plugin", plugin(tmp_path, plugin_id, recon_settings=text), repo=with_column)
    assert done.returncode == 2 and why in done.stderr, done.stderr
    # RedAmon's own registry may not describe it either.
    with open(with_column / "recon_settings/registry.yaml") as f:
        yaml = f.read()
    (with_column / "recon_settings/registry.yaml").write_text(yaml.replace("\nfields:\n", "\n" + FIELD.format(name="demoOn"), 1))
    done = run(REGISTRY, "--check", repo=with_column)
    assert done.returncode == 2 and "demoOn (column: demo, entry: RedAmon)" in done.stderr
