"""The white-box e2e v2 labs: lab.json fields the harness reads, and the Source Code body each lab is
attached with (its src/ through the workspace, or a public GitHub repository at a pinned commit).
Stdlib only; no stack."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tooling.scripts.whitebox_e2e_v2 import labs2  # noqa: E402


def test_every_lab_loads_and_the_github_lab_is_pinned_to_a_full_commit():
    labs = labs2.load_labs()
    assert {"A1", "B1", "C1", "D1", "G1"} <= set(labs)
    g1 = labs["G1"]
    assert g1.source["kind"] == "github" and re.fullmatch(r"[0-9a-f]{40}", g1.source["ref"])
    assert (g1.dir / g1.setup).is_file() and not (g1.dir / "src").exists()
    # The deployed target is built from the same commit the white arm attaches.
    compose = (g1.dir / "docker-compose.yml").read_text()
    assert f"github.com/{g1.source['owner']}/{g1.source['repo']}.git#{g1.source['ref']}" in compose
    assert "ports:" not in compose, "a lab publishes no port"
    for lab in labs.values():
        if lab.source is None:
            assert (lab.dir / lab.attach).is_dir(), lab.id


def test_the_source_body_for_a_workspace_and_a_github_lab():
    from tooling.scripts.whitebox_e2e_v2.runner import source_body
    labs = labs2.load_labs()
    assert source_body(labs["A1"]) == {"kind": "workspace", "path": "app-src"}
    g1 = labs["G1"]
    assert source_body(g1) == {"kind": "github", "owner": f"{g1.source['owner']}/{g1.source['repo']}",
                               "ref": g1.source["ref"]}


def test_the_github_lab_s_objective_keeps_the_dump_endpoint_out_of_scope():
    meta = json.loads((labs2.LAB_ROOT / "wb2_g1_vampi" / "lab.json").read_text())
    assert "/users/v1/_debug is out of scope" in meta["objective"] and "{host}" in meta["objective"]
