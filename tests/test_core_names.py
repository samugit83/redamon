"""webapp/src/lib/corePlugins/coreNames.json: what no Core plugin may call its own, so that nothing
of RedAmon's own is deleted with a plugin's data. A label, log group or workspace folder added to
RedAmon must be in it."""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_the_list_is_current():
    done = subprocess.run([sys.executable, "tooling/scripts/gen_core_names.py", "--check"],
                          cwd=REPO, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr


def test_it_names_what_a_project_is_made_of():
    names = json.loads((REPO / "webapp/src/lib/corePlugins/coreNames.json").read_text(encoding="utf-8"))
    assert {"Domain", "Subdomain", "IP", "Vulnerability", "Muted", "KBChunk", "NVDChunk"} <= set(names["graphLabels"])
    assert {"agent", "recon"} <= set(names["logGroups"])
    assert {"notes", "uploads"} <= set(names["workspaceFolders"])
