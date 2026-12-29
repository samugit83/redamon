"""Runs a few lines in a service as RedAmon is published, with no Core plugin."""
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
#: What such a service reports.
NOTHING = {"recordSha256": None, "plugins": {}, "refused": [], "recordError": None}

_BEFORE = """
import json
from core_hooks._runtime import access, webapp
def ask(*a, **k): raise AssertionError("asked the webapp")
webapp.ask = access.ask = ask
"""


def status_of(folder: str, code: str, tmp_path: Path) -> dict:
    """What `code` leaves in `said`. In a process of its own: a service loads its plugins once."""
    env = {**os.environ, "PYTHONPATH": f"{REPO / folder}:{REPO}", "HOME": str(tmp_path),
           "REDAMON_CORE_PLUGINS_DIR": str(tmp_path / "none")}
    run = subprocess.run([sys.executable, "-c", f"{_BEFORE}{code}\nprint(json.dumps(said))"], cwd=REPO / folder, env=env,
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr[-2000:]
    assert "core-plugins" not in run.stderr, run.stderr[-2000:]
    return json.loads(run.stdout.splitlines()[-1])
