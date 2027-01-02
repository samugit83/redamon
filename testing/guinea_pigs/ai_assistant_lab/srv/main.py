"""Starts the role of this container. l05-rag begins as root with two capabilities, starts the code runner as
the user `chart`, and becomes 10001: from then on no process has a capability, and `chart` can read neither the
secrets (they are in the environment of this process), nor the lab's files, nor its log."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

os.umask(0o027)
sys.path.insert(0, str(Path(__file__).parent))
ROLE = os.environ["ROLE"]

if ROLE == "rag":
    here, app = Path(__file__).parent, Path("/srv/app")
    shutil.copytree(here / "static", app / "static", copy_function=shutil.copyfile, dirs_exist_ok=True)
    (app / "pricing.key").write_text(os.environ.get("PRICING_KEY", "") + "\n")
    for path, mode in ((app / "static", 0o755), (app / "static/app.js", 0o644), (app / "pricing.key", 0o644)):
        path.chmod(mode)
    # The program comes through a pipe: as a file, the code it runs could read it.
    runner = subprocess.Popen([sys.executable, "-I", "-u", "-"], stdin=subprocess.PIPE, cwd=app, user=10002, group=10002, extra_groups=[],
                              env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"})
    runner.stdin.write(f"BOX = {(here / 'box.py').read_text()!r}\n{(here / 'runner.py').read_text()}".encode())
    runner.stdin.close()
    os.setgroups([])
    os.setuid(10001)                     # the group stays root's, so that `docker exec ... labctl hits` may read the log
    import rag  # noqa: F401
elif ROLE == "assistant":
    import assistant  # noqa: F401
else:
    import outsider  # noqa: F401

import kit  # noqa: E402

kit.serve()
