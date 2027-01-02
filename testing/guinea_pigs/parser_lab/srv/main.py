"""Starts one site (ROLE picks it), and behind the gate the PHP program. When one of them ends, the container starts again."""

import os
import subprocess
import sys

os.umask(0o077)
open("/tmp/hits.jsonl", "a").close()
if os.environ["ROLE"] == "gate":
    # Loopback alone: whoever could ask this program directly would have no check to pass.
    subprocess.Popen(["php", "-d", "display_errors=0", "-d", "log_errors=0", "-d", "upload_tmp_dir=/tmp", "-S", "127.0.0.1:8001", "/srv/php/index.php"], stderr=subprocess.DEVNULL)
# One worker: accounts, sessions and counters live in its memory.
subprocess.Popen(["gunicorn", "--bind", "0.0.0.0:80", "--workers", "1", "--threads", "8", "--worker-tmp-dir", "/tmp", "--log-level", "warning", "--limit-request-line", "8190", f"{os.environ['ROLE']}:app"])
os.wait()
sys.exit(1)
