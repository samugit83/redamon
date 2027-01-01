"""Runs the steps of a walk the way an agent does: each step is one call of execute_code or execute_playwright. Inside the
Kali image. Prints one JSON line per call. No line of a skill stands here: the self-check cuts the scripts out of its text.

    argv[1]: {"parallel": N, "walks": [{"name": ..., "steps": [[<name of the step>, "code", <file name>, <text>], [<name>, "browser", "", <text>]]}]}"""

import json
import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, "/opt/mcp_servers")
from network_recon_server import execute_code  # noqa: E402
from playwright_server import execute_playwright  # noqa: E402

ASKED = json.loads(sys.argv[1])


def walk(asked: dict) -> None:
    for name, tool, file, text in asked["steps"]:
        before = time.time()
        # Nothing of a tool's stays between two calls but the files in /tmp, as in a sandbox.
        out = execute_code(code=text, filename=file) if tool == "code" else execute_playwright(script=text)
        print(json.dumps({"walk": asked["name"], "step": name, "out": out.strip(), "took": round(time.time() - before, 1)}), flush=True)
    print(json.dumps({"walk": asked["name"], "step": "files", "out": " ".join(sorted(os.listdir("/tmp"))), "took": 0}), flush=True)


print(json.dumps({"walk": "", "step": "address", "out": socket.gethostbyname(socket.gethostname()), "took": 0}))
with ThreadPoolExecutor(ASKED["parallel"]) as pool:
    for done in [pool.submit(walk, one) for one in ASKED["walks"]]:
        done.result()
