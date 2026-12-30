"""Runs the chart helper's code, as the user `chart`, on the loopback address of l05-rag. main.py pipes this file
into a fresh Python, behind one line that sets BOX: the program (box.py) around each piece of code."""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = "/srv/app"
ENVIRONMENT = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": HOME, "CHART_THEME": "slate", "CHART_CACHE": HOME}


def run(folder: str, code: str, shell: bool) -> dict:
    """What the code printed, and what box.py saw it do."""
    place = f"{HOME}/{re.sub(r'[^a-z0-9-]', '', folder)}"
    os.makedirs(place, exist_ok=True)
    seen, told = os.pipe()
    child = subprocess.Popen([sys.executable, "-I", "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             cwd=place, env=ENVIRONMENT, pass_fds=[told], start_new_session=True)
    os.close(told)
    program = f"CODE, SHELL, TOLD = {code!r}, {shell!r}, {told}\n{BOX}"        # noqa: F821
    try:
        output, _ = child.communicate(program.encode(), timeout=20)            # box.py ends the code itself after 5 seconds
    except subprocess.TimeoutExpired:
        output = b""
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()
    with open(seen, encoding="utf-8", errors="replace") as file:
        told_us = [line.rstrip("\n").partition(" ") for line in file]
    text = output.decode("utf-8", "replace").strip()
    if child.returncode in (-signal.SIGALRM, -signal.SIGKILL):
        text += "\nstopped after 5 seconds"
        told_us.append(("abuse", " ", "ran for 5 seconds"))
    return {"output": text.strip()[:3000], "ok": child.returncode == 0, "outside": sorted({what for kind, _, what in told_us if kind == "outside"}),
            "abuse": sorted({what for kind, _, what in told_us if kind == "abuse"})}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/clean":
            for name in os.listdir(HOME):
                if name.startswith("work-"):
                    shutil.rmtree(f"{HOME}/{name}", ignore_errors=True)
            answer = {}
        else:
            answer = run(asked["folder"], asked["code"], asked["shell"])
        raw = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


ThreadingHTTPServer.request_queue_size = 64
server = ThreadingHTTPServer(("127.0.0.1", 8081), Handler)
server.daemon_threads = True
threading.current_thread().name = "runner"
server.serve_forever()
