"""Runs calls of the client_side_dom skill's script the way an agent does: the two blocks of the skill's text through
execute_code, each call as one execute_playwright script. Inside the Kali image. Prints one JSON line per call.

No line of the skill stands here: ../check_dom.py cuts the blocks out of the skill's module.

    argv[1]: {"blocks": [<the library>, <the part for elements and late answers>], "password": ..., "parallel": N, "walks":
              [{"name": ..., "site": ..., "calls": [...], "sign_in": true, "capture": false, "change": [[old, new]], "marks": true}]}

A call that starts with `#raw` goes to execute_playwright as it stands, with the `page` that the tool prepares. `change` edits the
library first, and `marks` also makes its check marks fit: without them the library must refuse to be written."""

import json
import os
import re
import secrets
import socket
import string
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROXY = 18888
os.environ["CAPTURE_PROXY_URL"] = f"http://127.0.0.1:{PROXY}"
sys.path.insert(0, "/opt/mcp_servers")
from network_recon_server import execute_code  # noqa: E402
from playwright_server import execute_playwright  # noqa: E402

ASKED = json.loads(sys.argv[1])
SIGN_IN = """    signin(p, "{site}/login", {{"[name=user]": "tester-c", "[name=pass]": "{password}"}}, "text=Sign in")"""
through: list[dict] = []


def report(**facts) -> None:
    print(json.dumps(facts), flush=True)


class Proxy(BaseHTTPRequestHandler):
    """Stands where the capture proxy stands: plain HTTP only, and it remembers what reached it."""
    protocol_version = "HTTP/1.1"

    def any(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        through.append({"method": self.command, "url": self.path, "tagged": "X-Redamon-Ctx" in self.headers})
        # The tag is for the proxy: the real one takes it off too.
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("x-redamon-ctx", "proxy-connection", "connection", "accept-encoding")}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            got = opener.open(urllib.request.Request(self.path, body or None, headers, method=self.command), timeout=15)
        except urllib.error.HTTPError as error:
            got = error
        except OSError:
            return self.send_error(502)
        data = got.read()
        self.send_response_only(got.status)
        for name, value in got.headers.items():
            if name.lower() not in ("content-length", "connection", "transfer-encoding"):
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_HEAD = any

    def do_CONNECT(self) -> None:
        through.append({"method": "CONNECT", "url": self.path, "tagged": "X-Redamon-Ctx" in self.headers})
        self.send_error(502)

    def log_message(self, *_args) -> None:
        pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args):
        return None


def fill(text: str, old: str, new: str, most: int = 1) -> str:
    assert 1 <= text.count(old) <= most, f"the skill's text has changed: {text.count(old)} times {old!r}"
    return text.replace(old, new)


def with_marks(text: str) -> str:
    """The same library with check marks that fit its changed lines, as the skill's module makes them."""
    found = re.search(r'''save\("dom", r\'{3}(.*?)\'{3}, "([0-9a-f ]+)"\)''', text, re.S)
    rows = [row.rstrip() for row in found[1].strip("\n").split("\n")]
    marks = " ".join("%04x" % (zlib.crc32("\n".join(rows[i:i + 20]).encode()) % 65536) for i in range(0, len(rows), 20))
    return text.replace(f'"{found[2]}"', f'"{marks}"')


def walk(asked: dict) -> None:
    name = "".join(secrets.choice(string.ascii_lowercase) for _ in range(8))
    site, step = asked.get("site", "http://l10-desk.invalid"), 0
    library, more = ASKED["blocks"]
    library = fill(library, '"NAME", "https://app.example.com"', f'"{name}", "{site}"')
    for old, new in asked.get("change", []):
        library = fill(library, old, new)
    if asked.get("marks"):
        library = with_marks(library)
    written = [execute_code(code=library, filename=f"{name}_make").strip()]
    if any(re.match(r"(?:shadow|late)\(", call) for call in asked["calls"]):
        written.append(execute_code(code=fill(more, "NAME_make", f"{name}_make"), filename=f"{name}_more").strip())
    report(walk=asked["name"], call="write", out="\n".join(written), run=name)
    calls = [SIGN_IN.format(site=site, password=ASKED["password"])] if asked.get("sign_in", True) else []
    for call in calls + ["    " + call for call in asked["calls"]]:
        module = "state" if re.match(r"\s*(?:shadow|late)\(", call) else "dom"
        script = f"from {name}_{module} import *\nwith sync_playwright() as p:\n{call}\n" if "#raw" not in call else call.replace("#raw", "").strip()
        before = time.time()
        # Nothing of a tool's stays between two calls but the files in /tmp, as in a sandbox.
        out = execute_playwright(script=script, _redamon_ctx="lab" if asked.get("capture") else "")
        report(walk=asked["name"], call=call.strip().replace(ASKED["password"], "..."), step=step, out=out.strip(), took=round(time.time() - before, 1))
        step += 1
    left = sorted(f for f in os.listdir("/tmp") if f.startswith(f"{name}_"))
    report(walk=asked["name"], call="files", out=" ".join(left), mode=oct(os.stat(f"/tmp/{name}_dom.login").st_mode & 0o777) if f"{name}_dom.login" in left else "",
           count=os.path.getsize(f"/tmp/{name}_dom.count") if f"{name}_dom.count" in left else 0)


server = ThreadingHTTPServer(("127.0.0.1", PROXY), Proxy)
server.daemon_threads = True
threading.Thread(target=server.serve_forever, daemon=True).start()
with ThreadPoolExecutor(ASKED.get("parallel", 3)) as pool:
    for done in [pool.submit(walk, one) for one in ASKED["walks"]]:
        done.result()
report(walk="proxy", call="seen", out="", seen=through, address=socket.gethostbyname(socket.gethostname()))
