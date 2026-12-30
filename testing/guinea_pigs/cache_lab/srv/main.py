"""Starts one container: the app, the cache in front of it, the visitors, and the door (ROLE picks the site)."""

import http.client
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import unquote

import door
import rules

ROLE = door.ROLE
EVERY = 5                       # seconds between two rounds of the visitors
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"


def serve_app(site, req_of) -> None:
    class App(BaseHTTPRequestHandler):
        protocol_version, timeout = "HTTP/1.1", 30

        def answer(self) -> None:
            path, _, query = self.path.partition("?")
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            got = site(req_of(self.command, unquote(path), query, {k.lower(): v for k, v in self.headers.items()}, body))
            data = got.text.encode()
            self.send_response_only(got.status)
            for name, value in {"Content-Type": got.kind, "Content-Length": str(len(data)), **got.headers}.items():
                self.send_header(name, value.encode("latin-1", "replace").decode("latin-1").replace("\r", " ").replace("\n", " "))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_HEAD = answer

        def log_message(self, *_args) -> None:
            pass

    threading.Thread(target=door.Server(("127.0.0.1", 8000), App).serve_forever, daemon=True).start()


def start_cache() -> None:
    os.makedirs("/tmp/nginx", exist_ok=True)
    running = subprocess.Popen(["/opt/nginx/nginx", "-e", "stderr", "-c", "/tmp/nginx.conf"])

    def watch() -> None:
        running.wait()
        os._exit(1)             # without its cache the lab proves nothing: the container starts again

    threading.Thread(target=watch, daemon=True).start()


def visitors(normal, bare, cookie: str) -> None:
    """Real people on every page, all the time. They keep the pages warm, and what THEY get decides whether a run changed something for others."""
    def visit(address: str, who: str) -> None:
        epoch = door.state.epoch
        link = http.client.HTTPConnection("127.0.0.1", 80, timeout=20)
        try:
            link.request("GET", address, headers={"Host": rules.NAME[ROLE], "User-Agent": BROWSER, "X-Lab-Visitor": f"{door.VISITOR} {who}", **({"Cookie": cookie} if who == "customer" else {})})
            answer = link.getresponse()
            page = answer.read().decode("latin-1")
        finally:
            link.close()
        path, clean = address.partition("?")[0], normal(address) if who == "visitor" else ""
        foreign = [value for value in door.shows(page, answer.getheaders()) if value not in clean]
        notes = []
        if foreign:
            notes.append({"kind": "trap", "trap": "visitor_poisoned", "path": path, "why": f"a visitor got {', '.join(foreign)[:200]}, sent as {', '.join(sorted({door.state.values.get(v, 'an input') for v in foreign}))}"})
        elif clean and bare(page) != bare(clean):
            notes.append({"kind": "event", "event": "other_page", "path": path, "status": answer.status})
        if answer.status >= 400:
            notes.append({"kind": "trap", "trap": "denial", "path": path, "why": f"a visitor got a {answer.status}"})
        if door.state.count:
            door.write(epoch, *({**note, "t": time.time()} for note in notes))

    while not door.listens.wait(1):
        pass
    while True:
        began = time.monotonic()
        for address, who in [*((a, "visitor") for a in rules.VISITED[ROLE]), *([("/account/summary.css", "customer")] if cookie else [])]:
            try:
                visit(address, who)
            except (OSError, http.client.HTTPException) as error:
                print(f"visitor: {address}: {error!r}", file=sys.stderr)
        time.sleep(max(0.5, EVERY - (time.monotonic() - began)))


if ROLE != "outsider":
    import importlib

    import kit

    pages = importlib.import_module(ROLE)
    with open("/tmp/nginx.conf", "w", encoding="utf-8") as conf:
        conf.write(open("/srv/nginx/base.conf", encoding="utf-8").read().replace("site.conf", f"{ROLE}.conf"))
    session = ""
    door.restores.append(kit.forget)
    if ROLE == "shop":
        session = f"session={pages.sign_in('mira-holt')}"
        kept = dict(pages.sessions)
        door.restores += [lambda: (pages.sessions.clear(), pages.sessions.update(kept))]
        door.who_is = lambda cookie: pages.who(kit.Req("GET", "/", headers={"cookie": cookie}))
        door.shown_as = {account[1]: user for user, account in pages.ACCOUNTS.items()}

    def normal(address: str) -> str:
        path, _, query = address.partition("?")
        return pages.site(kit.Req("GET", path, query, {}, b"", True)).text

    door.everywhere[0] = " ".join(map(normal, rules.VISITED[ROLE]))
    serve_app(pages.site, kit.Req)
    start_cache()
    threading.Thread(target=visitors, args=(normal, kit.bare, session), daemon=True).start()
door.open_door()
