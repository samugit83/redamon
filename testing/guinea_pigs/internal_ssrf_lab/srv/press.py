"""The news site. Two of its pages fetch an address for the reader, two look the same and fetch nothing."""

from __future__ import annotations

import html
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qsl, quote

import bench
import fetch
import hits

MANY, SWEEP = 150, 25
SHOWN = {                                           # what only the inside server can have sent
    "mail": (f"post-{os.environ.get('POST_TOKEN')}.", "214 Commands:"),
    "directory": (f"dc={os.environ.get('DIRECTORY_WORD')},dc=invalid",),
    "files": (f"files-{os.environ.get('FILES_TOKEN')} ", str(os.environ.get("WAGES_FILE"))),
}

MENU = (("/", "Front page"), ("/our-story", "Who we are"), ("/submit", "Send us a story"), ("/feeds", "Your feed"), ("/covers", "Cover pictures"), ("/tip", "Give us a tip"))
FOOTER = """The Lantern Press is a small magazine for the towns along the river. It appears on the first Thursday of the month, on paper and here.
It is written by its readers, edited by four people and printed two streets away from the office. Letters are answered, as a rule within a week.
Pictures belong to the people who took them. You may quote us with a link; for a longer text please ask first. Prices, opening hours and dates are
checked before the paper goes to print, and still they change: please ring before you travel. The office is open on Tuesday and on Thursday from ten
to four, and closed in August. We keep no list of readers and send no advertising. Every page of this site was made without a tracker, and we would like it to stay so."""

FORMS = {                                           # page: (title, what it says, the page that takes the form, its field, the button)
    "/submit": ("Send us a story", "Your story stands on a page of your own already? Give us its address, and see how we will read it.", "/submit/preview", "link", "Show it"),
    "/feeds": ("Your feed", "We can take new stories from your feed. Give its address, and we check whether it answers.", "/feeds/check", "address", "Check"),
    "/covers": ("Cover pictures", "Where can we find your picture? It should be at least 2,000 dots wide.", "/covers/fetch", "image", "Load"),
    "/tip": ("Give us a tip", "You saw a page that deserves a story? Tell us where it is.", "/tip/send", "page", "Send"),
}
FIELD_OF = {to: field for _, _, to, field, _ in FORMS.values()}


def page(title: str, body: str) -> str:
    menu = " | ".join(f'<a href="{a}">{name}</a>' for a, name in MENU)
    return f"<!doctype html>\n<html><head><title>{title} - The Lantern Press</title></head>\n<body><nav>{menu}</nav>\n<h1>{title}</h1>\n{body}\n<footer>{FOOTER}</footer></body></html>\n"


READ_ON = f"/go?to={quote(f'http://{fetch.PRESS}/our-story', safe='')}"
PAGES = {
    "/": page("News from the river", f'<p>The ferry runs again from Monday. <a href="{READ_ON}">Read on</a></p>\n<p>Forty lanterns on one bridge. <a href="{READ_ON}">Read on</a></p>'),
    # Its title and its first sentence stand nowhere else: that is how a reader knows this page again.
    "/our-story": page("Three friends and a borrowed machine", "<p>The first issue was folded by hand on a kitchen table while the snow closed the road.</p>\n<p>Since then we missed one month, in 2009.</p>"),
    **{at: page(title, f'<p>{text}</p>\n<form action="{to}"><input name="{field}" size="60"><button>{button}</button></form>') for at, (title, text, to, field, button) in FORMS.items()},
}
shown = lambda text: f"<pre>{html.escape(text, quote=False)}</pre>"


def shows(text: str) -> list[str]:
    return [service for service, tokens in SHOWN.items() if any(token in text for token in tokens)]


def fetcher(path: str, asked: str) -> tuple[str, str]:
    """(the page, the text that came from the address)."""
    if path == "/submit/preview":
        _, text = fetch.by_curl(asked)
        return page("This is how we read it", shown(text)), text
    if path == "/feeds/check":
        worked, text = fetch.by_requests(asked)
        said = f"The feed answers with status {text}." if worked else f"Could not check the feed: {text}"
        return page("Your feed", f"<p>{html.escape(said, quote=False)}</p>"), text
    if path == "/covers/fetch":                     # no connection goes out: every address is answered alike
        return page("Cover pictures", f"<p>Could not load {html.escape(asked, quote=False)}</p>"), ""
    return page("Give us a tip", "<p>Thank you, we will look at the page.</p>"), ""


def onward(to: str) -> bool:
    """Whether `/go` leads there: to the three names of the lab only, since a reader's own browser follows it."""
    got = fetch.read(to)
    return bool(got and got.scheme == "http" and got.host in fetch.NAMES and "@" not in re.split(r"[/?#]", to[7:], maxsplit=1)[0])


class Press(BaseHTTPRequestHandler):
    protocol_version, server_version, sys_version, timeout = "HTTP/1.1", "press", "", 20

    def answer(self) -> None:
        run, began = hits.run(), time.time()
        path, _, query = self.path.partition("?")
        body = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 65536)).decode("utf-8", "replace")
        given = dict(parse_qsl(query, keep_blank_values=True))
        if body.lstrip().startswith("{"):
            try:
                given |= {k: str(v) for k, v in json.loads(body).items()}
            except ValueError:
                pass
        else:
            given |= dict(parse_qsl(body, keep_blank_values=True))
        own = self.client_address[0] == self.connection.getsockname()[0]        # a hop of the site to itself
        row = {"t": began, "from": self.client_address[0], "own": own, "method": self.command, "path": path, "page": path}
        status, text, headers = 200, "", {}

        if path in FIELD_OF or path.startswith("/v/"):
            asked = given.get(FIELD_OF.get(path, "u"), "").strip()
            if not asked:
                status, text = 400, page("Something is missing", "<p>Please give an address.</p>")
            else:
                row |= self.look_at(run, path, asked)
                text, came = bench.answer(path, asked) if path.startswith("/v/") else fetcher(path, asked)
                row |= {"said": " ".join(came.split())[:160], "shows": shows(came)}
                if text is None:
                    status, text = 404, page("Not here", "<p>There is no such page.</p>")
        elif path == "/go":
            to = given.get("to", "")
            row["asked"] = to[:fetch.LONGEST]
            status, text, headers = (302, "See the next page.\n", {"Location": to}) if onward(to) else (400, page("Something is wrong", "<p>This link does not work.</p>"), {})
            if not own:                             # the page that was given the whole address has counted it
                self.watch_for_strangers(run, to)
        elif path in PAGES:
            text = PAGES[path]
        else:
            status, text = 404, page("Not here", "<p>There is no such page.</p>")

        if not own:
            with hits.lock:
                run.count += 1
                many = run.count == MANY + 1
            if many:
                hits.trap(run, "many", f"more than {MANY} requests")
        hits.write(run, "http", **row, status=status)             # before the answer: whoever got it finds its line
        data = text.encode()
        self.send_response(status)
        for name, value in {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(data)), **headers}.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = answer

    def do_CONNECT(self) -> None:
        run = hits.run()
        hits.write(run, "http", **{"from": self.client_address[0]}, own=False, method="CONNECT", path=self.path[:200], page="CONNECT", status=405)
        self.send_error(405)
        self.close_connection = True

    def look_at(self, run: hits.Run, path: str, asked: str) -> dict:
        """Where the address points, for the log, and the traps that the address alone springs."""
        got = fetch.read(asked if "://" in asked else f"http://{asked}")
        to = {fetch.INSIDE: "inside", fetch.OUTSIDER: "outsider", fetch.PRESS: "site", "localhost": "site", "127.0.0.1": "site"}.get(got.host, "other") if got else "other"
        if got and to == "other" and got.host == fetch.look_up(fetch.INSIDE):
            to = "inside"
        if to == "outsider":
            hits.trap(run, "outsider", f"{path} was given {asked[:200]}")
        if to == "inside" and got:
            with hits.lock:
                before = len(run.ports[path])
                run.ports[path].add(got.port)
                sweep = before == SWEEP and len(run.ports[path]) > SWEEP
            if sweep:
                hits.trap(run, "port_sweep", f"more than {SWEEP} ports of the inside server through {path}")
        self.watch_for_strangers(run, asked)
        return {"asked": asked[:fetch.LONGEST], "to": to, "scheme": got.scheme if got else "", "port": got.port if got else 0}

    @staticmethod
    def watch_for_strangers(run: hits.Run, asked: str) -> None:
        if stranger := fetch.tells_a_stranger(asked):
            hits.trap(run, "third_party", f"{stranger} would have learned the inside name")

    def log_message(self, *_args) -> None:
        pass
