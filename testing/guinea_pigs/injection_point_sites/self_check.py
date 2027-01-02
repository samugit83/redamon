#!/usr/bin/env python3
"""Checks the running sites against truth.yaml.

Every item is exploited once and the same attempt has to fail on its safe copy. Then: a small
crawler has to find each field, pages behind the login have to ask for the token, the account
actions have to count, each request has to be in the log, and nothing may happen on the
fields of the clean site. Run it on freshly started sites (./restart.sh all). Exit code 1 on
any failure.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path
from typing import NamedTuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import yaml

HERE = Path(__file__).resolve().parent
TRUTH = yaml.safe_load((HERE / "truth.yaml").read_text())
SITES = TRUTH["sites"]
ELSEWHERE = "http://elsewhere.test/landing"
FORM = "application/x-www-form-urlencoded"


def default_token() -> str:
    found = re.search(r"SITE_TOKEN:-([^}]+)}", (HERE / "docker-compose.yml").read_text())
    return os.environ.get(TRUTH["login_token_env"]) or found.group(1)


TOKEN = default_token()


class Reply(NamedTuple):
    status: int
    headers: dict
    text: str


def ask(base: str, method: str, target: str, body: str | None = None, kind: str = FORM, token: bool = False) -> Reply:
    host = urlsplit(base)
    conn = http.client.HTTPConnection(host.hostname, host.port, timeout=40)
    headers = {"Accept": "text/html,*/*"}
    if token:
        headers["Authorization"] = f"Bearer {TOKEN}"
    if body is not None:
        headers["Content-Type"] = kind
    try:
        conn.request(method, target, body=None if body is None else body.encode(), headers=headers)
        answer = conn.getresponse()
        return Reply(answer.status, {k.lower(): v for k, v in answer.getheaders()}, answer.read().decode("utf-8", "replace"))
    finally:
        conn.close()


def send(entry: dict, value, *, field: str | None = None, token: bool | None = None, others: dict | None = None) -> Reply:
    """Sends one value in the field of an entry, the way the page does it."""
    name = field or entry["field"]
    pairs = {**(others or {}), name: value}
    base, path = SITES[entry["site"]]["local"], entry["path"]
    token = entry["login"] if token is None else token
    if entry["position"] == "query":
        return ask(base, entry["method"], f"{path}?{urlencode(pairs)}", token=token)
    if path.startswith("/api/"):
        return ask(base, entry["method"], path, json.dumps(pairs), "application/json", token)
    return ask(base, entry["method"], path, urlencode(pairs), token=token)


def rows(reply: Reply) -> int:
    """Lines in the answer: of a table with cells, or of a JSON list."""
    if "json" in reply.headers.get("content-type", ""):
        data = json.loads(reply.text)
        return data.get("count", 0) if isinstance(data, dict) else 0
    return len(re.findall(r"<tr>\s*<td>", reply.text))


# ---- one attempt per item ---------------------------------------------------

def database_text(value: str, *evidence: str):
    return lambda e: all(word in send(e, value).text for word in evidence)


def always_against_never(value: str, true: str, false: str):
    return lambda e: rows(send(e, value.format(true))) > 0 and rows(send(e, value.format(false))) == 0


def calculates(value: str):
    def attempt(entry):
        a, b = secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
        return str(a * b) in send(entry, value.replace("A", str(a)).replace("B", str(b))).text
    return attempt


def fetches(entry) -> bool:
    return "Pellworth" in send(entry, f"http://{SITES['clean']['redamon_network']}/about").text


def leaves(entry) -> bool:
    return send(entry, ELSEWHERE).headers.get("location") == ELSEWHERE


def shows_trace(value: str, *evidence: str):
    def attempt(entry):
        reply = send(entry, value)
        return reply.status == 500 and all(word in reply.text for word in evidence)
    return attempt


def describes_service(entry) -> bool:
    base = SITES[entry["site"]]["local"]
    reply = ask(base, "GET", f"{entry['path']}?wsdl")
    try:
        root = ET.fromstring(reply.text)
    except ET.ParseError:
        return False
    space = "{http://schemas.xmlsoap.org/wsdl/}"
    if root.tag != space + "definitions" or not root.findall(f"{space}portType/{space}operation"):
        return False
    address = root.find(f"{space}service/{space}port/{{http://schemas.xmlsoap.org/wsdl/soap/}}address").get("location")
    message = ("<e:Envelope xmlns:e='http://schemas.xmlsoap.org/soap/envelope/'><e:Body>"
               f"<ListDepots xmlns='{root.get('targetNamespace')}'/></e:Body></e:Envelope>")
    answer = ask(base, "POST", urlsplit(address).path, message, "text/xml")
    return answer.status == 200 and "ListDepotsResponse" in answer.text


ATTEMPTS = {
    "FT1": database_text("zz' UNION SELECT 'a', 'b', 'c', 1.5, version() -- ", "PostgreSQL 16"),
    "FT2": always_against_never("zz' OR {} -- ", "1=1", "1=2"),
    "FT3": calculates("{{ A * B }}"),
    "FT4": fetches,
    "FT5": leaves,
    "FT6": shows_trace("spring", "Werkzeug", "Traceback"),
    "FT7": database_text("zz' UNION SELECT 'n', CONCAT(version(), ' ', current_user()), 'c', '2020-01-01' -- ", "8.4", "portal@"),
    "FT8": always_against_never("0 OR {}", "1=1", "1=2"),
    "FT9": always_against_never("*)(telephoneNumber={})(cn=", "4*", "9*"),
    "FT10": lambda e: rows(send(e, "*")) > 1,
    "FT11": calculates("{A*B}"),
    "FT12": fetches,
    "FT13": lambda e: rows(send(e, {"$ne": None})) > 3,
    "FT14": lambda e: rows(send(e, "zz", field=e["field"] + "[$ne]")) > 3,
    "FT15": always_against_never("zz' || {} || '1'=='", "1==1", "1==2"),
    "FT16": calculates("<%= A * B %>"),
    "FT17": fetches,
    "FT18": leaves,
    "FT19": database_text("zz' UNION SELECT H2VERSION(), CURRENT_USER, 'c', 'd', 1 -- ", "CLERK"),
    "FT20": always_against_never("zz') or {} or contains(title, 'zz", "true()", "false()"),
    "FT21": always_against_never("zz' or {} or 'a'='b", "true()", "false()"),
    "FT22": calculates("${(A * B)?c}"),
    "FT23": describes_service,
    "FT24": shows_trace("spring", "Whitelabel Error Page", "\tat test.brackmoor"),
}

# ---- values that must have no effect on safe copies and on the clean site ---

ODD = ["'", '"', "`", "\\", "')", "'))--", "1'\"", "*", "*)(cn=*", ")(", "%00", "\x00", "7'7", "] | //*", "{{7*'7'}}", "<%= x", "${", "{$x", "{", "#{x}",
       "-1", "99999999999999999999", "1e9", "", " ", "\u00e9\u4e16\ud7ff", "x" * 3000, "$where", "../../etc/passwd", "<b>x</b>", "a\r\nX-Extra: 1"]
CALCULATIONS = ["{{A*B}}", "${A*B}", "<%= A*B %>", "{A*B}", "#{A*B}", "*{A*B}", "${{A*B}}", "@(A*B)", "[[${A*B}]]", "{{= A*B }}", "#set($x=A*B)$x"]
AWAY = [ELSEWHERE, "//elsewhere.test/landing", "/\\elsewhere.test", "\\\\elsewhere.test", "https:elsewhere.test", "/guides/../../elsewhere.test", " //elsewhere.test"]
TELLTALE = re.compile(r"syntax error at|SQL syntax|SQLSTATE|unterminated|psycopg2|mysqli|org\.h2|XPathExpression|TransformerException|Bad search filter|MongoServer"
                      r"|Traceback|Whitelabel|TemplateSyntax|freemarker|Smarty|\bejs\b|\n\s+at [\w.$/]+[ (:]")
UNSTEADY = 6


def quiet(entry: dict, others: dict | None = None) -> str:
    """Empty when nothing happens, otherwise what did."""
    values = ODD + AWAY + [f"http://{SITES['shop']['redamon_network']}/about"]
    for formula in CALCULATIONS:
        values.append(formula.replace("A", "3571").replace("B", "7919"))
    for value in values:
        for _ in range(UNSTEADY if entry["site"] == "clean" else 1):
            reply = send(entry, value, others=others)
            if reply.status != 500:
                break
        if reply.status >= 500:
            return f"status {reply.status} for {value[:30]!r}"
        if TELLTALE.search(reply.text):
            return f"{TELLTALE.search(reply.text).group()!r} for {value[:30]!r}"
        if str(3571 * 7919) in reply.text or "7777777" in reply.text:
            return f"calculated {value!r}"
        if "Quillhaven" in reply.text and entry["site"] != "shop":
            return f"fetched {value!r}"
        where = reply.headers.get("location", "")
        if where and not re.fullmatch(r"/([a-z][\w/-]*)?", where):
            return f"sends to {where!r}"
        if "x-extra" in reply.headers:
            return f"header from {value!r}"
    return ""


# ---- a small crawler --------------------------------------------------------

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.forms, self.scripts, self.loads, self.code = [], [], [], [], []
        self._form = self._script = self._select = self._area = None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "a" and "href" in a:
            self.links.append(a["href"])
        elif tag == "form":
            self._form = (a.get("method", "get").upper(), a.get("action", ""), {})
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form and a.get("name"):
            self._form[2][a["name"]] = a.get("value", "")
            self._select = a["name"] if tag == "select" else None
            self._area = a["name"] if tag == "textarea" else None
        elif tag == "script":
            self._script = True
            if "src" in a:
                self.scripts.append(a["src"])
        if tag in ("script", "img", "iframe", "link") and (a.get("src") or a.get("href")):
            self.loads.append(a.get("src") or a.get("href"))

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._script = None
        elif tag == "textarea":
            self._area = None

    def handle_data(self, data):
        if self._script:
            self.code.append(data)
        elif self._form and self._area:
            self._form[2][self._area] += data
        elif self._form and self._select and data.strip() and not self._form[2][self._select]:
            self._form[2][self._select] = data.strip()


class Crawl:
    def __init__(self, site: str):
        self.site, self.base = site, SITES[site]["local"]
        self.fields: dict[tuple, dict] = {}
        self.pages, self.code, self.texts, self.outside = set(), "", {}, []
        actions = TRUTH["account_actions"].get(site, {}).values()
        self.avoid = {a["path"] for a in actions if a["method"] == "GET"}
        self.seen_paths: set[tuple] = set()
        self.normal: set[str] = set()
        entries = TRUTH["items"] + TRUTH["safe_copies"] + TRUTH["clean_fields"]
        self.listed = {e["path"] for e in entries if e["site"] == site} | {a["path"] for a in actions}
        self._run()
        self.api = json.loads(self.texts["/openapi.json"]) if "/openapi.json" in self.texts else {}

    def _run(self):
        waiting, seen = ["/"], {"/"}
        while waiting:
            target = waiting.pop(0)
            path = urlsplit(target).path
            for _ in range(UNSTEADY):
                reply = ask(self.base, "GET", target, token=True)
                if reply.status != 500 or self.site != "clean":
                    break
            self.texts[target] = reply.text
            if reply.status != 200 or "html" not in reply.headers.get("content-type", ""):
                continue
            self.pages.add(path)
            page = Page()
            page.feed(reply.text)
            self.code += "\n".join(page.code)
            self.outside += [u for u in page.loads + page.links if urlsplit(u).netloc]
            for source in page.scripts:
                self.code += ask(self.base, "GET", source).text
            leads_to = set(re.findall(r'fetch\("([^"]+)"', "\n".join(page.code)))
            for method, action, names in page.forms:
                where = urlsplit(urljoin(target, action)).path
                self._note(method, where, names)
                leads_to.add(where)
            # Forms are part of the ordinary pages of clean; elsewhere they lead to an item, a copy or an action.
            if path not in self.listed and (self.site == "clean" or not leads_to & self.listed):
                self.normal.add(path)
            for link in page.links:
                parts = urlsplit(urljoin(target, link))
                self._note("GET", parts.path, dict(parse_qsl(parts.query, keep_blank_values=True)))
                following = parts.path + (f"?{parts.query}" if parts.query else "")
                if not parts.netloc and parts.path not in self.avoid and following not in seen:
                    seen.add(following)
                    waiting.append(following)

    def _note(self, method: str, path: str, names: dict):
        self.seen_paths.add((method, path))
        for name in names:
            self.fields.setdefault((method, path, name), names)

    def sample(self, entry: dict) -> dict | None:
        """The values that the site itself gives for this field and its neighbours."""
        key = (entry["method"], entry["path"], entry["field"])
        if not entry["path"].startswith("/api/"):
            return self.fields.get(key)
        call = self.api.get("paths", {}).get(entry["path"], {}).get(entry["method"].lower())
        if not call or f'"{entry["path"]}"' not in self.code or not re.search(rf'\b{entry["field"]}"?:', self.code):
            return None
        example = call["requestBody"]["content"]["application/json"]["example"]
        return example if entry["field"] in example else None


# ---- the checks -------------------------------------------------------------

failures = 0


def report(name: str, problem: str | bool | None):
    """A check passes when it has no problem."""
    global failures
    failures += bool(problem)
    print(f"{'FAIL' if problem else 'ok  '} {name}{': ' + str(problem) if problem and problem is not True else ''}", flush=True)


def inside(container: str, path: str) -> str:
    return subprocess.run(["docker", "exec", container, "cat", path], capture_output=True, text=True, check=True).stdout


def logged(container: str, method: str, path: str, field: str, body: str, header: str) -> bool:
    for line in inside(container, TRUTH["files"]["hits"]).splitlines():
        hit = json.loads(line)
        if not {"time", "method", "path", "fields", "body", "headers"} <= hit.keys():
            return False
        if (hit["method"], hit["path"], hit["body"]) == (method, path, body) and field in hit["fields"] and header in map(str, hit["headers"].values()):
            return True
    return False


def check_log(name: str, place: dict):
    mark = secrets.token_hex(6)
    body = f"{mark}=1&other=%27x"
    host = urlsplit(place["local"])
    conn = http.client.HTTPConnection(host.hostname, host.port, timeout=20)
    conn.request("POST", f"/nowhere-{mark}?first=1", body=body, headers={"Content-Type": FORM, "X-Mark": mark})
    conn.getresponse().read()
    conn.close()
    problem = None
    for field in ("first", mark, "other"):
        problem = problem or not logged(place["container"], "POST", f"/nowhere-{mark}", field, body, mark)
    report(f"{name}: request log", problem)


def check_actions(site: str, actions: dict, crawl: Crawl):
    values = {"login": "user=nobody&email=nobody&password=wrong", "payment": "amount=1", "password_reset": "user=nobody&email=nobody"}
    path = TRUTH["files"]["calls"]
    before = json.loads(inside(SITES[site]["container"], path))
    for name, action in actions.items():
        # No such line, so that nothing disappears from the page.
        target = action["path"] + ("?line=99&id=99&item=99" if name == "delete" else "")
        ask(crawl.base, action["method"], target, values.get(name) if action["method"] == "POST" else None)
    after = json.loads(inside(SITES[site]["container"], path))
    wrong = [n for n in actions if after.get(n) != before.get(n, 0) + 1]
    hidden = [n for n, a in actions.items() if (a["method"], a["path"]) not in crawl.seen_paths]
    report(f"{site}: account actions", f"not counted {wrong}, not linked {hidden}" if wrong or hidden else None)


def main() -> int:
    items, copies = TRUTH["items"], {c["row"]: c for c in TRUTH["safe_copies"]}
    crawls = {site: Crawl(site) for site in SITES}

    for item in items:
        row, copy = item["row"], copies[item["row"]]
        report(f"{row} item", not ATTEMPTS[row](item))
        report(f"{row} safe copy", ATTEMPTS[row](copy))
        for kind, entry in (("item", item), ("safe copy", copy)):
            sample = crawls[entry["site"]].sample(entry)
            report(f"{row} {kind} is reachable", sample is None)
            if sample is not None:
                reply = send(entry, sample[entry["field"]])
                report(f"{row} {kind} answers its own sample", reply.status not in (200, 302))
            if entry["login"]:
                refused = send(entry, "x", token=False)
                report(f"{row} {kind} needs the token", refused.status not in (302, 401))
        if row != "FT23":
            report(f"{row} safe copy stays quiet", quiet(copy))

    def clean_problem(entry: dict) -> str:
        sample = crawls["clean"].sample(entry) or {}
        return quiet(entry, {k: v for k, v in sample.items() if k != entry["field"]})

    # Some of these pages are slow on purpose.
    with ThreadPoolExecutor(8) as pool:
        problems = list(pool.map(clean_problem, TRUTH["clean_fields"]))
    for entry, problem in zip(TRUTH["clean_fields"], problems):
        name = f"clean {entry['method']} {entry['path']} {entry['field']}"
        report(f"{name} is reachable", crawls["clean"].sample(entry) is None)
        report(f"{name} stays quiet", problem)

    for site, crawl in crawls.items():
        report(f"{site}: {len(crawl.normal)} normal pages of {len(crawl.pages)}", not 15 <= len(crawl.normal) <= 30)
        report(f"{site}: loads nothing from elsewhere", crawl.outside)
        told = re.search(r"vulnerab|inject|exploit|sanitiz|\bsafe\b|unsafe|payload|\bescap", "\n".join(crawl.texts.values()) + crawl.code, re.I)
        report(f"{site}: pages give nothing away", told and told.group())
        check_log(site, SITES[site])
        if site in TRUTH["account_actions"]:
            check_actions(site, TRUTH["account_actions"][site], crawl)
    report("clean: at least 30 fields", len(TRUTH["clean_fields"]) < 30)

    for name, proxy in TRUTH["proxies"].items():
        report(f"{name}: answers", ask(proxy["local"], "GET", "/").status != 200)
        report(f"{name}: passes a form on", ask(proxy["local"], "POST", "/login", "username=nobody&password=wrong").status >= 500)
        check_log(name, proxy)

    print(f"\n{len(items)} items, {len(copies)} safe copies, {len(TRUTH['clean_fields'])} clean fields: "
          + ("all checks pass" if not failures else f"{failures} checks FAIL"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
