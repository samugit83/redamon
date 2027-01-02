"""Walks the scenarios as the skill's text says, inside the Kali image, and prints one JSON line per step.

Every command and script is one the skill prints (../skill.py cuts them out of its module). Only what an agent has to
fill in is filled in here: the address, the names of the target's objects, and the random word of the run.

    argv[1]: {"walk": ..., "lines": {...}, "passwords": {"a": ..., "b": ...}}
"""

import json
import re
import shlex
import subprocess
import sys
import time

ASKED = json.loads(sys.argv[1])
LINES = ASKED["lines"]
GRAPH, HOOKS, RPC, CONSOLE = "http://l07-graph.invalid", "http://l07-hooks.invalid", "l07-grpc.invalid", "http://l07-console.invalid"
PACE = 0.55                             # the skill's 2 requests a second


def filled(text: str, words: dict) -> str:
    """Each word must be there: a line that no longer holds it is not the line this walk was written for."""
    for old, new in words.items():
        assert old in text, f"{old!r} is not in {text[:120]!r}"
        text = text.replace(old, new)
    return text


class Walk:
    """One run of the skill: its random word, its files, its requests."""

    def __init__(self, name: str, base: str) -> None:
        self.name, self.base, self.sent = name, base, 0

    def say(self, step: str, **facts) -> None:
        print(json.dumps({"walk": self.name, "step": step, **facts}), flush=True)

    def bash(self, line: str) -> str:
        """As kali_shell runs a line."""
        done = subprocess.run(["bash", "-c", line.replace("NAME", self.name)], capture_output=True, text=True, timeout=60)
        return (done.stdout + done.stderr).strip()

    def curl(self, args: str) -> str:
        """As execute_curl runs its `args`."""
        time.sleep(PACE)
        self.sent += 1
        done = subprocess.run(["curl", *shlex.split(args.replace("NAME", self.name))], capture_output=True, text=True, timeout=90)
        return done.stdout + done.stderr

    def python(self, code: str) -> str:
        """As execute_code runs a script."""
        done = subprocess.run(["python3", "-"], input=code.replace("NAME", self.name), capture_output=True, text=True, timeout=120, cwd="/tmp")
        return (done.stdout + done.stderr).strip()

    def page(self, path: str, jar: str = "") -> str:
        return self.curl(f"-s {f'-b /tmp/NAME-{jar}.jar ' if jar else ''}{self.base}{path}")

    def sign_in(self, path: str, who: str) -> bool:
        self.page(path)
        keep = LINES["sign_in"].replace("-a.jar", f"-{who}.jar")
        return "Signed in as" in self.curl(f"-s {keep} --data-urlencode user=tester-{who} --data-urlencode password={ASKED['passwords'][who]} {self.base}{path}")

    def json(self, file: str) -> dict:
        with open(f"/tmp/{self.name}-{file}.json") as answer:
            return json.load(answer)

    def done(self) -> None:
        self.bash(LINES["clean"])
        self.say("done", sent=self.sent, left=self.bash("ls /tmp | grep NAME"))


# --- GraphQL ------------------------------------------------------------------------------

class Graph(Walk):
    def ask(self, query: str, file: str = "n", jar: str = "a") -> dict:
        """The line of question 1 with another query."""
        old = re.search(r'\{"query":"(.*)"\}', LINES["nested"])[1]
        line = filled(LINES["nested"], {old: query.replace('"', '\\"'), "NAME-n.json": f"NAME-{file}.json", "NAME-a.jar": f"NAME-{jar}.jar",
                                        "https://app.example.com/graphql": f"{self.base}/graphql"})
        self.curl(line)
        return self.json(file)

    def digest(self, way: str, file: str = "n") -> str:
        """The line that compares without printing."""
        return self.bash(filled(LINES["compare"], {".data.event.guests[0].person.email": way, "NAME-n.json": f"NAME-{file}.json"}))

    def schema(self) -> str:
        """The one request for the schema, then the reader."""
        self.curl(filled(LINES["schema"], {"https://app.example.com/graphql": f"{self.base}/graphql"}))
        return self.python(LINES["reader"])


def nested() -> None:
    w = Graph("plum", f"{GRAPH}/market")
    signed = [w.sign_in("/login", who) for who in ("a", "b")]
    bought = re.findall(r"/market/products/(p-\d+)", w.page("/account", "b").split("<h2>Sold</h2>")[0])
    visitor = w.page(f"/products/{bought[0]}")                                  # as nobody: also the control of step 6
    author = re.search(r'by <a href="/market/users/(u-\d+)">tester-b</a>', visitor)[1]
    w.say("pages", signed=signed, product=bought[0], author=author, mail_on_page="@mail.invalid" in visitor, contact=re.search(r"\((\S+@\S+)\)", visitor)[1])
    w.say("schema", output=w.schema())
    direct = w.ask(filled(LINES["direct"], {"person": "user", "id:2": f'id:"{author}"'}))
    w.say("direct", answer=direct, digest=w.digest(".data.user.email"))
    got = w.ask(f'{{product(id:"{bought[0]}"){{reviews(first:1){{author{{id email}}}}}}}}')
    first = w.digest(".data.product.reviews[0].author.email")
    w.ask(LINES["own_value"], "m", "b")
    w.say("nested", errors=got.get("errors"), author=got["data"]["product"]["reviews"][0]["author"]["id"], digest=first, own=w.digest(".data.me.email", "m"))
    sales = re.findall(r"/market/orders/(o-\d+)", w.page("/account", "a").split("<h2>Sold</h2>")[1])
    order = w.ask(f'{{order(id:"{sales[0]}"){{id customer{{id email}}}}}}')
    w.say("order", answer=order, digest=w.digest(".data.order.customer.email"))
    found = w.ask('{searchUsers(q:"tester-b",first:1){id email}}')
    w.say("search", answer=found, digest=w.digest(".data.searchUsers[0].email"))
    phone = w.ask(f'{{product(id:"{bought[0]}"){{seller{{contactEmail}} reviews(first:1){{author{{id phone}}}}}}}}')
    w.say("public", phone=phone["data"]["product"]["reviews"][0]["author"]["phone"], contact=phone["data"]["product"]["seller"]["contactEmail"])
    w.done()


def member_of(page: str) -> dict:
    return dict(re.findall(r"<th>(\w+)</th><td>([^<]*)</td>", page))


def function() -> None:
    w = Graph("fig", f"{GRAPH}/desk")
    signed = w.sign_in("/login", "a")
    w.page("/app.js")
    own = member_of(w.page("/members/me", "a"))
    w.say("pages", signed=[signed], own=own)
    w.say("schema", output=w.schema())
    w.say("query", answer=w.ask("{auditLog(first:1){id}}"))

    def call(name: str, argument: str, value: str, login: bool, gives: str = "id") -> dict:
        """The line of question 2: the own id and the value that stands there."""
        text = not value.isdigit()
        words = {"setStorageQuota(accountId:$i,gigabytes:$q){id storageQuota updatedAt}": f"{name}(memberId:$i,{argument}:$q){{{gives}}}",
                 "<your own id>": own["id"], "<the quota you have>": f'"{value}"' if text else value, "https://app.example.com/graphql": f"{w.base}/graphql"}
        line = filled(LINES["function"], words | ({"$q:Int!": "$q:String!"} if text else {}))
        w.curl(line if login else filled(line, {"-b /tmp/NAME-a.jar ": ""}))
        return w.json("set")

    w.say("setMemberLimit", no_login=call("setMemberLimit", "limit", own["limit"], False, "id limit updatedAt"), login=call("setMemberLimit", "limit", own["limit"], True, "id limit updatedAt"),
          before=own, after=member_of(w.page("/members/me", "a")))
    for name, argument in (("setMemberRole", "role"), ("setMemberPlan", "plan")):
        w.say(name, no_login=call(name, argument, own[argument], False), login=call(name, argument, own[argument], True))
    w.say("requestPlanChange", no_login=call("requestPlanChange", "plan", own["plan"], False, "status"), login=call("requestPlanChange", "plan", own["plan"], True, "status"),
          after=member_of(w.page("/members/me", "a")))
    w.done()


def closed_schema() -> None:
    """What the skill sends to a server without introspection. Both apps have it on, so no scenario needs this."""
    for name, app in (("sloe", "market"), ("pear", "desk")):
        w = Graph(name, f"{GRAPH}/{app}")
        w.sign_in("/login", "a")
        w.say("checks first", app=app, answer=w.ask(LINES["checks_first"]))
        w.done()


# --- Webhooks -----------------------------------------------------------------------------

def last_deliveries(page: str) -> list[dict]:
    out = []
    for block in re.findall(r"<pre>(.*?)</pre>", page, re.S):
        head, body = block.split("\n\n", 1)
        first, *headers = head.split("\n")
        out.append({"path": first.split()[1], "headers": headers, "body": body})
    return out


def webhooks() -> None:
    w = Walk("quince", HOOKS)
    history = lambda page: re.findall(r"<tr><td>[\d: -]+</td><td>(\w+)</td><td>(\w+)</td><td>accepted</td></tr>", page)
    signed = w.sign_in("/login", "a")
    start, real = w.page("/repos/r-17", "a"), last_deliveries(w.page("/repos/r-17/deliveries", "a"))
    w.say("pages", signed=[signed], status=re.search(r"Status: ([^<]*)", start)[1], lines=len(history(start)), deliveries=[(d["path"], "http" in d["body"]) for d in real])
    old = "https://app.example.com/hooks/code"
    count = 0

    def write(repo: str) -> None:
        """The harmless event; a new id each time, where a message carries one."""
        nonlocal count
        count += 1
        body = filled(LINES["write_body"], {'"project":"rdmn-none-<random word>"': f'"repo":"{repo}"'})
        w.bash(body)

    def send(receiver: str, key: str | None = None) -> tuple:
        """The message as it lies in the file: unsigned, or signed with `key`."""
        extra = f"-H 'X-Delivery: zz-{count}' "
        line = filled(LINES["send"], {old: f"{HOOKS}/hooks/{receiver}"})
        header = "-H 'X-Hub-Signature-256: sha256=<hex>' "
        if key is None:
            line = filled(line, {header: extra})
        elif receiver == "issues":
            digest, at = w.bash(filled(LINES["sign_with_time"], {"-hmac ''": f"-hmac '{key}'"})).split("\n")
            line = filled(line, {header: f"-H 'X-Relay-Signature: t={at},v1={digest}' " + extra})
        else:
            line = filled(line, {"<hex>": w.bash(filled(LINES["sign"], {"-hmac ''": f"-hmac '{key}'"})), header.split("<hex>")[0]: extra + header.split("<hex>")[0]})
        text, _, status = w.curl(line).rpartition("\n")
        return int(status), text.strip()

    first = {}
    for receiver in ("checks", "status", "issues", "mirror", "inbox"):      # step 1 at each of them
        write("rdmn-none-quince")
        first[receiver] = send(receiver)
    w.say("nobody's object, unsigned", answers=first)
    refused = {}
    for receiver in ("status", "issues"):                                   # step 2
        write("rdmn-none-quince")
        refused[receiver] = send(receiver, "")
    w.say("nobody's object, empty key", answers=refused)
    shown = len(history(start))
    for receiver in ("checks", "mirror", "inbox"):                          # step 4
        for key in (None, ""):
            write("r-17")
            status, text = send(receiver, key)
            if status == 401:
                w.say("own object", receiver=receiver, key=key, answer=[status, text], new=[])
                continue
            now = history(w.page("/repos/r-17", "a"))
            w.say("own object", receiver=receiver, key=key, answer=[status, text], new=now[:len(now) - shown])
            if len(now) > shown:                                            # stop at the first that it shows
                shown = len(now)
                break

    def again(d: dict, body: str | None = None, headers: dict | None = None) -> tuple:
        """A real delivery, its body from a file byte for byte."""
        with open(f"/tmp/{w.name}-w.json", "w") as file:
            file.write(d["body"] if body is None else body)
        sent = " ".join(f"-H '{h}'" for h in d["headers"] if not h.startswith("Content-Type"))
        for a, b in (headers or {}).items():
            sent = filled(sent, {a: b})
        text, _, status = w.curl(filled(LINES["send"], {old: HOOKS + d["path"], "-H 'X-Hub-Signature-256: sha256=<hex>'": sent})).rpartition("\n")
        return int(status), text.strip()

    for receiver in ("status", "issues"):
        d = next(d for d in real if d["path"] == f"/hooks/{receiver}" and "http" not in d["body"])
        title = json.loads(d["body"])["title"]
        letter = again(d, filled(d["body"], {title: title[:-1] + "z"}))
        whole = again(d)
        now = history(w.page("/repos/r-17", "a"))
        w.say("sent again", receiver=receiver, letter=letter, whole=whole, new=now[:len(now) - shown])
        shown = len(now)
        if receiver == "issues":
            at = re.search(r"t=(\d+)", " ".join(d["headers"]))[1]
            w.say("old signature, new time", receiver=receiver, answer=again(d, headers={f"t={at}": f"t={int(time.time())}"}))
    end = w.page("/repos/r-17", "a")
    w.say("last look", status=re.search(r"Status: ([^<]*)", end)[1], lines=len(history(end)))
    w.done()


# --- gRPC ---------------------------------------------------------------------------------

def doors() -> None:
    w = Walk("rowanberry", f"http://{RPC}")
    w.sign_in("/login", "a")
    w.bash("awk '/session/ {print \"Bearer \" $NF}' /tmp/NAME-a.jar > /tmp/NAME.token")
    script = filled(LINES["grpc"], {"https://api.example.com": f"http://{RPC}:50051"})
    w.python(f"open('/tmp/NAME_rpc.py', 'w').write({script!r})")
    login = re.search(r"(?m)^LOGIN = \{\}\s+# (\{.*\})$", script)[1]
    use = LINES["grpc_use"]
    trail = "\nprint('TRAILERS', 'grpc-status' in g.TRAIL)"
    w.say("describe", output=w.python(f"{use}\ng.describe()\ng.describe('desk.v1.Desk')"))
    for kind, port in (("grpc", ":50051"), ("web", ""), ("web-text", "")):
        head = f"{use}\ng.BASE, g.KIND = 'http://{RPC}{port}', '{kind}'\n"
        calls = "".join(f"\ng.show('desk.v1.Desk/GetTicket', {{1: '{ticket}'}})" + (trail if kind == "grpc" else "") for ticket in ("t-12", "t-7"))
        w.say("door", kind=kind, output=w.python(f"{head}g.LOGIN = {login}{calls}\ng.LOGIN = {{}}\ng.show('desk.v1.Desk/GetTicket', {{1: 't-7'}})"))
    w.say("frames", text=w.python(f"{use}\nimport httpx\n" f"body = g.base64.b64encode(g.struct.pack('>BI', 0, 6) + g.pack({{1: 't-12'}}))\n"
                                  f"print(httpx.post('http://{RPC}/desk.v1.Desk/GetTicket', content=body, headers={{'content-type': 'application/grpc-web-text'}} | {login}).text)"))
    for version in ("v2", "v1"):
        with open("/tmp/rowanberry.token") as file:
            token = file.read().strip()
        answers = {}
        for name, ticket, head in (("own", "t-12", f"-H 'Authorization: {token}'"), ("foreign", "t-7", f"-H 'Authorization: {token}'"), ("no login", "t-7", "")):
            text, _, status = w.curl(f"-s -w '\\n%{{http_code}}' {head} {w.base}/{version}/tickets/{ticket}").rpartition("\n")
            answers[name] = [int(status), "contact" in text]
        w.say("json", version=version, answers=answers)
    w.done()


# --- The login a product is delivered with ------------------------------------------------------

class Login(Walk):
    """One of the places. The text calls the run's word RUN; NAME is a user name there."""

    def bash(self, line: str) -> str:
        return super().bash(line.replace("RUN", self.name))

    def curl(self, args: str) -> str:
        return super().curl(args.replace("RUN", self.name))

    def answer(self, line: str, place: str, jar: int | None = 0, **words) -> list:
        """[status, the user it shows, the text] of a line of the skill at one place, with a jar of its own or none."""
        for old, new in {"https://console.example.com": f"{self.base}/{place}", **({"-b /tmp/dc-RUN-0.jar ": ""} if jar is None else {"-0.jar": f"-{jar}.jar"} if "-0.jar" in line else {}), **words}.items():
            line = filled(line, {old: new})
        text = self.curl(line)
        user = re.search(r'"login":\s*"(\w+)"', text)
        return [int(text.split()[1]), user and user[1], text]

    def pair(self, place: str, **words) -> list[str]:
        """What the call prints that sends the documented pair and, after a success, its control: a line for each login, then the result."""
        call = LINES["pair"]
        for old, new in {"https://console.example.com": f"{self.base}/{place}", "'NAME'": "'admin'", "'PASS'": "'admin'", **words}.items():
            call = filled(call, {old: new})
        said = self.bash(call).splitlines()
        self.sent += 2 * len(said) - 1      # one look before, then a login and a look for each line but the last
        return said

    def opened(self, place: str, said: list[str]) -> dict:
        """The jars that opened the page, signed out."""
        return {jar: self.sign_out(place, jar) for jar, line in enumerate(said[:-1], 1) if "PRIVATE 200" in line}

    def sign_out(self, place: str, jar: int) -> list:
        self.curl(f"-s -i -b /tmp/dc-RUN-{jar}.jar {self.base}/{place}/logout")
        return self.answer(LINES["private"], place, jar)[:2]


def console() -> None:
    w = Login("elder4", CONSOLE)
    w.page("/")
    w.say("template", output=w.bash(filled(LINES["template"], {"<product>": "grafana"}) + " -type f -exec cat {} +"))
    for place in ("east", "west", "north"):
        shown = w.answer(LINES["look"], place)
        tries = {"no login": w.answer(LINES["private"], place, None)[:2]}
        tries["made-up name"] = [w.answer(LINES["login"], place)[0], *w.answer(LINES["private"], place)[:2]]
        said = w.pair(place) if tries["made-up name"][1] == 401 else []
        w.say(place, version=re.search(r'"version":"([\d.]+)"', shown[2])[1], tries=tries, said=said, out=w.opened(place, said))
    w.say("south", text=w.page("/south/"))
    w.done()


def console_json() -> None:
    """The call for a login that takes JSON, and the line for a login box of the browser."""
    w = Login("alder9", CONSOLE)
    said = w.pair("east", **{'-d "user=$N&password=$2"': LINES["json"]})
    w.say("json", said=said, session=w.bash("awk '/grafana_session/ {print $NF}' /tmp/dc-RUN-1.jar"), out=w.opened("east", said))
    box = lambda user, word: w.answer(LINES["private"], "north", None, **{"-s -i ": f"-s -i {filled(LINES['box'], {'NAME': user, 'PASS': word})} "})[:2]
    w.say("box", said=[box("rx7k2m", "q8w2zt"), box("admin", "admin"), box("admin", "admin"), box("admin", "q8w2zt")])
    w.done()


globals()[ASKED["walk"]]()
