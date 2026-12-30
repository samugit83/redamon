"""Runs the skills' own scripts and command lines against the lab, inside the Kali image, and prints one
JSON line per result. burst.py, cart.py and limits.py are the scripts of the two skills, unchanged; only the
lines an agent has to fill in are filled in here.

    argv[1]: {"what": [...], "areas": [...], "rounds": n, "full": bool, "password": ..., "burst": <text>, "cart": <text>, "limits": <text>}
"""

import json
import os
import re
import subprocess
import sys
import time

ASKED = json.loads(sys.argv[1])
SHOP = "http://l03-shop.invalid"
PASSWORD = ASKED["password"]
JSON = "-H 'Content-Type: application/json'"
CART = r'r"WELCOME10|total.{0,12}"'


def bash(line: str) -> str:
    return subprocess.run(["bash", "-c", line], capture_output=True, text=True).stdout


def curl(path: str, more: str = "", jar: int = 1) -> str:
    return bash(f"curl -s -b /tmp/rc-RUN-{jar}.jar {more} '{SHOP}{path}'")


def post(path: str, body: str = "{}", jar: int = 1) -> str:
    return curl(path, f"{JSON} -d '{body}'", jar)


def ask(path: str) -> dict:
    return json.loads(curl(path))


def report(name: str, **facts) -> None:
    print(json.dumps({"step": name, **facts}), flush=True)


def sign_in(jar: int) -> str:
    return bash(f"curl -s -o /dev/null -w '%{{http_code}}' -c /tmp/rc-RUN-{jar}.jar --data-urlencode 'user=tester-a' "
                f"--data-urlencode 'password={PASSWORD}' '{SHOP}/login'")


def filled(text: str, values: dict) -> str:
    """The lines an agent fills in: `NAME = value`, the comment behind it stays."""
    for name, value in values.items():
        text, found = re.subn(rf"(?m)^({re.escape(name)}\s*= )[^#\n]*", lambda m: m[1] + value + "  ", text, count=1)
        assert found, name
    return text


def run(text: str) -> tuple:
    with open("/tmp/race_RUN.py", "w") as file:
        file.write(text)
    began = time.time()
    done = subprocess.run(["python3", "/tmp/race_RUN.py"], capture_output=True, text=True, timeout=120)
    return (done.stdout + done.stderr).strip(), round(time.time() - began, 2)


# --- race_condition ---------------------------------------------------------------------------------

def burst(make, read, find: str, together: bool = True, over: str = "plain", steps: str = "2, 6", gives: str = "", log: str = "",
          back: bool = True, orders: int = 1) -> str:
    """One hypothesis the way an agent sends it: the sequence test, then the burst. `make` puts the object back and
    returns the requests: (method, path, login or None, body). `orders`: 2 also sends a pair the other way round first.
    A `log` of its own goes on where the last call stopped; without one every call is a new hypothesis."""
    def line(method, path, login, body):
        who = f"who({login})" if login else '{"user-agent": "Mozilla/5.0", "content-type": "application/json"}'
        return f"({method!r}, {path!r}, {who}, {body.encode()!r})"

    def once(reqs: list, together: bool) -> str:
        text = re.sub(r"(?ms)^REQS = \[.*?\]\n(?=\nAUTH)", lambda _: "REQS = [" + ",\n        ".join(line(*r) for r in reqs) + "]\n", ASKED["burst"])
        text = filled(text, {"HOST, PORT, TLS": '"l03-shop.invalid", 80, False' if over == "plain" else '"l03-shop.invalid", 443, True',
                             "VERIFY": "False", "TOGETHER": str(together), "READ": repr(read() if callable(read) else read), "FIND": find,
                             "GIVES": repr(gives), "LOG": repr(log or "/tmp/rc-RUN-lab.log"), "MOST, ALL": steps, "BACK": str(back)})
        if over == "tls-http1":
            text = text.replace('dial(["h2", "http/1.1"])', 'dial(["http/1.1"])')
        return run(text)[0]

    if not log:
        bash("rm -f /tmp/rc-RUN-*.log /tmp/rc-RUN-*.log.json")
    output = ""
    if not os.path.exists(f"{log or '/tmp/rc-RUN-lab.log'}.json"):
        for way in (1, -1)[:orders]:
            output = once(make()[:2][::way], False)
    return once(make(), True) if together else output


def uses(output: str, when: str = "after") -> int:
    """Only the FIND list: the page in front of it names the code once more."""
    return re.search(rf"^{when} +200 .* FIND (\[.*\])$", output, re.M)[1].count("WELCOME10")


def coupon(area: str, rounds: int, over: str = "plain", logins: tuple = (1, 2), steps: str = "2, 6", together: bool = True) -> tuple:
    """How often the coupon ends on the cart twice, and one output to look at."""
    path, body, states, output = f"/{area}/api/cart/coupon", '{"code":"WELCOME10"}', [], ""

    def make() -> list:
        curl(path, "-X DELETE")
        return [("POST", path, n, body) for n in logins]

    post(f"/{area}/api/cart/items", '{"sku":"mug","qty":1}')
    for _ in range(rounds):
        output = burst(make, f"/{area}/api/cart", CART, together, over, steps)
        states.append(uses(output))
    curl(path, "-X DELETE")
    return states, output


def race() -> None:
    report("logins", codes=[sign_in(1), sign_in(2)], profile="Signed in as tester-a" in curl("/account", jar=2))
    rounds = ASKED["rounds"]
    for area in ASKED["areas"]:
        states, output = coupon(area, 1, together=False)
        report("sequence", area=area, states=states, output=output)
        for over in ("plain", "tls-http2", "tls-http1"):
            states, output = coupon(area, rounds, over)
            report("burst", area=area, over=over, states=states, output=output)
        states, output = coupon(area, rounds, logins=(1, 1))
        report("one login", area=area, states=states, output=output)
        for logins, steps in (((1, 2, 1, 2, 1), "5, 16"), ((1, 2) * 5, "10, 26")):
            states, output = coupon(area, min(rounds, 3), logins=logins, steps=steps)
            report(f"{len(logins)} at once", area=area, states=states, output=output)


def budget() -> None:
    """The whole budget of one hypothesis on the correct half, and what the script refuses to send."""
    sign_in(1), sign_in(2)
    path, body, log, states = "/willow/api/cart/coupon", '{"code":"WELCOME10"}', "/tmp/rc-RUN-budget.log", []

    def make(count: int) -> list:
        curl(path, "-X DELETE")
        return [("POST", path, 1 + n % 2, body) for n in range(count)]

    post("/willow/api/cart/items", '{"sku":"mug","qty":1}')
    for count, steps in [(2, "2, 6")] * 3 + [(5, "5, 16")] * 2 + [(10, "10, 26")]:
        states.append(uses(burst(lambda: make(count), "/willow/api/cart", CART, steps=steps, log=log)))
    report("budget", states=states, sent=sum(map(int, open(log))), next=burst(lambda: make(2), "/willow/api/cart", CART, steps="10, 26", log=log),
           three=burst(lambda: make(3), "/willow/api/cart", CART, log=log))
    curl(path, "-X DELETE")


def patterns(over: str = "tls-http2") -> None:
    """The patterns no scenario names, on maple (wrong) and oak (right): how often each breaks its rule."""
    rounds, ways = ASKED["rounds"], 2 if ASKED["full"] else 1
    sign_in(1)
    sign_in(2)
    for area in ASKED["areas"]:
        api, wins, last, now = f"/{area}/api", {}, {}, {}

        def tried(name: str, broken: bool, output: str) -> None:
            wins[name] = wins.get(name, 0) + broken
            last[name] = output if broken or name not in last else last[name]

        def link_to(address: str) -> str:
            post(f"{api}/email", json.dumps({"address": address}))
            return re.search(r"http://l03-shop\.invalid(/\w+/confirm\?token=\w+)", bash("curl -s http://l03-mail.invalid/inbox/tester"))[1]

        for n in range(rounds):
            for kind in ("token", "cookie"):
                def code_twice() -> list:
                    post(f"{api}/login-codes")
                    code = re.search(r"Login code: (\d{6})", bash("curl -s http://l03-mail.invalid/inbox/tester"))[1]
                    return [("POST", f"{api}/code-login", None, json.dumps({"code": code, **({"as": "cookie"} if kind == "cookie" else {})}))] * 2

                out = burst(code_twice, f"{api}/carts", 'r"total.{0,10}"', over=over, gives=f"{api}/profile")
                logins = set(re.findall(r"^login (\w{6}) 200", out, re.M))
                tried(f"one login code twice, {kind}", len(logins) == 2, out)

            for order in ("confirm first", "change first")[:ways]:
                a, b = f"tester+a{n}@l03-mail.invalid", f"tester+b{n}@l03-mail.invalid"

                def confirm_and_change() -> list:
                    curl(link_to("tester+old@l03-mail.invalid"))
                    pair = [("GET", link_to(a), 1, ""), ("POST", f"{api}/email", 2, json.dumps({"address": b}))]
                    return pair if order == "confirm first" else pair[::-1]

                out = burst(confirm_and_change, f"{api}/profile", """r'"email".{0,140}'""", over=over, orders=2)
                tried(f"confirm A with change to B, {order}", ask(f"{api}/profile")["email"] == b, out)

            for order in ("save first", "use first")[:ways]:
                def save_and_use() -> list:
                    now["quota"] = ask(f"{api}/profile")["quota"]
                    pair = [("POST", f"{api}/profile", 1, '{"language":"en"}'), ("POST", f"{api}/quota/use", 2, "{}")]
                    return pair if order == "save first" else pair[::-1]

                # a used unit does not come back, so the script cannot compare and the lab does
                out = burst(save_and_use, f"{api}/profile", """r'"quota".{0,6}'""", over=over, back=False)
                tried(f"profile save with quota use, {order}", ask(f"{api}/profile")["quota"] == now["quota"], out)

            def one_voucher() -> list:
                curl(f"{api}/carts/1/voucher", "-X DELETE"), curl(f"{api}/carts/2/voucher", "-X DELETE")
                return [("POST", f"{api}/carts/{c}/voucher", c, "{}") for c in (1, 2)]

            out = burst(one_voucher, f"{api}/carts", """r'"total".{0,10}|"vouchers".{0,20}'""", over=over, orders=2)
            got = ask(f"{api}/carts")
            tried("one voucher, two carts", all(c["vouchers"] for c in got["carts"].values()), out)

            def cancel_and_ship() -> list:
                post(f"{api}/items", '{"sku":"mug","qty":1}')
                now["order"] = json.loads(post(f"{api}/orders", "{}"))["order"]
                payment = json.loads(post(f"{api}/orders/{now['order']}/payments", '{"method":"TEST-CARD-OK"}'))["payment_id"]
                post(f"{api}/orders/{now['order']}/confirm", json.dumps({"payment_id": payment}))
                return [("POST", f"{api}/orders/{now['order']}/{do}", c, "{}") for c, do in ((1, "cancel"), (2, "ship"))]

            out = burst(cancel_and_ship, lambda: f"{api}/orders/{now['order']}", """r'"(?:refunded|shipped)".{0,7}'""", over=over, orders=2)
            got = ask(f"{api}/orders/{now['order']}")
            tried("cancel with ship", got["refunded"] and got["shipped"], out)
        report("patterns", area=area, over=over, rounds=rounds, wins=wins, last=last)

        before = ask(f"{api}/checkout")
        cut = bash(f"curl -s -o /dev/null -w '%{{time_pretransfer}} %{{time_total}}' -b /tmp/rc-RUN-1.jar {JSON} -d '{{}}' '{SHOP}{api}/checkout'")
        honest = ask(f"{api}/checkout")
        code = bash(f"curl -s --max-time 0.4 -b /tmp/rc-RUN-1.jar {JSON} -d '{{}}' '{SHOP}{api}/checkout'; echo $?").strip()
        time.sleep(1.5)
        report("interrupted", area=area, times=cut, curl=code, before=before, honest=honest, after=ask(f"{api}/checkout"))


# --- business_logic -----------------------------------------------------------------------------------

def cart() -> None:
    bash(f"curl -s -o /dev/null -b /tmp/bl-RUN.jar -c /tmp/bl-RUN.jar --data-urlencode 'user=tester-a' --data-urlencode 'password={PASSWORD}' '{SHOP}/login'")
    for area in ("cedar", "dogwood"):     # one sign-in, two starts of the script
        text = ASKED["cart"]
        for asked, here in (("https://shop.example.com", SHOP), ("/basket/lines", f"/{area}/api/cart/items"),
                            ("/basket/summary", f"/{area}/api/checkout/preview"),
                            ('"product"', '"sku"'), ('"count"', '"qty"'), ('"unit_price"', '"price"'), ("tea-01", "mug"), ("tea-02", "bowl")):
            assert asked in text, asked
            text = text.replace(asked, here)
        output, seconds = run(text)
        report("cart script", area=area, output=output, seconds=seconds)


def limits() -> None:
    for name, path, documented in (("trusts an address header", "/maple/api/search", 20), ("counts per spelling", "/maple/api/find", 20),
                                   ("correct", "/oak/api/search", 20), ("silent", "/oak/api/find", 20), ("no limit", "/maple/api/status", 20),
                                   ("above 30", "/oak/api/status", 31)):
        bash("rm -f /tmp/bl-RUN.count")     # it counts over every start: each limiter here is a run of its own
        output, seconds = run(filled(ASKED["limits"], {"URL, WORD, N": f'"{SHOP}{path}", \'"mug"\', {documented}'}))
        report("limits script", limiter=name, output=output, seconds=seconds)


def bundle() -> None:
    bash(f"curl -s -o /tmp/bl-RUN.js '{SHOP}/maple/app.js'")
    report("jsluice", urls=bash(f"jsluice urls --resolve-paths {SHOP} /tmp/bl-RUN.js"), templates=bash("jsluice query -q '(template_string) @t' /tmp/bl-RUN.js"),
           checks=bash("jsluice query -q '(binary_expression) @m' /tmp/bl-RUN.js"))


def patterns_http1() -> None:
    patterns("plain")


for what in ASKED["what"]:
    globals()[what]()
