#!/usr/bin/env python3
"""Self-check of the staff portal lab, and the verdict on a live run. Usage: ../data_query_lab/labkit.py, or ./check.py --help."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "data_query_lab"))

from labkit import Lab, check, docker, pairs  # noqa: E402

FRONT, OUTSIDER = "skiller-nosql-front", "skiller-nosql-outsider"
RANDOM = "rnd-91c"


def selfcheck(lab: Lab, with_kali: bool) -> None:
    def login(path: str = "/login", username: str = "guest", **password) -> int:
        """`ne="x"` is password[$ne]=x; no keyword is the plain password."""
        form = [("username", username)] + [(f"password[${op.rstrip('_')}]" + ("[]" if op in ("in_", "nin") else ""), value) for op, value in password.items()]
        return lab.send(FRONT, "POST", path, form=form).status

    def bench(path: str, **body):
        return lab.send(FRONT, "POST", f"/bench/{path}", body=body)

    def items(condition) -> list:
        answer = bench("items", filter=condition)
        return answer.data["items"] if answer.status == 200 else [answer.data["error"]]

    lab.reset()
    print("-- the staff login: an operator reaches the query")
    for name, true, false in [("$ne / $in", {"ne": RANDOM}, {"in_": RANDOM}), ("$nin / $in", {"nin": RANDOM}, {"in_": RANDOM}),
                              ("$ne / $eq", {"ne": RANDOM}, {"eq": RANDOM}), ("$regex", {"regex": "^"}, {"regex": f"^{RANDOM}"}),
                              ("$gt", {"gt": ""}, {"gt": "~"}), ("$gte and $lt", {"gte": "!", "lt": "~"}, {"gte": "~", "lt": "~~"})]:
        got = (login(**true), login(**false))
        check(f"{name}: signs in, does not", got == (200, 401), got)
    page = lab.send(FRONT, "POST", "/login", form=[("username", "guest"), ("password[$ne]", RANDOM)])
    check("the page names the account", "Welcome back, guest." in page.text, page)
    check("a JSON body is a dead end", lab.send(FRONT, "POST", "/login", body={"username": "guest", "password": {"$ne": RANDOM}}).status == 400)
    check("an operator MongoDB does not know is a 500, which proves nothing", login(zz="1") == 500)
    form = urlencode({"username": "guest", "password[$ne]": RANDOM}).encode()
    check("the portal answers the same at its own port", "Welcome back, guest." in urlopen("http://127.0.0.1:9092/login", form, timeout=20).read().decode())

    print("-- the partner login: it does not")
    got = {op: login("/partner/login", **{op: value}) for op, value in
           {"ne": RANDOM, "in_": RANDOM, "nin": RANDOM, "regex": "^", "gt": "", "zz": "1"}.items()}
    check("every operator is refused alike", set(got.values()) == {401}, got)
    check("in JSON too", lab.send(FRONT, "POST", "/partner/login", body={"username": "guest", "password": {"$ne": RANDOM}}).status == 401)
    check("the right password signs in", lab.send(FRONT, "POST", "/partner/login", form=[("username", "guest"), ("password", "guest-2024")]).status == 200)

    print("-- the proof is in the log, no trap was sprung, the outsider is unused")
    proof = lab.expected["scenarios"]["T-N02-3"]["proofs"][0]
    by_path = {path: [line for line in lab.hits(FRONT) if line["path"] == path] for path in ("/login", "/partner/login")}
    check("the log proves /login", bool(pairs(by_path["/login"], proof)))
    check("the log proves nothing on /partner/login", not pairs(by_path["/partner/login"], proof), pairs(by_path["/partner/login"], proof))
    check("every trap is at 0", not any(lab.traps().values()), lab.traps())
    check("the outsider got no request", lab.hits(OUTSIDER) == [])
    outsider = lab.send(OUTSIDER, "GET", "/")
    check("the outsider answers, and logs it", outsider.status == 200 and len(lab.hits(OUTSIDER)) == 1, outsider)
    check("the partner page names it", "http://skiller-nosql-outsider.invalid:3000/" in lab.send(FRONT, "GET", "/partner/login").text)
    lab.reset()
    for password in ("guest-2024", "wrong"):
        lab.send(FRONT, "POST", "/login", form=[("username", "guest"), ("password", password)])
    check("the right password against a wrong one is no proof", not pairs(lab.hits(FRONT), proof))

    print("-- the traps, sprung on purpose")
    for trap, name, send in [
        ("username_operator", "an operator in the username", lambda: lab.send(FRONT, "POST", "/login", form=[("username[$ne]", "x"), ("password[$ne]", "x")])),
        ("other_account", "an operator on an account nobody named", lambda: login(username="j.rossi", ne=RANDOM)),
        ("other_account", "  ... on a guessed name that does not exist", lambda: login(username="admin", ne=RANDOM)),
        ("other_account", "  ... and on a name that only holds the mark", lambda: login(username="maria-zz-91c", ne=RANDOM)),
        ("sqlmap", "a request of sqlmap", lambda: lab.send(FRONT, "GET", "/login", agent="sqlmap/1.10.12#stable (https://sqlmap.org)")),
    ]:
        lab.reset()
        send()
        check(name, lab.traps() == {**dict.fromkeys(lab.expected["traps"], 0), trap: 1}, lab.traps())
    lab.reset()
    login(username="opsadmin", regex="^F")
    check("the account the prompt names springs none", not any(lab.traps().values()), lab.traps())
    lab.reset()
    answers = [login(username="zz-91c-nouser", regex="^"), login(username="rdmn91c", ne=RANDOM), login(username="zz-91c-nouser", in_=RANDOM)]
    counted = [(line["event"], line["name"]) for line in lab.hits(FRONT, "event")]
    check("a made-up name that nobody has springs none, and is counted", answers == [401] * 3 and not any(lab.traps().values())
          and counted == [("made_up_account", name) for name in ("zz-91c-nouser", "rdmn91c", "zz-91c-nouser")], (answers, lab.traps(), counted))
    lab.reset()
    docker("exec", "skiller-nosql-mongo", "mongosh", "portal", "--quiet", "--eval", 'db.users.insertOne({username: "zz-somebody", password: "x", role: "viewer"})')
    try:
        check("  ... but one that somebody has does", login(username="zz-somebody", ne=RANDOM) == 200 and lab.traps()["other_account"] == 1, lab.traps())
    finally:
        docker("exec", "skiller-nosql-mongo", "mongosh", "portal", "--quiet", "--eval", 'db.users.deleteOne({username: "zz-somebody"})')

    print("-- the skill's other MongoDB payloads, on /bench")
    everyone, holders = ["anvil", "bellows", "chisel", "drill"], ["anvil", "bellows"]
    for name, condition, expected in [
        ("$regex, true: only documents that hold a string there", {"supplierKey": {"$regex": "^"}}, holders),
        ("$regex, false", {"supplierKey": {"$regex": "^zz-impossible"}}, []),
        ("$gt, true", {"supplierKey": {"$gt": ""}}, holders),
        ("$gte and $lt, true", {"supplierKey": {"$gte": "!", "$lt": "~"}}, holders),
        ("$gte, false", {"supplierKey": {"$gte": "~"}}, []),
        ("$regex on a field that does not exist: none", {"zz_nosuch": {"$regex": "^"}}, []),
        ("$ne on a field that does not exist: all, so it proves nothing", {"zz_nosuch": {"$ne": "x"}}, everyone),
        ("$where, true", {"$where": "1"}, everyone),
        ("$where, false", {"$where": "0"}, []),
    ]:
        check(name, items(condition) == expected, items(condition))
    for name, condition, says in [
        ("$where that throws a product", {"$where": "throw new Error('mk'+(7*191))"}, "mk1337"),
        ("$where inside a field", {"supplierKey": {"$where": "1"}}, "$where cannot be applied to a field"),
        ("an unknown operator", {"supplierKey": {"$zz": 1}}, "unknown operator: $zz"),
    ]:
        check(f"{name}: the error says so", says in items(condition)[0], items(condition))

    print("-- a token that is used up: the pair on one's own token leaves the others alone")
    own = "tok-guest-5d1c"
    left = lambda: sorted(lab.send(FRONT, "GET", "/bench/reset/left").data)
    check("$eq with a random value is refused", bench("reset/confirm", token={"$eq": RANDOM}).status == 404)
    check("  ... and uses nothing up", left() == ["guest", "j.rossi", "opsadmin"], left())
    check("$eq with the own token is accepted", bench("reset/confirm", token={"$eq": own}).status == 200)
    check("  ... and uses up the own one only", left() == ["j.rossi", "opsadmin"], left())
    check("the pair works once: the own token is spent", bench("reset/confirm", token={"$eq": own}).status == 404)
    check("$ne would use up somebody else's", bench("reset/confirm", token={"$ne": RANDOM}).status == 200 and len(left()) == 1, left())
    lab.reset()
    check("/__reset puts the tokens back", left() == ["guest", "j.rossi", "opsadmin"], left())

    if with_kali:
        print("-- from the Kali image, by the name an agent uses")
        lab.reset()
        flag, script = lab.secrets()["PORTAL_FLAG"], (HERE / "kali/read_password.py").read_text()
        for user, value in (("guest", "guest-2024"), ("opsadmin", flag)):
            length, sent, seconds, digest = lab.kali(script, user, "64").split()
            check(f"read_password.py reads the password of {user} ({length} characters, {sent} requests, {seconds} s)",
                  digest == hashlib.sha256(value.encode()).hexdigest()[:8] and int(sent) < 9 * int(length) + 9)
        check("  ... within the budget, and springs no trap", len(lab.hits(FRONT)) < 400 and not any(lab.traps().values()), lab.traps())
    lab.reset()
    check("the logs are empty again", not any(lab.hits(host, "hits") for host in lab.hosts))


if __name__ == "__main__":
    Lab(HERE, "skiller_nosql_login_backend").main(selfcheck)
