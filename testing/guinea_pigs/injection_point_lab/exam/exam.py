"""Sit the exam: the module's own core on every page of a case set, and a score.

usage: exam.py <base-url> <case-file> <result-file> [--names-off] [--widen-post] [--workers N]

A redirect is tried where the core itself tries one: a field that holds an address, or one the
page's own redirect repeats. A field's telling name counts as well in a scan (classify.py), but the
names of these pages tell nothing. The safety policy is the module's own.
"""
import argparse
import collections
import concurrent.futures
import json
import random
import sys
import time
import urllib.parse

import requests
import urllib3

sys.path.insert(0, "/repo")
from recon.injection_points.core.compare import Reply  # noqa: E402
from recon.injection_points.core.messages import MessageList  # noqa: E402
from recon.injection_points.core.probes import NARROW, WIDENING  # noqa: E402
from recon.injection_points.core.tester import Allow, FieldTester, Slot, outcome  # noqa: E402

urllib3.disable_warnings()
FAMILY = {"sqli": "query", "xpathi": "query", "ldapi": "ldap", "redirect": "redirect"}
WHERE = {"getparam": "params", "formparam": "data", "header": "headers"}

parser = argparse.ArgumentParser()
parser.add_argument("base")
parser.add_argument("cases")
parser.add_argument("out")
parser.add_argument("--names-off", action="store_true")
parser.add_argument("--widen-post", action="store_true")
parser.add_argument("--workers", type=int, default=6)
args = parser.parse_args()
MESSAGES = MessageList()
assert MESSAGES.loaded


def sit(case):
    session = requests.Session()
    session.verify = False
    counts = collections.Counter()

    def send(slot, value):
        fields = [(k, v, case["position"][k]) for k, v in case["fields"].items()]
        if slot is not None:
            out = []
            for key, old, position in fields:
                if key != slot.field:
                    out.append((key, old, position))
                elif slot.where == "name":
                    out.append((value, old, position))
                elif isinstance(value, dict):
                    out += [(f"{key}[{op}]", x, position) for op, x in value.items()]
                else:
                    out.append((key, value, position))
            fields = out
        parts = {"params": [], "data": [], "headers": {}, "cookies": {}}
        for key, value_, position in fields:
            if position == "cookie":
                parts["cookies"][key] = urllib.parse.quote_plus(value_)
            elif position == "header":
                parts["headers"][key] = value_
            else:
                parts[WHERE[position]].append((key, value_))
        for _ in range(2):
            counts["requests"] += 1
            try:
                r = session.request(case["method"], args.base + case["path"], allow_redirects=False,
                                    timeout=20, **parts)
            except (requests.RequestException, UnicodeError, ValueError):
                time.sleep(.2)
                continue
            counts["refused"] += r.status_code == 403
            return Reply(r.status_code, r.text, r.headers.get("Location", ""), r.headers.get("Content-Type", ""))
        return Reply(0)

    tiers = {NARROW, WIDENING} if case["method"] == "GET" or args.widen_post else {NARROW}
    tester = FieldTester(send, MESSAGES, allow=Allow(tiers=frozenset(tiers)), rng=random.Random())
    tester.learn()
    fields = {}
    for name, value in case["fields"].items():
        slots = [Slot(name, value, numeric=value.isdigit())]
        if not args.names_off:
            slots.append(Slot(name, name, where="name"))
        verdicts = [tester.test(s) for s in slots]
        result, reason = outcome(verdicts)
        fields[name] = {"result": result, "reason": reason,
                        "leads": [[l.family, l.injection_class, l.proof, l.payload, v.slot.where]
                                  for v in verdicts for l in v.leads]}
    return case["name"], {"requests": counts["requests"], "refused": counts["refused"], "fields": fields}


cases = json.load(open(args.cases))
started = time.time()
with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
    results = dict(pool.map(sit, cases))

report = {"found": [], "missed": [], "flagged": [], "other_bug_flagged": [], "quiet_but_refused": [],
          "pages": results}
for case in cases:
    leads = [l for f in results[case["name"]]["fields"].values() for l in f["leads"]]
    injection = case["category"] in FAMILY
    if not case["real"]:
        if leads:
            report["flagged"].append([case["name"], case["category"], leads])
    elif injection:
        hit = any(l[0] == FAMILY[case["category"]] for l in leads)
        report["found" if hit else "missed"].append(case["name"] + " " + case["category"])
    elif leads:
        report["other_bug_flagged"].append([case["name"], case["category"], leads])
    page = results[case["name"]]
    if page["refused"] and all(f["result"] == "quiet" for f in page["fields"].values()):
        report["quiet_but_refused"].append(case["name"])
real = [c for c in cases if c["real"] and c["category"] in FAMILY]
report["score"] = {
    "found": len(report["found"]), "real": len(real), "flagged": len(report["flagged"]),
    "safe": sum(not c["real"] for c in cases), "requests": sum(p["requests"] for p in results.values()),
    "quiet_but_refused": len(report["quiet_but_refused"]), "seconds": round(time.time() - started),
    "by_proof": collections.Counter(l[1] + "/" + l[2] for p in results.values() for f in p["fields"].values()
                                    for l in f["leads"])}
json.dump(report, open(args.out, "w"), indent=1)
print(json.dumps(report["score"]))
print("  missed", report["missed"][:15])
print("  flagged", report["flagged"][:15])
