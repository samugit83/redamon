"""Build the case sets from a BenchmarkPython or BenchmarkJava checkout.

usage: make_cases.py <checkout> <out-dir> python|java
injection.json  pages of the four injection types, URL or form fields
other.json      pages with another weakness type: every report on a safe one is a false alarm
headers.json    pages whose input is a cookie or a header
"""
import csv
import glob
import json
import sys
import xml.etree.ElementTree as ElementTree

app, out, kind = sys.argv[1:4]
INJECTION = ("sqli", "ldapi", "xpathi", "redirect")
expected = sorted(glob.glob(app + "/expectedresults-*.csv"))[-1]
labels = {r[0]: (r[1], r[2].strip() == "true") for r in csv.reader(open(expected))
          if r and not r[0].startswith("#")}
sets = {"injection": [], "other": [], "headers": []}
crawl = "/data/benchmark-crawler-http.xml"
for test in ElementTree.parse(app + crawl).getroot().iter("benchmarkTest"):
    name = test.get("tcName")
    if name not in labels:
        continue
    category, real = labels[name]
    if kind == "java" and category not in ("sqli", "ldapi", "xpathi"):
        continue
    tags = {x.tag for x in test}
    if not tags <= {"getparam", "formparam", "cookie", "header"}:
        continue
    by_header = bool(tags & {"cookie", "header"})
    case = {"name": name, "category": category, "real": real,
            "path": "/" + test.get("URL").split("/", 3)[3],
            "method": "GET" if "getparam" in tags or (by_header and "formparam" not in tags) else "POST",
            "fields": {x.get("name"): x.get("value") or "" for x in test},
            "position": {x.get("name"): x.tag for x in test}}
    sets["headers" if by_header else "injection" if category in INJECTION else "other"].append(case)
for name, cases in sets.items():
    json.dump(cases, open(f"{out}/{name}.json", "w"))
    print(f"{name}: {len(cases)} pages, {sum(c['real'] and c['category'] in INJECTION for c in cases)} with an "
          f"injection bug, {sum(not c['real'] for c in cases)} safe")
