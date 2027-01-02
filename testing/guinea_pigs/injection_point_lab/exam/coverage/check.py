"""Rows EN1 to EN4: how much of what the real drivers and engines print is recognised."""
import json
import sys

sys.path.insert(0, "/repo")
from recon.injection_points.core.messages import MessageList, name  # noqa: E402

out = sys.argv[1]
messages = MessageList()
rows = json.load(open(f"{out}/databases-python.json")) + json.load(open(f"{out}/databases-node.json"))
score, missing, wrong = {}, [], []
for engine, driver, place, value, text, trace in rows:
    family, seen = name(messages.find(text) | messages.find(trace))
    known = score.setdefault(engine, [0, 0, 0])
    known[1] += 1
    known[0] += family == "sql"
    known[2] += name(messages.find(text))[0] == "sql"
    if family != "sql":
        missing.append([engine, driver, place, value, text[:160]])
    elif seen not in ("", engine):
        wrong.append([engine, driver, seen, text[:120]])
engines = {}
for part in ("python", "node"):
    engines.update(json.load(open(f"{out}/engines-{part}.json")))
works = {k: v for k, v in engines.items() if v["works"]}
breaks = [k for k, v in works.items() if v["error"][0] == "error"]
for engine, (found, total, bare) in score.items():
    print(f"{engine}: {found} of {total} error texts recognised ({bare} from the message alone)")
print("not recognised:", *missing, sep="\n  ")
print("another engine named:", *wrong, sep="\n  ")
print(f"template engines: the error value breaks {len(breaks)} of {len(works)}; "
      f"not: {sorted(set(works) - set(breaks))}; could not run: {sorted(set(engines) - set(works))}")
plain = [k for k, v in works.items() if v["plain"] != "same"]
print(f"the error value without its quote: {len(plain)} of {len(works)} react; not: {sorted(set(works) - set(plain))}")
for k, v in works.items():
    print(f"  {k}: error value {v['error'][0]}, the others {v['changed']}, arithmetic {len(v['arithmetic'])}, "
          f"engine named {name(messages.find(v['error'][1]))[1] or '-'}")
sqlite, mssql = score.get("sqlite", [0, 1]), score.get("mssql", [0, 1])
checks = [
    ("EN1", "PostgreSQL: at least 73 recognised, at most 3 missed", score["postgresql"][0] >= 73 and score["postgresql"][1] - score["postgresql"][0] <= 3),
    ("EN2", "MySQL: every text", score["mysql"][0] == score["mysql"][1] >= 45),
    ("EN3", "SQLite and SQL Server: at least 90%", all(f >= .9 * t for f, t, *_ in (sqlite, mssql))),
    ("EN4", "the error value breaks every engine, 23 at least", len(breaks) == len(works) >= 23),
    ("EN4", "without its quote it still shows on every engine", len(plain) == len(works)),
]
for row, text, passed in checks:
    print(f"{row}  {'pass' if passed else 'FAIL'}  {text}")
sys.exit(not all(c[2] for c in checks))
