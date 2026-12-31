"""Rows EN5 and EN6: the engines of the other languages, and the operator pair on MongoDB. usage: check_more.py <out>"""
import json
import sys

sys.path.insert(0, "/repo")
from recon.injection_points.core.messages import MessageList, name  # noqa: E402

out, messages, engines = sys.argv[1], MessageList(), {}
for part in ("php", "java", "ruby"):
    engines.update(json.load(open(f"{out}/engines-{part}.json")))
reacts = []
for k, v in engines.items():
    seen = v["error"][0] == "error" or bool(v["arithmetic"])
    reacts += [k] if v["works"] and seen else []
    print(f"  {k}: works {v['works']}, error value {v['error'][0]}, without its quote {v['plain']}, the others {v['changed']}, arithmetic "
          f"{len(v['arithmetic'])}, engine named {name(messages.find(v['error'][1]))[1] or '-'}")
operators = json.load(open(f"{out}/mongo.json"))
print("  MongoDB, documents found of 3:", json.dumps(operators))
checks = [
    ("EN5", f"the error value or the arithmetic reacts on {len(reacts)} of {len(engines)}, 6 at least; "
            f"not: {sorted(set(engines) - set(reacts)) or 'none'}", len(engines) == 7 and len(reacts) >= 6),
    ("EN6", "$ne finds every document and $eq none, by every way in",
     all(n == 3 for n in operators["$ne"].values()) and all(n == 0 for n in operators["$eq"].values())),
]
for row, text, passed in checks:
    print(f"{row}  {'pass' if passed else 'FAIL'}  {text}")
sys.exit(not all(c[2] for c in checks))
