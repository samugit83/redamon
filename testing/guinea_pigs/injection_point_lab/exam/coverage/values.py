"""Write the module's own values as JSON, for the checks that are not Python. usage: values.py <out.json>"""
import json
import random
import sys

sys.path.insert(0, "/repo")
from recon.injection_points.core import probes  # noqa: E402

rng = random.Random(7)
ORIGINAL = {"number": "5", "order by": "name", "limit": "5"}
places = ("text", "number", "like", "brackets", "order by", "limit")
json.dump({
    "database": {p: {"'": probes.quote(ORIGINAL.get(p, "acme"), rng, "'").value,
                     '"': probes.quote(ORIGINAL.get(p, "acme"), rng, '"').value,
                     "crude": probes.crude(ORIGINAL.get(p, "acme"), rng, probes.GROUPS).value} for p in places},
    "error": probes.template_error("acme").value,
    "plain": probes.template_error("acme", quote=False).value,
    "changed": [p.value for p in probes.template_changed("acme")],
    "arithmetic": [probes.arithmetic("acme", rng, w, 1234, 77).value for w in probes.WRAPPERS],
    "product": str(1234 * 77),
    "operators": {op: probes.operator(op, rng).value for op in ("$ne", "$eq")},
}, open(sys.argv[1], "w"))
