"""Identify each repo's licence: root licence file (first lines), other licence-like files,
and licence mentions in the root README. Prints a short report."""
import json, re, subprocess, sys
root, inv_path = sys.argv[1], sys.argv[2]
inv = json.load(open(inv_path))
SPDX = [("MIT License", "MIT"), ("Permission is hereby granted, free of charge", "MIT"),
        ("Apache License", "Apache-2.0"), ("GNU GENERAL PUBLIC LICENSE", "GPL"), ("GNU AFFERO", "AGPL-3.0"),
        ("GNU LESSER", "LGPL"), ("Attribution-ShareAlike 4.0", "CC-BY-SA-4.0"), ("Attribution 4.0", "CC-BY-4.0"),
        ("CC0", "CC0-1.0"), ("Unlicense", "Unlicense"), ("BSD 3-Clause", "BSD-3-Clause"), ("Redistribution and use in source and binary forms", "BSD"),
        ("WTFPL", "WTFPL"), ("DO WHAT THE FUCK", "WTFPL"), ("Mozilla Public License", "MPL-2.0"), ("Creative Commons", "CC (check)")]
def show(d, p, n=4000):
    try:
        return subprocess.run(["git", "-C", f"{root}/{d}", "show", f"HEAD:{p}"], capture_output=True, check=True).stdout[:n].decode("utf-8", "replace")
    except subprocess.CalledProcessError:
        return ""
for d, v in inv.items():
    found = []
    for lf in v["licence_files"]:
        t = show(d, lf)
        tags = [s for k, s in SPDX if k.lower() in t.lower()]
        ver = re.search(r"Version (\d)", t)
        found.append(f"{lf}:{'/'.join(dict.fromkeys(tags)) or '?'}{'-v'+ver.group(1) if ver and 'GPL' in ''.join(tags) else ''}")
    other = [f["path"] for f in v["files"] if re.search(r"(licen[cs]e|copying|copyright)", f["path"], re.I) and f["path"] not in v["licence_files"]][:4]
    readme = next((f["path"] for f in v["files"] if "/" not in f["path"] and f["path"].lower().startswith("readme")), None)
    rl = ""
    if readme:
        t = show(d, readme, 60000)
        m = re.findall(r"[^\n]{0,80}(?:licen[cs]e|licensed|copyright|CC BY|creative commons)[^\n]{0,100}", t, re.I)
        rl = " | ".join(x.strip() for x in m[:2])[:260]
    print(f"{d:42} {'; '.join(found) or 'NO-ROOT-LICENCE'} {('other=' + str(other)) if other else ''}\n{'':42} readme: {rl}")
