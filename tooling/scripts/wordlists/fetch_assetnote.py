"""Download every Assetnote list (automated, manual, technologies) whose real size is <= 5 MiB.
Index: data/*.json of the assetnote/wordlists clone. Writes raw/files/assetnote/<group>/<name>."""
import json, os, re, subprocess, sys, urllib.request
gitdir, out = sys.argv[1], sys.argv[2]
LIMIT = 5 * 1024 * 1024
SKIP_MANUAL_RAFT = True  # raft-* copies of SecLists: taken from SecLists itself
rows = []
for group in ("automated", "manual", "technologies"):
    data = json.loads(subprocess.run(["git", "-C", gitdir, "show", f"HEAD:data/{group}.json"], capture_output=True, check=True).stdout)["data"]
    for r in data:
        m = re.search(r"href='([^']+)'", r.get("Download", ""))
        if m:
            rows.append((group, r["Filename"], m.group(1).replace("/./", "/"), r.get("Line Count")))
log = []
for group, name, url, lines in rows:
    if SKIP_MANUAL_RAFT and group == "manual" and name.startswith("raft-"):
        log.append(f"skip-raft {group}/{name}"); continue
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "wordlist-catalog-research"})
    try:
        size = int(urllib.request.urlopen(req, timeout=30).headers.get("Content-Length", "0"))
    except Exception as e:
        log.append(f"head-fail {group}/{name} {e}"); continue
    if size == 0 or size > LIMIT:
        log.append(f"too-big-or-empty {group}/{name} {size}"); continue
    dest = os.path.join(out, group, name); os.makedirs(os.path.dirname(dest), exist_ok=True)
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "wordlist-catalog-research"}), timeout=120) as resp, open(dest, "wb") as fh:
        fh.write(resp.read())
    log.append(f"ok {group}/{name} {size} {url}")
open(os.path.join(out, "_fetch.log"), "w").write("\n".join(log) + "\n")
print("\n".join(log))
