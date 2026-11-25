"""Inventory partial clones: every blob path with its size (None = over 5 MB, not fetched),
and the licence file(s) at the repo root. Writes profiles/inventory_git.json."""
import json, os, subprocess, sys

def git(d, *a, inp=None):
    return subprocess.run(["git", "-C", d, *a], input=inp, capture_output=True, check=True).stdout

root, out = sys.argv[1], sys.argv[2]
inv = {}
for name in sorted(os.listdir(root)):
    d = os.path.join(root, name)
    if not os.path.isdir(d):
        continue
    sizes = {}
    for line in git(d, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype) %(objectsize)").decode().splitlines():
        sha, typ, size = line.split()
        if typ == "blob":
            sizes[sha] = int(size)
    files = []
    for line in git(d, "ls-tree", "-r", "--full-tree", "HEAD").decode("utf-8", "replace").splitlines():
        meta, path = line.split("\t", 1)
        mode, typ, sha = meta.split()
        if typ != "blob" or mode == "120000":
            continue
        files.append({"path": path, "sha": sha, "size": sizes.get(sha)})
    lic = [f["path"] for f in files if "/" not in f["path"] and f["path"].lower().split(".")[0] in ("license", "licence", "copying", "license-mit", "unlicense")]
    inv[name] = {"head": git(d, "rev-parse", "HEAD").decode().strip(), "licence_files": lic, "files": files}
json.dump(inv, open(out, "w"), indent=1)
for k, v in inv.items():
    fs = v["files"]; big = sum(1 for f in fs if f["size"] is None)
    print(f"{k:45} files={len(fs):6} big={big:4} lic={v['licence_files']}")
