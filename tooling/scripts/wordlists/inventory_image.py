"""Run INSIDE the Kali image (stdin to `python3 -`): list its wordlists with line counts and a
normalized content hash (sorted unique non-comment lines), for deduplication against the library.

docker run --rm -i --network none --entrypoint python3 redamon-kali-sandbox:latest - < inventory_image.py > ../inventory-image.json
"""
import hashlib, heapq, json, os


def sketch(lines):
    # Same stable bottom-k sketch as build_library.py, for near-duplicate checks.
    return heapq.nsmallest(256, {int.from_bytes(hashlib.blake2b(x.encode(), digest_size=8).digest(), "big") for x in lines})


roots = ["/usr/share/metasploit-framework/data/wordlists", "/usr/share/seclists", "/usr/share/wordlists",
         "/usr/share/dnsrecon/dnsrecon/data", "/usr/share/sqlmap/data/txt", "/usr/share/john", "/usr/share/hashcat/rules",
         # john's rules folder (OneRuleToRuleThemAll/Still, dive, best64...) and hashcat's masks
         "/usr/share/john/rules", "/usr/share/hashcat/masks",
         "/usr/share/commix/src/txt", "/opt/jwt_tool", "/root/nuclei-templates/helpers/wordlists"]
nmap = "/usr/share/nmap/nselib/data"
resolved = {}
try:
    import arjun; resolved["arjun"] = os.path.join(os.path.dirname(arjun.__file__), "db")
except Exception: pass
try:
    import clairvoyance; resolved["clairvoyance"] = os.path.dirname(clairvoyance.__file__)
except Exception: pass
paths = []
for r in roots + list(resolved.values()):
    for dp, dn, fn in os.walk(r, followlinks=False):
        for f in fn:
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p): continue
            if r == "/usr/share/john" and dp == r and not f.endswith((".lst", ".conf")): continue
            if r == "/usr/share/john" and dp != r: continue  # rules/ is its own root
            if r.startswith("/opt/jwt_tool") and not f.endswith(".txt"): continue
            if f.endswith((".py", ".pyc", ".md", ".gz", ".json", ".csv")) and r != "/usr/share/metasploit-framework/data/wordlists": continue
            paths.append(p)
for f in sorted(os.listdir(nmap)):
    if f.endswith((".lst", ".txt")) or f in ("oracle-sids", "tftplist.txt"):
        paths.append(os.path.join(nmap, f))
out = []
for p in sorted(set(paths)):
    try: size = os.path.getsize(p)
    except OSError: continue
    lines = 0; norm = None; sk = None
    if size <= 20 * 1024 * 1024:
        ls = [l.strip() for l in open(p, "rb").read().decode("utf-8", "replace").splitlines()]
        lines = len([l for l in ls if l])
        uniq = set(l for l in ls if l and not l.startswith("#"))
        norm = hashlib.sha256("\n".join(sorted(uniq)).encode()).hexdigest()
        sk = sketch(uniq)
    else:
        with open(p, "rb") as fh:
            for _ in fh: lines += 1
    out.append({"path": p, "bytes": size, "lines": lines, "norm_sha256": norm, "sketch": sk})
print(json.dumps({"image": "redamon-kali-sandbox:latest", "resolved": resolved, "files": out}))
