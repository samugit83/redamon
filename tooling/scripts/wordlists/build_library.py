"""Build the integration-ready library from profiles/selection.json.

For every candidate: extract, transform, clean (category-aware), drop real-world data, profile, write.
Then: drop duplicates of image package lists, exact duplicates and near duplicates; assign ids, flags,
licences; write library/ (redistributable), library-pending/ (no licence), the catalogs and the report data.

Usage: python3 -I build_library.py --work-dir <dir> --pending-out <dir> [--library-out mcp/kali-sandbox/wordlists]
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wl_paths  # noqa: E402
from wl_common import (CATEGORIES, COMBO_RE, JUNK_REASONS, SOURCE_TREE_RE, blank_password, clean,  # noqa: E402
                       csv_combos, decode_lines, detect_format, jaccard, load_vocab, norm_sha, pass_user_to_colon,
                       profile, real_data_reason, sample, sketch, space_pair_to_colon, tech_from_tokens)
import yaml  # noqa: E402

_A = wl_paths.parse("Build the library: extract, clean, deduplicate, write files.")
RES, LIB, PEND, VOCAB_PATH, REPO = _A.work_dir, _A.library_out, _A.pending_out, _A.vocab, _A.repo
SEL = json.load(open(os.path.join(RES, "profiles", "selection.json")))
IMG = json.load(open(os.path.join(RES, "inventory-image.json")))
VOCAB = load_vocab(VOCAB_PATH)
VOCAB_IDS = set(VOCAB.values())
GIT = os.path.join(RES, "raw", "git")
LIMIT = 5 * 1024 * 1024
PREF = {s: i for i, s in enumerate(SEL["preference"])}


# The clones are partial (blobs over 5 MiB were never fetched): a missing blob must fail, not be
# fetched from GitHub, so rebuilding needs no network.
NO_FETCH = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}


def git_show(repo: str, path: str) -> bytes:
    return subprocess.run(["git", "-C", os.path.join(GIT, repo), "show", f"HEAD:{path}"], capture_output=True, check=True,
                          env=NO_FETCH).stdout


def changeme_combos(repo: str, paths: list[str]) -> tuple[list[str], list[str]]:
    """changeme's per-product YAML files -> user:pass lines, plus "name protocol category" per line."""
    lines, prods = [], []
    for p in paths:
        try:
            doc = yaml.safe_load(git_show(repo, p))
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(doc, dict):
            continue
        creds = (doc.get("auth") or {}).get("credentials") or []
        label = " ".join(str(doc.get(k, "")) for k in ("name", "protocol", "category"))
        for c in creds if isinstance(creds, list) else []:
            if not isinstance(c, dict):
                continue
            u = "" if c.get("username") is None else str(c.get("username"))
            pw = "" if c.get("password") is None else str(c.get("password"))
            if (not u and not pw) or ":" in u or "\n" in u or "\n" in pw:
                continue
            lines.append(f"{u}:{pw}")
            prods.append(label)
    return lines, prods


SPACE_PAIR_RE = re.compile(r"^\S+ \S*$")
# The fewest entries a shipped list may have (tests/test_wordlist_catalog.py holds every list to it).
MIN_LIST_LINES = 3
# A product's default logins become their own list from the library's floor up: `wordlists
# tech=gitlab` then answers with GitLab's pairs instead of the 2,373-line all-products list. A
# product with fewer pairs stays in that list only.
MIN_SPLIT_LINES = MIN_LIST_LINES
# Product-name tokens whose technology alias means something else in a credential database:
# "Axis" is the camera maker (not Apache Axis), "NeXT" the workstation (not Next.js).
SPLIT_TOKEN_TECH = {"axis": ["axis-camera"], "next": []}



def rel_out(e: dict) -> str:
    r = e["out_name"] or e["path"] or os.path.basename(e["local"] or e["url"])
    r = r.replace(" ", "_")
    if not os.path.splitext(r)[1] and e["category"] != "cracking/rules":
        r += ".txt"
    return r


def slug(s: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", s.lower())).strip("-")

# --------------------------------------------------------------------------- process

for d in (os.path.join(LIB, "files"), os.path.join(PEND, "files"), os.path.join(RES, "removed")):
    shutil.rmtree(d, ignore_errors=True)
os.makedirs(os.path.join(LIB, "LICENSES"), exist_ok=True)
os.makedirs(os.path.join(PEND, "files"), exist_ok=True)

image_norm = {f["norm_sha256"]: f["path"] for f in IMG["files"]
              if f["norm_sha256"] and not f["path"].startswith(("/usr/share/seclists/", "/usr/share/wordlists/seclists"))}
results: list[dict] = []
dropped: list[dict] = []
removed_counts: dict[str, Counter] = defaultdict(Counter)
splits: list[dict] = []

for e in SEL["entries"]:
    label = f"{e['source']}:{e['path'] or e['out_name'] or e['url']}"
    try:
        if e["transform"] == "changeme-yaml":
            raw = b""
        elif e["transform"] == "merge":
            raw = b"\n".join(git_show(e["repo"], p) for p in e["paths"])
        elif e["local"]:
            raw = open(e["local"], "rb").read()
        else:
            raw = git_show(e["repo"], e["path"])
    except Exception as ex:  # noqa: BLE001
        dropped.append({"entry": label, "reason": f"read-error {ex}"}); continue
    products: list[str] = []
    if e["transform"] == "gunzip":
        try:
            raw = gzip.decompress(raw)
        except OSError:
            dropped.append({"entry": label, "reason": "gunzip-error"}); continue
    if e["transform"] == "csv-combos":
        lines, products = csv_combos(raw)
        dstats = {"bom": False, "crlf": 0, "invalid_utf8": 0}
    elif e["transform"] == "changeme-yaml":
        lines, products = changeme_combos(e["repo"], e["paths"])
        dstats = {"bom": False, "crlf": 0, "invalid_utf8": 0}
    else:
        lines, dstats = decode_lines(raw, transcode=e["category"].startswith("creds/"))
    if len(raw) > 60 * 1024 * 1024:
        dropped.append({"entry": label, "reason": "too-big-uncompressed"}); continue
    cat = e["category"]
    nonempty = [x for x in lines if x.strip()]
    name_low = (e.get("path") or e.get("out_name") or "").lower()
    if cat.startswith("creds/") and ("userpass" in name_low or "space-pairs" in e["tags"]) and nonempty and \
            sum(1 for x in nonempty if SPACE_PAIR_RE.match(x)) / len(nonempty) > 0.8:
        to_colon = (lambda x: blank_password(space_pair_to_colon(x))) if "space-pairs" in e["tags"] else space_pair_to_colon
        lines = [to_colon(x) if x.strip() else x for x in lines]
        nonempty = [x for x in lines if x.strip()]
        cat = "creds/combos"
        e = {**e, "pairs_converted": True}
    if "pass-user-csv" in e["tags"] and nonempty and sum(1 for x in nonempty if "," in x) / len(nonempty) > 0.95:
        lines = [pass_user_to_colon(x) if x.strip() else x for x in lines]
        nonempty = [x for x in lines if x.strip()]
        cat = "creds/combos"
        e = {**e, "pass_user_converted": True}
    if "auto-combos" in e["tags"] and nonempty:
        s = nonempty[:5000]
        if sum(1 for x in s if COMBO_RE.match(x) and ":" in x) / len(s) > 0.8:
            cat = "creds/combos"
        elif cat == "creds/combos":
            cat = "creds/passwords"
    kept, removed, ops = clean(lines, cat, vendor_defaults=e["vendor_defaults"], robots="robots" in e["tags"])
    real = [r for r in removed if r[1].startswith(("email", "ip", "domain"))]
    for _, reason in removed:
        removed_counts[e["source"]][reason] += 1
    if not kept:
        dropped.append({"entry": label, "reason": "empty-after-cleaning"}); continue
    junk = sum(1 for _, reason in removed if reason in JUNK_REASONS)
    if nonempty and junk / len(nonempty) > 0.3:
        dropped.append({"entry": label, "reason": f"low-quality ({junk}/{len(nonempty)} payload or junk lines)"}); continue
    if len(kept) < MIN_LIST_LINES:
        dropped.append({"entry": label, "reason": f"too-small ({len(kept)} entries)"}); continue
    if nonempty and len(real) / len(nonempty) > 0.5:
        dropped.append({"entry": label, "reason": f"mostly-real-world-data ({len(real)}/{len(nonempty)})"}); continue
    fmt = detect_format(kept, cat)
    if fmt == "urls":
        dropped.append({"entry": label, "reason": "format-urls"}); continue
    body = ("\n".join(kept) + "\n").encode("utf-8")
    if len(body) > LIMIT:
        dropped.append({"entry": label, "reason": f"over-5MiB-after-cleaning ({len(body)})"}); continue
    prof = profile(kept, cat)
    if "robots" in e["tags"]:
        prof["warnings"].append("robots.txt entries of real sites: wildcard lines dropped, $ anchors stripped; "
                                "many are site-specific, so try a curated list first")
    if "source-code" in e["tags"]:
        s_ = sample(kept)
        if s_ and sum(1 for x in s_ if SOURCE_TREE_RE.search(x)) / len(s_) >= 0.3:
            prof["warnings"].append("source-tree: mostly source files (*.java, *.cs, *.go) that a deployed server "
                                    "never serves; try curated lists first")
            e = {**e, "tags": e["tags"] + ["source-tree"]}
    if dstats.get("transcoded"):
        ops = ops + ["transcode-cp1252"]
    rel = rel_out(e)
    base = LIB if e["status"] == "redistributable" else PEND
    dest = os.path.join(base, "files", e["source"], rel)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as fh:
        fh.write(body)
    if removed:
        rd = os.path.join(RES, "removed", e["source"], rel + ".removed.tsv")
        os.makedirs(os.path.dirname(rd), exist_ok=True)
        with open(rd, "w", encoding="utf-8") as fh:
            fh.writelines(f"{reason}\t{line}\n" for line, reason in removed)
    if e["transform"] in ("csv-combos", "changeme-yaml") and "split-by-tech" in e["tags"]:
        by_tech: dict[str, list[str]] = defaultdict(list)
        keep_set = set(kept)
        for line, prod in zip(lines, products):
            if line not in keep_set:
                continue
            toks = re.split(r"[^a-z0-9.+-]+", prod.lower())
            techs = [t for tok in [prod.lower()] + toks
                     for t in (SPLIT_TOKEN_TECH[tok] if tok in SPLIT_TOKEN_TECH else tech_from_tokens([tok], VOCAB))]
            for t in dict.fromkeys(techs):
                if line not in by_tech[t]:
                    by_tech[t].append(line)
        for t, tl in by_tech.items():
            if len(tl) >= MIN_SPLIT_LINES:
                splits.append({"parent": e, "tech": t, "lines": tl})
    if e.get("pairs_converted"):
        ops = ops + ["pairs-to-colon"]
    if e.get("pass_user_converted"):
        ops = ops + ["pass-user-to-colon"]
    results.append({**e, "category": cat, "rel": rel, "dest": dest, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                    "norm": norm_sha(kept), "sketch": sketch(kept), "profile": prof, "ops": ops,
                    "removed": len(removed), "removed_real": len(real), "decode": dstats, "upstream_sha256": hashlib.sha256(raw).hexdigest()})

for sp in splits:
    e = sp["parent"]
    rel = f"by-tech/{slug(e['source'])}-combos-{sp['tech']}.txt"
    base = LIB if e["status"] == "redistributable" else PEND
    dest = os.path.join(base, "files", e["source"], rel)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    body = ("\n".join(sp["lines"]) + "\n").encode()
    open(dest, "wb").write(body)
    results.append({**e, "tech": [sp["tech"]], "rel": rel, "dest": dest, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                    "norm": norm_sha(sp["lines"]), "sketch": sketch(sp["lines"]), "profile": profile(sp["lines"], "creds/combos"),
                    "ops": ["lf", "dedupe", "real-data", f"split:{sp['tech']}"], "removed": 0, "removed_real": 0,
                    "decode": {}, "upstream_sha256": None, "out_name": rel, "tags": [],
                    "description": f"Default logins for {sp['tech']} ({e['source']}, user:pass, split from the full list)"})

# --------------------------------------------------------------------------- dedupe

def drop(r: dict, reason: str):
    r["dropped"] = reason
    dropped.append({"entry": f"{r['source']}:{r['rel']}", "reason": reason})
    if os.path.exists(r["dest"]):
        os.remove(r["dest"])

for r in results:
    if r["norm"] in image_norm:
        drop(r, f"duplicate-of-image {image_norm[r['norm']]}")

# A near-copy of an image file yields to the image's path, like an exact one (the
# library's OneRuleToRuleThemAll was a near-copy of the one Kali's john package ships). The bar is
# higher than between library lists: at 0.90 the curated vhosts start yielded to nmap's list.
IMAGE_NEAR_DUP = 0.95
image_sketches = [(f["path"], f["lines"], f["sketch"]) for f in IMG["files"]
                  if f.get("sketch") and not f["path"].startswith(("/usr/share/seclists/", "/usr/share/wordlists/seclists"))]
for r in results:
    if "dropped" in r:
        continue
    n = r["profile"]["lines"]
    for path, lines_, sk in image_sketches:
        if lines_ and min(n, lines_) / max(n, lines_) >= 0.85:
            j = jaccard(r["sketch"], sk)
            if j >= IMAGE_NEAR_DUP:
                drop(r, f"near-duplicate-of-image {path} (jaccard~{j:.2f})")
                break

def dedupe_key(r: dict) -> tuple:
    """A per-product split answers `tech=<product>`: the same pairs under two products (Grafana's
    and SonarQube's admin:admin) are two answers, not a duplicate."""
    split = any(o.startswith("split:") for o in r["ops"])
    return (r["norm"], tuple(r["tech"]) if split else ())


alive = [r for r in results if "dropped" not in r]
by_norm: dict[tuple, list[dict]] = defaultdict(list)
for r in alive:
    by_norm[dedupe_key(r)].append(r)
for group in by_norm.values():
    if len(group) > 1:
        group.sort(key=lambda r: (r["status"] != "redistributable", PREF.get(r["source"], 99), len(r["rel"])))
        for r in group[1:]:
            drop(r, f"exact-duplicate-of {group[0]['source']}:{group[0]['rel']}")

alive = [r for r in results if "dropped" not in r]
by_cat: dict[str, list[dict]] = defaultdict(list)
for r in alive:
    by_cat[r["category"]].append(r)
for cat, rs in by_cat.items():
    rs.sort(key=lambda r: r["profile"]["lines"])
    for i, a in enumerate(rs):
        if "dropped" in a:
            continue
        for b in rs[i + 1:]:
            if b["profile"]["lines"] > a["profile"]["lines"] / 0.85:
                break
            if "dropped" in b or a["tech"] != b["tech"]:
                continue
            j = jaccard(a["sketch"], b["sketch"])
            if j >= 0.9:
                pair = sorted([a, b], key=lambda r: (r["status"] != "redistributable", PREF.get(r["source"], 99), -r["profile"]["lines"]))
                drop(pair[1], f"near-duplicate-of {pair[0]['source']}:{pair[0]['rel']} (jaccard~{j:.2f})")
                if pair[1] is a:
                    break

alive = [r for r in results if "dropped" not in r]
for base in (LIB, PEND):  # a source whose every file was a duplicate leaves no folder behind
    for dp, dns, fns in sorted(os.walk(os.path.join(base, "files")), key=lambda x: -len(x[0])):
        if not os.listdir(dp) and dp != os.path.join(base, "files"):
            os.rmdir(dp)

# --------------------------------------------------------------------------- ids, flags

SHORT = {"seclists": "sl", "assetnote": "an", "commonspeak2": "cs2", "n0kovo": "n0k", "trickest": "tr", "fuzzdb": "fdb",
         "wfuzz": "wf", "paramminer": "pm", "samlists": "sam", "jeanphorn": "jp", "bflists": "bf", "probable": "pw",
         "defaultcreds": "dc", "manypasswords": "mp", "vhostscan": "vhs", "altdns": "alt", "fuzztxt": "bo0om",
         "apiwordlist": "apiwl", "dirsearch": "ds", "notsosecure": "nss", "nsarules": "nsa", "pantagrule": "pg",
         "optimised": "opt", "krazeplanet": "kp", "leakypaths": "lp", "slu": "slu", "onelistforall": "olfa",
         "robotsdisallowed": "rd", "hob0rules": "hob0", "onerulestill": "orts", "jwtsecrets": "jwts",
         "graphqlwl": "gql", "graphqlwl2": "gql2", "bhgraphql": "bhgql",
         "dnscan": "dnscan", "subbrute": "sb", "routersploit": "rsf", "changeme": "cm", "nettacker": "nt",
         "usernameanarchy": "ua", "dnsgen": "dg", "goaltdns": "gad", "dmut": "dmut", "kaonashi": "kao",
         "kerbenum": "ke", "clem9669": "clem", "unicorn": "uni", "coffinxp": "cx", "apidocs": "apid",
         "dirbusterng": "dbng", "wpplugins": "wpp"}
used: Counter = Counter()
for r in sorted(alive, key=lambda r: (r["source"], r["rel"])):
    parts = [p for p in re.split(r"/", os.path.splitext(r["rel"])[0]) if p]
    leaf = slug(parts[-1].replace(".fuzz", ""))
    cand = f"{SHORT[r['source']]}-{leaf}"
    depth = 2
    while cand in used and depth <= len(parts):
        cand = f"{SHORT[r['source']]}-{slug('-'.join(parts[-depth:]))}"
        depth += 1
    if cand in used:
        cand = f"{cand}-{used[cand] + 1}"
    used[cand] += 1
    r["id"] = cand
    ext = os.path.splitext(r["rel"])[1] or ".txt"
    r["link_name"] = cand + (ext if ext in (".txt", ".lst", ".rule", ".hcmask") else ".txt")
    r["also"] = list(r.get("also") or [])
    if "also-vhosts-if-small" in r["tags"] and r["profile"]["lines"] <= 20000:
        r["also"].append("web/vhosts")

# One start per category. creds/passwords starts with the short online list (a 10,000-word default
# against SSH means hours of attempts and lockouts); the offline start, rockyou, is an image entry.
# cracking/rules starts with the image's best66.
START = {"web/dirs": "sl-common", "web/files": "sl-raft-small-files", "web/params": "sl-burp-parameter-names",
         "web/vhosts": "vhs-virtual-host-scanning", "dns/subdomains": "sl-subdomains-top1million-5000",
         "creds/users": "sl-top-usernames-shortlist", "creds/passwords": "sl-top-passwords-shortlist",
         "creds/combos": "dc-defaultcreds-combos"}
RECOMMENDED = {"sl-quickhits", "sl-raft-small-directories", "sl-raft-medium-directories", "bo0om-fuzz", "sl-raft-small-words",
               "sl-common-db-backups", "sl-raft-small-extensions", "an-parameters-top-1m", "sam-sam-cc-parameters-lowercase-all",
               "sl-subdomains-top1million-20000", "n0k-n0kovo-subdomains-tiny", "sl-cirt-default-usernames",
               "sl-10k-most-common", "sl-probable-v2-top-1575", "pw-top12thousand-probable-v2",
               "sl-ssh-betterdefaultpasslist", "sl-tomcat-betterdefaultpasslist",
               "sl-scraped-jwt-secrets"}  # the main JWT secret list: recommended keeps it in the core pack
ids = {r["id"] for r in alive}
for r in alive:
    r["recommended"] = r["id"] in RECOMMENDED or r["id"] in START.values()
    r["start"] = START.get(r["category"]) == r["id"]
    r["required"] = r["start"]
missing_start = {c: s for c, s in START.items() if s not in ids}

# Downloads of the current Dockerfile that a library copy can replace (plan 7.4, open decision O5).
DOCKER_DOWNLOADS = {"Discovery/Web-Content/common.txt", "Discovery/Web-Content/big.txt",
                    "Discovery/Web-Content/raft-medium-directories.txt", "Passwords/Common-Credentials/10k-most-common.txt"}
for r in alive:
    if r["source"] == "seclists" and r["path"] in DOCKER_DOWNLOADS:
        r["replaces_download"] = "/usr/share/seclists/" + r["path"]

json.dump({"alive": [{k: v for k, v in r.items() if k != "sketch"} for r in alive], "dropped": dropped,
           "removed_counts": {k: dict(v) for k, v in removed_counts.items()}, "missing_start": missing_start},
          open(os.path.join(RES, "profiles", "build_result.json"), "w"), indent=1, default=str)
print("kept", len(alive), "dropped", len(dropped), "missing start:", missing_start)
print(Counter(r["category"] for r in alive))
print(Counter(d["reason"].split(" ")[0] for d in dropped))
