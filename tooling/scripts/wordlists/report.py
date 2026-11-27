"""Generate research/SOURCES.md, research/REPORT.md and library/README.md from the build outputs.

Usage: python3 -I report.py --work-dir <dir> --pending-out <dir> [--library-out mcp/kali-sandbox/wordlists]
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sys
from collections import Counter, defaultdict

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wl_paths  # noqa: E402

_A = wl_paths.parse("Write SOURCES.md and REPORT.md into the work dir.")
RES, LIB, PEND = _A.work_dir, _A.library_out, _A.pending_out
CAT = yaml.safe_load(open(os.path.join(LIB, "catalog.yaml")))
PCAT = yaml.safe_load(open(os.path.join(PEND, "catalog.yaml")))
BR = json.load(open(os.path.join(RES, "profiles", "build_result.json")))
SEL = json.load(open(os.path.join(RES, "profiles", "selection.json")))
INV = json.load(open(os.path.join(RES, "profiles", "inventory_git.json")))
TODAY = datetime.date.today().isoformat()
CATS = CAT["categories"]
files, img, pend = CAT["files"], CAT["image"], PCAT["files"]


def mb(b):
    return f"{b / 1e6:.1f} MB"

# --------------------------------------------------------------------------- SOURCES.md

kept_by_src = Counter(e["source"] for e in files + pend)
bytes_by_src = Counter()
for e in files + pend:
    bytes_by_src[e["source"]] += e["bytes"]
NOTES = {
    "seclists": "The reference collection. Its Fuzzing/, Payloads/, Web-Shells/ and Ai/ folders are payloads or out of scope; URLs/ and dutch/ are excluded; its trickest copies yield to trickest itself; Passwords/Leaked-Databases/ (breaches of named services) is excluded except the rockyou frequency slices and Twitter's banned-password list (plan D21); web-extensions-big (an upload-bypass list) is excluded. SVNDigger (GPL-3.0), Domino-Hunter (GPL-2.0) and the DirBuster lists (CC-BY-SA-3.0) keep their own licences.",
    "assetnote": "Lists generated monthly from HTTP Archive and Commonspeak2 (CDN downloads, index in data/*.json). Kept: every list of 5 MiB or less except the raft copies (taken from SecLists). Its technologies/ lists name the SITES running a technology, not paths: real-world targets, excluded.",
    "commonspeak2": "Older Assetnote BigQuery lists; most are over 5 MiB.",
    "n0kovo": "Subdomain labels harvested from TLS certificates; tiny and small kept, medium/large/huge over 5 MiB.",
    "trickest": "Technology lists built from source code (base and all-levels variants) and robots.txt lists. Its inventory/ folder lists bug-bounty targets' hosts: excluded, except parameter names.",
    "fuzzdb": "Discovery and credential lists only; attack/ is payloads. Its Metasploit copies yield to the image's own files.",
    "wfuzz": "general/, vulns/ (minus traversal and SQL), webservices/, others/.",
    "paramminer": "params, assetnote-params, headers, fierce-subdomains.",
    "samlists": "Parameter names from Common Crawl, directory and file names from GitHub, in tiers.",
    "jeanphorn": "Password and username lists; its defaults/ are JSON (not taken).",
    "bflists": "random-robbie: file-type and technology lists; unclear lists (honey, pods, needstobefixed, reallysafe-not) and windows-lfi (payload) excluded.",
    "probable": "Real-Passwords tiers, WPA tiers, default users/passwords, rules. CC-BY-SA-4.0: adaptations stay under the same licence.",
    "defaultcreds": "CSV converted to user:pass, plus one file per technology with at least 5 logins.",
    "manypasswords": "CSV converted to user:pass, plus per-technology splits.",
    "vhostscan": "Its virtual-host wordlists.",
    "altdns": "Subdomain permutation words.",
    "fuzztxt": "Hand-curated sensitive paths (Bo0oM).",
    "apiwordlist": "API actions, objects and routes seen in the wild.",
    "dirsearch": "dicc.txt (with %EXT% placeholders) and categories/. GPL-2.0 is stated in the README; the repository has no licence file, so the GPL-2.0 text is shipped with the notice.",
    "notsosecure": "OneRuleToRuleThemAll: a near-copy of the one Kali's john package ships, so the image's file is catalogued instead (R-13).",
    "nsarules": "NSAKEY dive rules, nsa64, a mask file. Fair License: keep the notice.",
    "pantagrule": "Rules from real compromised passwords; the gzip variants over 5 MiB uncompressed are left for later.",
    "optimised": "Its OneRuleToRuleThemAll is byte-identical to NotSoSecure's (deduplicated).",
    "krazeplanet": "246 listed, 95 online, 52 chosen (see PLAN.md Appendix B). NO licence (upstream rix4uni/WordList): pending permission.",
    "leakypaths": "No licence: pending permission.",
    "slu": "insidetrust statistically-likely-usernames. No licence: pending permission. Very useful for password spraying.",
    "onelistforall": "six2dez. No licence: pending permission. Per-technology short lists (payload topics excluded).",
    "robotsdisallowed": "Daniel Miessler. No licence file: pending permission.",
    "hob0rules": "Praetorian. No licence: pending permission.",
    "jwtsecrets": "Known JWT signing secrets. Byte-identical to SecLists Passwords/scraped-JWT-secrets.txt, which is kept.",
    "graphqlwl": "GraphQL field, argument and type names from 60,000+ public schemas, in tiers. AGPL-3.0.",
    "graphqlwl2": "codingo's copy of Escape Technologies' lists: every file is a duplicate, none kept. AGPL-3.0.",
    "bhgraphql": "Black Hat GraphQL's common endpoints. No licence: pending permission.",
    "dnscan": "Subdomain labels most common in about 86,000 zone files, in tiers (100 to 10,000), plus UK lists.",
    "subbrute": "names.txt (101k) and its small variants.",
    "routersploit": "Default logins (user:pass), passwords, usernames, SNMP communities of network devices. BSD.",
    "changeme": "Per-product YAML credential database converted to user:pass, plus per-technology splits.",
    "nettacker": "OWASP Nettacker's admin, directory, config, phpMyAdmin, WordPress lists and top 1,000 passwords.",
    "usernameanarchy": "First and last names (Facebook data, tiers) to build usernames.",
    "dnsgen": "Subdomain permutation words.",
    "goaltdns": "Its words.txt is a near-duplicate of altdns's (about 90% the same), words2.txt has 2 entries: none kept.",
    "dmut": "Subdomain permutation words; its extras equal dnscan's subdomains.txt.",
    "kaonashi": "Rules (haku34K, kamaji34K, yubaba64) and masks from the Kaonashi project (RootedCON 2019).",
    "kerbenum": "attackdebris Kerberos username lists (formats A.SURNAME, FIRST.SURNAME...). No licence: pending.",
    "clem9669": "clem9669 hashcat rules (small, medium, case, emojis). No licence: pending.",
    "unicorn": "Unic0rn28 hashcat rules (sizes 64 to 90k). No licence: pending.",
    "coffinxp": "Swagger/OpenAPI documentation paths. No licence: pending.",
    "apidocs": "API documentation endpoints (Swagger, OpenAPI, GraphQL consoles). No licence: pending.",
    "dirbusterng": "dirbuster-ng lists (mostly the same as wfuzz's). No licence: pending.",
    "wpplugins": "Broad WordPress plugin slug list. No licence: pending.",
    "onerulestill": "No licence file; not needed: Kali's john package ships OneRuleToRuleThemStill in /usr/share/john/rules/, catalogued as an image list (R-13).",
}
EXCLUDED = [
    ("Karanxa/Bug-Bounty-Wordlists", "MIT", "Aggregates other projects' lists under its own MIT notice: the licence chain is unclear. The originals were taken instead."),
    ("0xPugal/fuzz4bounty", "none", "Aggregator, no licence."),
    ("kkrypt0nn/wordlists", "none at the root (per-list NOTICE)", "Aggregator; the originals were taken instead."),
    ("carlospolop/Auto_Wordlists", "none", "Derived from SecLists, Assetnote and Param Miner, which were taken directly."),
    ("xajkep/wordlists", "none", "No licence."),
    ("govolution/betterdefaultpasslist", "none", "SecLists carries its lists under MIT (*-betterdefaultpasslist.txt)."),
    ("p0dalirius/webapp-wordlists", "none", "106,799 version-specific files for web applications: valuable, but no licence. Candidate for a permission request."),
    ("rix4uni/WordList", "none", "Upstream of krazeplanet; covered there."),
    ("s0md3v/Arjun", "AGPL-3.0", "Its three lists are already in the Kali image."),
    ("owasp-amass/config", "-", "Repository not found; amass's example lists sit in the image's Go module cache (not catalogued: a build cache path)."),
    ("swisskyrepo/PayloadsAllTheThings, fuzzdb attack/, SecLists Fuzzing/", "various", "Payloads: removed by policy."),
    ("YA551N3/Bug-Bounty-Wordlists, emadshanab/DIR-WORDLISTS, linuxadi/bug-bounty-fuzz-wordlist", "various", "Collections of other projects' lists, taken from the originals instead."),
    ("decal/werdlists", "Apache-2.0", "A large collection that republishes other projects' lists under its own licence (subbrute, fierce, Burp, fuzzdb, john, nmap...): taken from the originals instead."),
    ("duyet/bruteforce-database", "MIT", "Collection of copies (SecLists, SVNDigger, cain, rockyou...): taken from the originals instead."),
    ("n0kovo/hashcat-rules-collection, A113L/rules, evilmog/rules-new, caeksec/rules, 0xBugatti/followmyrules", "various", "Rule collections of other projects' rules: the originals were evaluated instead."),
    ("Josue87/gotator", "GPL-3.0", "Tool only: its permutation list is not in the repository."),
    ("irsdl/IIS-ShortName-Scanner", "none", "Tool only: no wordlist in the repository."),
    ("Openwall wordlists", "restricted", "The full collection is commercial; john's password.lst is already in the image."),
    ("weakpass, CrackStation, Probable-Wordlists full sets", "various", "Gigabytes: far over the 5 MiB per-file rule."),
    ("pentest-tools.com wordlists", "commercial", "Not redistributable."),
]
lines = [f"# Wordlist sources evaluated\n", f"Generated {TODAY} by `tooling/scripts/wordlists/report.py`. Pinned commits are in `library/catalog.yaml`.\n",
         "## Included\n", "| Source | Licence | Status | Lists kept | Size | Notes |", "|---|---|---|---|---|---|"]
for s, meta in SEL["sources"].items():
    lines.append(f"| [{s}]({meta['homepage']}) | {meta['licence']} | {meta['status']} | {kept_by_src[s]} | {mb(bytes_by_src[s])} | {NOTES.get(s, '')} |")
lines += ["", "## Evaluated and not included\n", "| Source | Licence | Reason |", "|---|---|---|"]
lines += [f"| {a} | {b} | {c} |" for a, b, c in EXCLUDED]
lines += ["", "## How the sources were found\n",
          "Web searches (25 November 2026) for: curated \"awesome wordlists\" indexes; subdomain lists; default-credential datasets; "
          "hashcat rule sets; parameter-name lists; technology-specific path lists; username lists; virtual-host lists; API route lists. "
          "Each candidate repository was shallow-cloned with `--filter=blob:limit=5m` (files over 5 MiB never downloaded), its licence read "
          "from the clone, and its files classified by `tooling/scripts/wordlists/select_lists.py`.\n"]
open(os.path.join(RES, "SOURCES.md"), "w").write("\n".join(lines) + "\n")

# --------------------------------------------------------------------------- REPORT.md

def stats(es):
    return len(es), sum(e.get("bytes", 0) for e in es)

core = [e for e in files if e["pack"] == "core"]
ext = [e for e in files if e["pack"] == "extended"]
drop_reasons = Counter(d["reason"].split(" ")[0] for d in BR["dropped"])
real_removed = {s: sum(v for k, v in c.items() if k.startswith(("email", "ip", "domain"))) for s, c in BR["removed_counts"].items()}
big = defaultdict(list)
for repo, v in INV.items():
    for f in v["files"]:
        if f["size"] is None and re.search(r"(Discovery/(DNS|Web-Content)|Passwords|Usernames|technologies|robots|n0kovo|samlists|wordswithext|subdomains)", repo + "/" + f["path"]) \
                and not re.search(r"inventory|Fuzzing|User-Agents|\.7z$|\.tar\.gz$|\.tgz$|\.zip$|dutch/", f["path"]):
            big[repo.split("__")[1]].append(f["path"])
an_big = [l.split()[1] for l in open(os.path.join(RES, "raw", "files", "assetnote", "_fetch.log")) if l.startswith("too-big")]

r = [f"# Phase 0 report: the wordlist library\n",
     f"Generated {TODAY}. Review gate of PLAN.md section 5.6.\n",
     "## Summary\n",
     f"- **{len(files)} lists ready to commit** (redistributable licence, cleaned, hashed): {mb(stats(files)[1])}.",
     f"  - **core pack** (1 MiB or less, a start or recommended list, or a list models type from memory; the pack that ships): {len(core)} lists, {mb(stats(core)[1])}.",
     f"  - **extended pack** (over 1 MiB, not a start, recommended or remembered list): {len(ext)} lists, {mb(stats(ext)[1])}.",
     f"- **{len(img)} lists already in the Kali image**, catalogued by path ({sum(1 for e in img if e.get('required'))} required: named by a prompt or skill today); {len(CAT['ignored'])} image files ignored (not wordlists for these categories).",
     f"- **{len(pend)} lists pending permission** (sources with no licence, kept locally only): {mb(stats(pend)[1])}.",
     f"- {sum(kept_by_src.values())} lists kept out of {len(SEL['entries'])} candidates from {len([s for s in kept_by_src if kept_by_src[s]])} sources; {len(BR['dropped'])} dropped (reasons below).",
     f"- {len(yaml.safe_load(open(os.path.join(LIB, 'tech-local.yaml')))['technologies'])} technology ids outside Tradecraft's vocab, in `library/tech-local.yaml` (O6).",
     "", "## Per category\n",
     "| Category | Library lists | core | extended | Library size | Image lists | Pending | Start list |", "|---|---|---|---|---|---|---|---|"]
for c in CATS:
    fl = [e for e in files if e["category"] == c]
    st = next((e["id"] for e in files + img if e["category"] == c and e.get("start")), "-")
    r.append(f"| `{c}` | {len(fl)} | {sum(1 for e in fl if e['pack'] == 'core')} | {sum(1 for e in fl if e['pack'] == 'extended')} | "
             f"{mb(stats(fl)[1])} | {sum(1 for e in img if e['category'] == c)} | {sum(1 for e in pend if e['category'] == c)} | `{st}` |")
r += ["", f"Lists that also serve `web/vhosts` (subdomain lists of 20,000 lines or fewer, via `also:`): {sum(1 for e in files + img if 'web/vhosts' in e.get('also', []))}.\n",
      "## Per source\n", "| Source | Licence | Lists | Size |", "|---|---|---|---|"]
for s, n in kept_by_src.most_common():
    r.append(f"| {s} | {SEL['sources'][s]['licence']} | {n} | {mb(bytes_by_src[s])} |")
r += ["", "## Dropped candidates\n", "| Reason | Count |", "|---|---|"]
r += [f"| {k} | {v} |" for k, v in drop_reasons.most_common()]
r += ["", "Duplicates of image files were dropped in favour of the image's own path (for example fuzzdb's copies of Metasploit lists). "
      "Exact duplicates keep the preferred source (SecLists first, originals before copies). Near duplicates are pairs in the same "
      "category with the same technologies, within 15% in size and an estimated Jaccard similarity of 0.9 or more.\n",
      "## Cleaning review (counts only)\n",
      "Removed lines went to `research/removed/<source>/` for review; they never leave `_local/`. The filter is category-aware: domains are "
      "removed from web and DNS lists only (a password list keeps `hotmail.com` as a password), emails from free-mail providers always, "
      "other emails except documented vendor defaults, public IPs (not version numbers).\n",
      "| Source | Real-world lines removed |", "|---|---|"]
r += [f"| {s} | {n} |" for s, n in sorted(real_removed.items(), key=lambda x: -x[1]) if n]
r += ["", "## Too big for the repository (later remote option)\n",
      f"Assetnote (over 5 MiB): {', '.join(sorted(an_big))}.\n"]
for k in sorted(big):
    r.append(f"- **{k}**: " + ", ".join(sorted(big[k])[:40]) + (" …" if len(big[k]) > 40 else ""))
r += ["", "## Findings for the plan\n",
      "1. **Metasploit's `*_userpass.txt` files are space-separated** (`root root`), but the brute-force skill tells the agent to use them "
      "with `hydra -C`, which needs `login:pass` (`agentic/prompts/brute_force_credential_guess_prompts.py:144`, `:231`, `:353-376`). The "
      "catalog marks them `format: pairs-space` and `derive_colon: true`: the build step should derive colon versions, and the hydra guidance "
      "should point to them.",
      "2. **Assetnote's technologies lists are lists of websites**, not paths: real-world targets, excluded.",
      "3. **SecLists carries copies of trickest's lists** (CMS/trickest-cms-wordlist, trickest-robots-disallowed-wordlists): taken from trickest.",
      "4. **nuclei's helper lists live in the templates volume** (`origin` notes it): catalogued, never required.",
      "5. **arjun and clairvoyance live under a Python-versioned path** (`/opt/venv/lib/python3.14/...` today): catalogued with `package_resolve`.",
      "6. **`/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt` is a symlink** to `/usr/share/wordlists/rockyou.txt`: recorded as an alias.",
      "", "## Decisions for the gate\n",
      f"- **O1**: {kept_by_src['krazeplanet']} krazeplanet lists and {len(pend) - kept_by_src['krazeplanet']} more from {len(set(r['source'] for r in pend)) - 1} other unlicensed sources wait in `library-pending/`.",
      f"- **O4**: the full library is {mb(stats(files)[1])}. Proposed: commit the core pack ({mb(stats(core)[1])}); keep the extended pack "
      f"({mb(stats(ext)[1])}) for the later remote or volume option, or commit it too.",
      "- **O6**: accept `library/tech-local.yaml` as the wordlist-local technology list.",
      "- **O9**: JWT and Flask/Superset secret lists are catalogued as `creds/passwords` with a `jwt`/technology tag.",
      ""]
open(os.path.join(RES, "REPORT.md"), "w").write("\n".join(r) + "\n")

# --------------------------------------------------------------------------- library/README.md

readme = f"""# Wordlist library (integration-ready)

Built {TODAY} by `tooling/scripts/wordlists/`. This folder mirrors what PLAN.md section 7.1 puts under
`mcp/kali-sandbox/wordlists/`:

```
library/
  catalog.yaml        the source of truth: files (committed lists), image (lists already in Kali), ignored
  tech-local.yaml     technology ids outside Tradecraft's vocab (plan O6)
  LICENSES/           one licence text per source (and per sub-licence: SVNDigger, Domino-Hunter, DirBuster)
  files/<source>/...  the cleaned lists, at their upstream relative paths
```

- {len(files)} lists, {mb(stats(files)[1])}: core pack {len(core)} lists ({mb(stats(core)[1])}), extended pack {len(ext)} lists ({mb(stats(ext)[1])}).
- Every file: LF, no BOM, deduplicated (first occurrence kept), category-aware cleaning, real-world data removed, sha256 in the catalog.
- No payload list.

Lists whose source has no licence are in `../library-pending/` (same layout, `licence_status: pending-permission`):
never copy them into the repository until permission is granted.

Regenerate: see docs/readmes/README.WORDLISTS.md (network needed only for the clone and download steps):

```bash
./clone_all.sh repos.txt ../raw/git ../logs/clone.log
export GIT_NO_LAZY_FETCH=1   # the clones are partial: never fetch a missing blob
python3 -I fetch_assetnote.py ../raw/git/assetnote__wordlists ../raw/files/assetnote
python3 -I inventory.py ../raw/git ../profiles/inventory_git.json
python3 -I select_lists.py .. <repo>/agentic/tradecraft/vocab.json
python3 -I build_library.py ../.. <repo>/agentic/tradecraft/vocab.json <repo>
python3 -I write_catalog.py ../.. <repo>/agentic/tradecraft/vocab.json <repo>
python3 -I report.py ../..
```

The image inventory (`../research/inventory-image.json`) is taken from a throwaway container:
`docker run --rm -i --network none --entrypoint python3 redamon-kali-sandbox:latest - < inventory_image.py > ../inventory-image.json`.
"""
open(os.path.join(RES, "library-README.md"), "w").write(readme)
print("wrote SOURCES.md, REPORT.md, library/README.md")
