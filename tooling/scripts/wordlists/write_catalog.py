"""Write the catalogs, licences, image entries and reports from profiles/build_result.json.

Usage: python3 -I write_catalog.py --work-dir <dir> --pending-out <dir> [--library-out mcp/kali-sandbox/wordlists]

Only the core pack ships: files of the other packs are removed from --library-out after the
catalog is written, and stay listed there with their pack.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wl_paths  # noqa: E402
from wl_common import CATEGORIES, load_vocab, tech_aliases, tech_from_tokens  # noqa: E402

_A = wl_paths.parse("Write catalog.yaml, NOTICE.md, LICENSES/, tech-local.yaml and tech-aliases.json.")
RES, LIB, PEND, VOCAB_PATH, REPO = _A.work_dir, _A.library_out, _A.pending_out, _A.vocab, _A.repo
SHIPPED_PACKS = {"core"}
SECLISTS_DIRBUSTER_PREFIX = "DirBuster-2007_"
BR = json.load(open(os.path.join(RES, "profiles", "build_result.json")))
SEL = json.load(open(os.path.join(RES, "profiles", "selection.json")))
IMG = json.load(open(os.path.join(RES, "inventory-image.json")))
VOCAB = load_vocab(VOCAB_PATH)
VOCAB_IDS = set(VOCAB.values())
SOURCES = SEL["sources"]
GIT = os.path.join(RES, "raw", "git")
TODAY = datetime.date.today().isoformat()
# Dates are carried over from the previous catalog when nothing they describe changed, so a rerun
# on the same inputs rewrites no file.
_PREV_PATH = os.path.join(LIB, "catalog.yaml")
PREV = yaml.safe_load(open(_PREV_PATH)) if os.path.exists(_PREV_PATH) else {}
PREV_FILES = {e["id"]: e for e in PREV.get("files", [])}
PREV_IMAGE = {e["id"]: e for e in PREV.get("image", [])}
CORE_MAX_BYTES = 1024 * 1024  # A list is core when it is 1 MiB or less, or a start or recommended list
# Larger lists a model types from memory ship too, so the path it remembers works. The lab's agent
# runs reached for the DirBuster medium list by its SecLists path again and again; not recommended,
# since a 220,000-line list must not lead a search.
REMEMBERED = {"sl-dirbuster-2007-directory-list-2-3-medium"}


# The clones are partial (blobs over 5 MiB were never fetched): a missing blob must fail, not be
# fetched from GitHub, so rebuilding needs no network.
NO_FETCH = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}


def git_show(repo, path):
    return subprocess.run(["git", "-C", os.path.join(GIT, repo), "show", f"HEAD:{path}"], capture_output=True, check=True,
                          env=NO_FETCH).stdout


def human(s):
    return re.sub(r"\s+", " ", re.sub(r"[-_]+", " ", s)).strip()


def slug(s):
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", s.lower())).strip("-")

# --------------------------------------------------------------------------- licences

os.makedirs(os.path.join(LIB, "LICENSES"), exist_ok=True)
for f in os.listdir(os.path.join(LIB, "LICENSES")):
    os.remove(os.path.join(LIB, "LICENSES", f))
alive = BR["alive"]
used_sources = sorted({r["source"] for r in alive if r["status"] == "redistributable"})
licence_files: dict[str, str] = {}
for s in used_sources:
    meta = SOURCES[s]
    dest = os.path.join(LIB, "LICENSES", f"{s}.txt")
    if meta["licence_file"]:
        body = git_show(meta["repo"], meta["licence_file"])
    elif s == "dirsearch":
        gpl2 = git_show("xmendez__wfuzz", "LICENSE")
        body = (b"dirsearch - Copyright (C) Mauro Soria (maurosoria@gmail.com)\n"
                b"License: GNU General Public License, version 2 (stated in the project's README.md; the\n"
                b"repository carries no licence file). Full text of the GPL-2.0 follows.\n\n" + gpl2)
    else:
        continue
    header = (f"Source: {meta['homepage']}\nCommit: {meta['commit']}\nLicence: {meta['licence']}\n"
              f"Files: files/{s}/ (copies; NOTICE.md and catalog.yaml say which were modified, how and when)\n"
              + "-" * 72 + "\n").encode()
    open(dest, "wb").write(header + body)
    licence_files[s] = f"LICENSES/{s}.txt"
EXTRA_LICENCES = {
    "seclists-svndigger": ("danielmiessler__SecLists", "Discovery/Web-Content/File-Extensions-Universal-SVNDigger-Project/Licence", "GPL-3.0"),
    "seclists-domino-hunter": ("danielmiessler__SecLists", "Discovery/Web-Content/Domino-Hunter/LICENCE", "GPL-2.0"),
}
for name, (repo, path, spdx) in EXTRA_LICENCES.items():
    open(os.path.join(LIB, "LICENSES", f"{name}.txt"), "wb").write(
        f"Source: SecLists {path.rsplit('/', 1)[0]}\nLicence: {spdx}\n".encode() + b"-" * 72 + b"\n" + git_show(repo, path))
open(os.path.join(LIB, "LICENSES", "seclists-dirbuster.txt"), "w").write(
    "Source: SecLists Discovery/Web-Content/DirBuster-2007_* (DirBuster project)\n"
    "Licence: CC-BY-SA-3.0\n" + "-" * 72 + "\n"
    "Copyright 2007 James Fisher\n\n"
    "This work is licensed under the Creative Commons Attribution-Share Alike 3.0 License. To view a copy of\n"
    "this license, visit http://creativecommons.org/licenses/by-sa/3.0/ or send a letter to Creative Commons,\n"
    "171 Second Street, Suite 300, San Francisco, California, 94105, USA.\n\n"
    "The copies in files/seclists/Discovery/Web-Content/DirBuster-2007_* were modified by RedAmon: the\n"
    "original comment header and other lines were removed (NOTICE.md, and each entry's cleaning and modified\n"
    "fields in catalog.yaml, say which and when). This file carries the work's notice. Adaptations are shared\n"
    "under the same licence.\n")


def licence_file_for(r):
    if r.get("licence_file"):
        if "SVNDigger" in r["licence_file"]:
            return "LICENSES/seclists-svndigger.txt"
        if "Domino-Hunter" in r["licence_file"]:
            return "LICENSES/seclists-domino-hunter.txt"
    if r.get("licence") == "CC-BY-SA-3.0":
        return "LICENSES/seclists-dirbuster.txt"
    return licence_files.get(r["source"])


# --------------------------------------------------------------------------- descriptions

_HERE = os.path.dirname(os.path.abspath(__file__))
DESC_OVERRIDES = yaml.safe_load(open(os.path.join(_HERE, "descriptions.yaml"), encoding="utf-8"))["lists"]

# Technology tags the selection rules cannot read from a file name: without one, `wordlists
# tech=git` falls back to unrelated lists.
TECH_ADD = {
    "bf-workflows": ["github"],
    "bf-git-config": ["git"], "ds-vcs": ["git"], "sl-versioning-metafiles": ["git"],
    "bf-csproj": ["aspnet"], "sl-csproj": ["aspnet"], "sl-resx": ["aspnet"], "sl-sln": ["aspnet"],
    "bf-htaccess": ["apache"], "sl-htaccess": ["apache"],
    "sl-php3": ["php"], "sl-php5": ["php"], "sl-phpt": ["php"],
    "sl-mdf": ["mssql"], "sl-mdb": ["ms-access"], "img-nuclei-templates-mdb-paths": ["ms-access"],
    "bf-npmrc": ["nodejs"],
    "sl-ntlm-directories": ["iis", "exchange"], "sl-activedirectory-small": ["active_directory", "exchange"],
    "img-metasploit-lync-subdomains": ["lync"],
    "img-metasploit-mirai-user": ["iot"], "img-metasploit-mirai-pass": ["iot"],
    "img-metasploit-mirai-user-pass": ["iot"], "sl-mirai-botnet": ["iot"],
    "img-metasploit-multi-vendor-cctv-dvr-users": ["ip-camera"], "img-metasploit-multi-vendor-cctv-dvr-pass": ["ip-camera"],
    "img-metasploit-superset-secret-keys": ["superset"],
    "img-metasploit-cms400net-default-userpass": ["cms400net"],
    "sl-medical-devices": ["medical-devices"], "sl-cryptominers": ["cryptominer"],
}


# Tags read from a file name that name the tool, not the target: heralding is a honeypot written in
# Python, its captures say nothing about Python targets.
TECH_DROP = {"sl-python-heralding-sep2019": ["python"]}


def tags_of(list_id: str, tech) -> list[str]:
    drop = set(TECH_DROP.get(list_id, []))
    return [t for t in dict.fromkeys([*(tech or []), *TECH_ADD.get(list_id, [])]) if t not in drop]


# Classes of hashcat's hybrid append/prepend rules, by the letters of the file name.
RULE_CLASSES = {"l": "lowercase letter", "u": "uppercase letter", "d": "digit", "s": "special character"}
MASK_TIMES = {60: "1 minute", 1800: "30 minutes", 3600: "1 hour", 43200: "12 hours", 86400: "1 day",
              864000: "10 days", 2592000: "30 days"}
# SVNDigger's per-extension files; its other files group names by a word they contain.
SVNDIGGER_EXT = {"asp", "aspx", "ascx", "c", "cfm", "conf", "config", "cpp", "cs", "csproj", "css", "htaccess", "html",
                 "inc", "ini", "jar", "java", "js", "jsp", "log", "mdb", "mdf", "pdb", "php", "php3", "php5", "phpt", "pl",
                 "properties", "py", "rb", "resx", "sh", "sln", "sql", "swf", "tpl", "vb", "wsdl", "xml"}


def family_description(list_id: str) -> str | None:
    """Descriptions of the families whose members differ only by a parameter in their name."""
    m = re.fullmatch(r"img-hashcat-(append|prepend)-([a-z]+?)(-passthrough)?", list_id)
    if m:
        cls = m.group(2)
        what = {"hl": "lowercase hex digit", "hu": "uppercase hex digit"}.get(cls)
        if not what:
            names = [RULE_CLASSES[c] for c in cls if c in RULE_CLASSES]
            what = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " or " + names[-1]
        keep = ", and also try the word unchanged" if m.group(3) else ""
        return f"Hybrid rules: {m.group(1)} one {what} to each word{keep} (hashcat)"
    m = re.fullmatch(r"img-hashcat-toggles(\d)", list_id)
    if m:
        n = int(m.group(1))
        return f"Case toggles: flip the case of up to {n} character{'s' if n > 1 else ''} among the first 15 (hashcat)"
    m = re.fullmatch(r"img-hashcat-rockyou-(\d)-(\d+)", list_id)
    if m and int(m.group(2)) in MASK_TIMES:
        return (f"Masks from rockyou (PACK) sized for about {MASK_TIMES[int(m.group(2))]} of cracking, "
                f"level {m.group(1)} of 7 (hashcat)")
    return None
LANG = {"arabic": "Arabic", "cantonese": "Cantonese", "chinese": "Chinese", "crotian": "Croatian", "danish": "Danish",
        "dutch": "Dutch", "estonian": "Estonian", "finnish": "Finnish", "french": "French", "german": "German", "greek": "Greek",
        "hebrew": "Hebrew", "hindi": "Hindi", "hungarian": "Hungarian", "icelandic": "Icelandic", "indonesian": "Indonesian",
        "italian": "Italian", "japanese": "Japanese", "latvian": "Latvian", "lithuanian": "Lithuanian", "malay": "Malay",
        "mandarin": "Mandarin", "norwegian": "Norwegian", "polish": "Polish", "portugese": "Portuguese", "russian": "Russian",
        "slovak": "Slovak", "spanish": "Spanish", "swedish": "Swedish", "thai": "Thai", "turkish": "Turkish", "ukranian": "Ukrainian"}
VOCAB_NAMES = {t["id"]: t["name"] for t in json.load(open(VOCAB_PATH))["technologies"]}


def num(s):
    return f"{int(s):,}"


def describe(r):
    rid, src = r["id"], r["source"]
    if rid in DESC_OVERRIDES:
        return DESC_OVERRIDES[rid]
    base = os.path.basename(r["rel"])
    st = re.sub(r"\.(txt|lst|rule|hcmask)$", "", base)
    m = re.search(r"raft-(small|medium|large)-(directories|files|words|extensions)(-lowercase)?", st)
    if m:
        return f"Raft {m.group(1)} {m.group(2)}{', lowercase' if m.group(3) else ''}: names seen on real web servers ({'SecLists' if src == 'seclists' else src})"
    m = re.search(r"DirBuster-2007_directory-list(-lowercase)?-2\.3-(small|medium)", st)
    if m:
        return f"DirBuster 2007 directory list, {m.group(2)}{', lowercase' if m.group(1) else ''} (SecLists)"
    m = re.search(r"^subdomains(-uk)?-(\d+)$", st)
    if m and src == "dnscan":
        return f"Top {num(m.group(2))} subdomain labels{' (UK)' if m.group(1) else ''} in about 86,000 zone files (dnscan)"
    m = re.search(r"subdomains-top1million-(\d+)$", st)
    if m:
        return f"Top {num(m.group(1))} subdomain labels from the Alexa top 1M (SecLists)"
    m = re.search(r"bitquark-subdomains-top(\d+)", st)
    if m:
        return f"Top {num(m.group(1))} subdomain labels (bitquark, SecLists)"
    m = re.search(r"deepmagic\.com-prefixes-top(\d+)", st)
    if m:
        return f"Top {num(m.group(1))} host-name prefixes (deepmagic, SecLists)"
    m = re.search(r"xato-net-10-million-passwords-(\d+)$", st)
    if m:
        return f"Top {num(m.group(1))} passwords of the xato 10M dump (SecLists)"
    m = re.search(r"^Pwdb_top-(\d+)$", st)
    if m:
        return f"Top {num(m.group(1))} passwords of the Pwdb compilation (SecLists)"
    m = re.search(r"darkweb2017_top-(\d+)", st)
    if m:
        return f"Top {num(m.group(1))} passwords of the 2017 dark-web dump (SecLists)"
    m = re.search(r"probable-v2_top-(\d+)", st)
    if m:
        return f"Top {num(m.group(1))} real passwords by probability (Probable-Wordlists, via SecLists)"
    m = re.search(r"^rockyou-(\d+)$", st)
    if m:
        return f"rockyou passwords, SecLists slice {m.group(1)}"
    m = re.search(r"^([A-Za-z]+)_Pwdb_common-password-list-top-(\d+)", st)
    if m and m.group(1).lower() in LANG:
        return f"Top {m.group(2)} {LANG[m.group(1).lower()]} passwords (Pwdb, via SecLists)"
    m = re.search(r"^([A-Za-z]+)[-_]common-pas+word-list(?:-top-(\d+))?", st)
    if m and m.group(1).lower() in LANG:
        return f"{'Top ' + num(m.group(2)) + ' ' if m.group(2) else ''}{LANG[m.group(1).lower()]} common passwords (SecLists)"
    m = re.search(r"^([a-z0-9]+)-betterdefaultpasslist$", st)
    if m:
        svc = VOCAB_NAMES.get(m.group(1), m.group(1).upper() if len(m.group(1)) <= 4 else m.group(1).title())
        return f"{svc} default logins, user:pass (betterdefaultpasslist, via SecLists)"
    m = re.search(r"sam-gh-(directories|files)-(lowercase|mixedcase)-top(\d+)", st)
    if m:
        return f"Top {num(m.group(3))} {m.group(1)[:-1] if m.group(1) == 'files' else 'directory'} names from GitHub repositories, {m.group(2)} (samlists)"
    m = re.search(r"sam-cc-parameters-(lowercase|mixedcase)-all", st)
    if m:
        return f"HTTP parameter names from Common Crawl, {m.group(1)} (samlists)"
    if src == "trickest" and "/technologies/" in "/" + r["rel"]:
        t = st.replace("-all-levels", "")
        name = VOCAB_NAMES.get(r["tech"][0], None) if r["tech"] else None
        name = name or t.replace("-", " ").title()
        lvl = "every directory level" if st.endswith("-all-levels") else "base paths"
        return f"{name} paths from its source code, {lvl} (trickest)"
    d = r["description"]
    m = re.fullmatch(r"SVNDigger: (.+) names found in public repositories \(SecLists\)", d or "")
    if m:
        word = m.group(1)
        return (f".{word} file names from public source repositories (SVNDigger, SecLists)" if word in SVNDIGGER_EXT
                else f"File names containing \"{word}\" from public source repositories (SVNDigger, SecLists)")
    return d[:1].upper() + d[1:] if d else d


def unique_descriptions(rs):
    out = {r["id"]: describe(r) for r in rs}
    groups = defaultdict(list)
    for r in rs:
        groups[out[r["id"]]].append(r)
    for d, g in groups.items():
        if len(g) > 1:
            names = [os.path.basename(r["rel"]) for r in g]
            use_rel = len(set(names)) < len(names)
            for r in g:
                tag = r["rel"] if use_rel else os.path.basename(r["rel"])
                out[r["id"]] = f"{d.rstrip(')')}{', ' if d.endswith(')') else ' ('}{tag})"
    return out

# --------------------------------------------------------------------------- entries

def upstream(r):
    meta = SOURCES[r["source"]]
    commit = meta["commit"]
    owner_repo = meta["repo"].replace("__", "/") if meta["repo"] else None
    if r.get("transform") == "changeme-yaml":
        return {"repo": f"https://github.com/{owner_repo}", "commit": commit, "merged_from": f"{len(r['paths'])} YAML credential files under creds/"}
    if r.get("paths"):
        folder = os.path.dirname(r["paths"][0])
        return {"repo": f"https://github.com/{owner_repo}", "commit": commit, "merged_from": f"{len(r['paths'])} files under {folder}/"}
    if r.get("local") and r["source"] == "assetnote":
        name = os.path.basename(r["local"])
        grp = r["url"].split("/")[1]
        return {"url": f"https://wordlists-cdn.assetnote.io/data/{grp}/{name}", "sha256": r["upstream_sha256"]}
    if r.get("local") and r["source"] == "krazeplanet":
        return {"url": r["url"], "sha256": r["upstream_sha256"]}
    if r.get("path") and owner_repo:
        return {"repo": f"https://github.com/{owner_repo}", "commit": commit, "path": r["path"], "sha256": r["upstream_sha256"]}
    return {}


def pack(r):
    if r.get("start") or r.get("recommended") or r["id"] in REMEMBERED:
        return "core"
    return "core" if r["bytes"] <= CORE_MAX_BYTES else "extended"


def is_modified(r) -> bool:
    return r.get("upstream_sha256") is None or r["sha256"] != r["upstream_sha256"]


SKIPFISH = "Skipfish dictionary, Copyright 2010 Michal Zalewski, Apache-2.0 (upstream of this list)"


def entry_yaml(r, base_dir):
    e = {"id": r["id"], "category": r["category"]}
    if r.get("also"):
        e["also"] = r["also"]
    e["tech"] = tags_of(r["id"], r["tech"])
    e["description"] = DESCRIPTIONS.get(r["id"], r["description"])
    e["source"] = r["source"]
    e["licence"] = r["licence"]
    lf = licence_file_for(r)
    if lf and r["status"] == "redistributable":
        e["licence_file"] = lf
    e["file"] = f"files/{r['source']}/{r['rel']}"
    e["sha256"] = r["sha256"]
    e["upstream"] = upstream(r)
    e["cleaning"] = r["ops"]
    if r["removed"]:
        e["cleaning_removed"] = r["removed"]
    if is_modified(r):
        prev = PREV_FILES.get(r["id"], {})
        e["modified"] = prev.get("modified", TODAY) if prev.get("sha256") == r["sha256"] else TODAY
    if "skipfish" in r.get("tags", []):
        e["attribution"] = SKIPFISH
    p = r["profile"]
    e.update({"lines": p["lines"], "bytes": r["bytes"], "format": p["format"], "tier": p["tier"], "pack": pack(r)})
    if "permutations" in r.get("tags", []):
        e["use"] = "permutation"  # words for permutation tools (altdns, dnsgen): never a brute-force list
    if "source-tree" in r.get("tags", []):
        e["source_tree"] = True
    if p["warnings"]:
        e["warnings"] = p["warnings"]
    if r.get("recommended"):
        e["recommended"] = True
    if r["id"] in REMEMBERED:
        e["remembered"] = True
    if r.get("start"):
        e["start"] = True
    if r.get("required"):
        e["required"] = True
    if r.get("replaces_download"):
        # The image ships this copy and links the download path to it; required because prompts
        # and skills name that path.
        e["replaces_download"] = r["replaces_download"]
        e["aliases"] = [r["replaces_download"]]
        e["required"] = True
    if r["status"] != "redistributable":
        e["licence_status"] = "pending-permission"
    return e

# --------------------------------------------------------------------------- image entries

def prompt_paths() -> set[str]:
    """Wordlist paths and Metasploit list names the prompts, skills and tool descriptions name today."""
    found = set()
    roots = [os.path.join(REPO, "agentic", "prompts"), os.path.join(REPO, "agentic", "skills"),
             os.path.join(REPO, "agentic", "community-skills"), os.path.join(REPO, "mcp", "servers")]
    for root in roots:
        for dp, _, fns in os.walk(root):
            for fn in fns:
                if not fn.endswith((".py", ".md")):
                    continue
                t = open(os.path.join(dp, fn), encoding="utf-8", errors="replace").read()
                found |= set(re.findall(r"/usr/share/[A-Za-z0-9_./-]+\.(?:txt|lst|rule)", t))
                if fn == "brute_force_credential_guess_prompts.py":
                    for n in re.findall(r"`([A-Za-z0-9_.-]+\.(?:txt|lst))`", t):
                        found.add("/usr/share/metasploit-framework/data/wordlists/" + n)
    return found


PROMPT_PATHS = prompt_paths()
MSF = "/usr/share/metasploit-framework/data/wordlists/"
MSF_IGNORE = re.compile(r"av-update|av_hips|can_flood|malicious_urls|named_pipes|rpc_names|telerik|vxworks|oracle_default_hashes|"
                        r"sensitive_files|dangerzone|tftp\.txt|sid\.txt|wp-exploitable", re.I)
# Default-login files in another layout: the build derives a user:pass copy of each.
# The value is derive_colon's rule: the CSV columns of user and password, or the pair separator.
MSF_DEFAULT_LOGINS = {
    "oracle_default_passwords.csv": ("csv:2:3", ["oracle"], "Oracle default accounts (Metasploit CSV: product, priority, user, password, hash, note)"),
    "hci_oracle_passwords.csv": ("csv:2:3", ["oracle"], "Oracle default accounts of HCI products (Metasploit CSV)"),
    "sap_default.txt": ("space", ["sap"], "SAP default logins (Metasploit, space-separated pairs)"),
}
IMAGE_RULES = [
    # (regex on path, category, tech, description, extra)
    (r"^/usr/share/seclists/Discovery/Web-Content/(common|big|raft-medium-directories)\.txt$", "web/dirs", [], None, {"download": True}),
    (r"^/usr/share/seclists/Passwords/Common-Credentials/10k-most-common\.txt$", "creds/passwords", [], None, {"download": True}),
    (r"^/usr/share/seclists/Usernames/xato-net-10-million-usernames\.txt$", "creds/users", [], "8.3 million usernames ranked by frequency (SecLists xato)", {"download": True}),
    (r"^/usr/share/wordlists/rockyou\.txt$", "creds/passwords", [], "rockyou: 14.3 million leaked passwords ranked by frequency", {}),
    (r"^/usr/share/dnsrecon/dnsrecon/data/subdomains-top1mil(-5000|-20000)?\.txt$", "dns/subdomains", [], None, {}),
    (r"^/usr/share/dnsrecon/dnsrecon/data/namelist\.txt$", "dns/subdomains", [], "Common host names (dnsrecon)", {}),
    (r"^/usr/share/sqlmap/data/txt/common-params\.txt$", "web/params", [], "Common parameter names (sqlmap)", {}),
    (r"^/usr/share/sqlmap/data/txt/(wordlist|smalldict)\.txt$", "creds/passwords", [], None, {}),
    (r"^/usr/share/john/password\.lst$", "creds/passwords", ["john"], "John the Ripper's default password list", {}),
    (r"^/usr/share/john/(john|korelogic)\.conf$", "cracking/rules", ["john"], None, {"note": "john rule sets: use --rules=<section name>"}),
    (r"^/usr/share/hashcat/rules/.+\.rule$", "cracking/rules", ["hashcat"], None, {}),
    # The john package's rules folder holds hashcat-syntax rule files (OneRuleToRuleThemAll and
    # Still, dive, d3ad0ne, T0XlC...) and hashcat's masks folder its .hcmask files.
    (r"^/usr/share/john/rules/.+\.rule$", "cracking/rules", ["hashcat", "john"], None, {}),
    (r"^/usr/share/hashcat/masks/.+\.hcmask$", "cracking/rules", ["hashcat"], None, {"mask": True}),
    (r"^/usr/share/nmap/nselib/data/oracle-default-accounts\.lst$", "creds/combos", ["oracle"],
     "Oracle default accounts (nmap, user/password pairs)", {"derive": "slash"}),
    (r"^/usr/share/nmap/nselib/data/rtsp-urls\.txt$", "web/dirs", ["rtsp", "ip-camera"], "RTSP stream paths of video surveillance equipment (nmap)", {}),
    (r"^/opt/jwt_tool/jwks-common\.txt$", "web/dirs", ["jwt"], "JWKS and OpenID key-set paths (jwt_tool)", {}),
    (r"^/root/nuclei-templates/helpers/wordlists/shiro_encrypted_keys\.txt$", "creds/passwords", ["shiro"],
     "Known Apache Shiro rememberMe encryption keys (nuclei helpers)", {"volume": True}),
    (r"^/usr/share/commix/src/txt/default_passwords\.txt$", "creds/passwords", [], "Default passwords for HTTP authentication (commix)", {}),
    (r"^/usr/share/commix/src/txt/default_usernames\.txt$", "creds/users", [], "Default usernames for HTTP authentication (commix)", {}),
    (r"^/usr/share/commix/src/txt/shocker-cgi_list\.txt$", "web/dirs", ["cgi"], "CGI paths for Shellshock testing (commix)", {}),
    (r"^/opt/jwt_tool/jwt-common\.txt$", "creds/passwords", ["jwt"], "Common JWT HMAC secrets (jwt_tool)", {}),
    (r"^/root/nuclei-templates/helpers/wordlists/(adminer-paths|mdb-paths|wordpress-plugins|wordpress-themes|prestashop-modules|grafana-plugins)\.txt$", "web/dirs", None, None, {"volume": True}),
    (r"^/root/nuclei-templates/helpers/wordlists/(ssh|mysql|wp)-passwords\.txt$", "creds/passwords", None, None, {"volume": True}),
    (r"^/root/nuclei-templates/helpers/wordlists/(ssh-users|mysql-users|wp-users|user-list)\.txt$", "creds/users", None, None, {"volume": True}),
    (r"^/root/nuclei-templates/helpers/wordlists/params\.txt$", "web/params", [], "Parameter names (nuclei helpers)", {"volume": True}),
    (r"^/root/nuclei-templates/helpers/wordlists/headers\.txt$", "web/params", [], "Header names (nuclei helpers)", {"volume": True}),
    (r"/arjun/db/(small|medium|large)\.txt$", "web/params", [], None, {"resolve": "python:arjun/db/"}),
    (r"/clairvoyance/wordlist\.txt$", "web/params", ["graphql"], "GraphQL field names (clairvoyance)", {"resolve": "python:clairvoyance/"}),
    (r"^/usr/share/nmap/nselib/data/passwords\.lst$", "creds/passwords", [], "nmap's default password list (unpwdb)", {}),
    (r"^/usr/share/nmap/nselib/data/usernames\.lst$", "creds/users", [], "nmap's default username list (unpwdb)", {}),
    (r"^/usr/share/nmap/nselib/data/vhosts-(default|full)\.lst$", "web/vhosts", [], None, {}),
    (r"^/usr/share/nmap/nselib/data/http-folders\.txt$", "web/dirs", [], "Common web folders (nmap http-enum)", {}),
    (r"^/usr/share/nmap/nselib/data/http-web-files-extensions\.lst$", "web/files", [], "Web file extensions (nmap)", {}),
    (r"^/usr/share/nmap/nselib/data/snmpcommunities\.lst$", "creds/passwords", ["snmp"], "SNMP community strings (nmap)", {}),
    (r"^/usr/share/nmap/nselib/data/(wp-plugins|wp-themes|drupal-modules|drupal-themes)\.lst$", "web/dirs", None, None, {}),
]


def classify_image(path: str):
    if path.startswith(MSF):
        n = path[len(MSF):]
        if MSF_IGNORE.search(n):
            return None
        stem = n.rsplit(".", 1)[0]
        t = tech_from_tokens(re.split(r"[^a-z0-9]+", stem.lower()) + [stem.lower()], VOCAB)
        if n in MSF_DEFAULT_LOGINS:
            rule, tech, desc = MSF_DEFAULT_LOGINS[n]
            return "creds/combos", tech, desc, {"derive": rule}
        if stem == "rservices_from_users":
            return "creds/users", [], "Usernames for rlogin and rsh checks (Metasploit)", {}
        if n.endswith(".csv"):
            return None
        if "userpass" in stem or "user_pass" in stem:
            return "creds/combos", t, f"Metasploit default logins: {human(stem)} (space-separated pairs)", {"pairs": "space"}
        if stem in ("wp-plugins", "wp-themes", "joomla", "sap_icm_paths", "grafana_plugins", "http_owa_common"):
            return "web/dirs", t or tech_from_tokens([stem.split("_")[0].split("-")[0]], VOCAB), f"Metasploit list: {human(stem)}", {}
        if stem == "lync_subdomains":
            return "dns/subdomains", [], "Lync / Skype for Business subdomain labels (Metasploit)", {}
        if stem == "namelist":  # enum_dns's host-name list (0, 01, www...), not passwords
            return "dns/subdomains", [], "Common host names (Metasploit)", {}
        if re.search(r"users?$|_user_|_users_|usernames", stem):
            return "creds/users", t, f"Metasploit list: {human(stem)}", {}
        if re.search(r"pass|password|burnett|common_roots|keyboard|secret_keys|namelist", stem) or stem == "password":
            return "creds/passwords", t, f"Metasploit list: {human(stem)}", {}
        return None
    for rx, cat, tech, desc, extra in IMAGE_RULES:
        if re.search(rx, path):
            stem = os.path.basename(path).rsplit(".", 1)[0]
            t = tech if tech is not None else tech_from_tokens(re.split(r"[^a-z0-9]+", stem.lower()) + [stem.lower()], VOCAB)
            return cat, t, desc or f"{human(stem)} ({path.split('/')[3]})", extra
    return None


def image_source(path):
    for key, name in (("/metasploit-framework/", "metasploit"), ("/seclists/", "seclists-download"), ("/usr/share/wordlists/", "kali-wordlists"),
                      ("/dnsrecon/", "dnsrecon"), ("/sqlmap/", "sqlmap"), ("/usr/share/john/", "john"), ("/hashcat/", "hashcat"),
                      ("/commix/", "commix"), ("/jwt_tool/", "jwt_tool"), ("/nuclei-templates/", "nuclei-templates"),
                      ("/arjun/", "arjun"), ("/clairvoyance/", "clairvoyance"), ("/nmap/", "nmap")):
        if key in path:
            return name
    return "image"


REPLACED_DOWNLOADS = {r["replaces_download"] for r in alive if r.get("replaces_download")}
image_entries, ignored = [], []
img_used = Counter()
by_norm_entry: dict[str, dict] = {}
for f in sorted(IMG["files"], key=lambda f: (not f["path"].startswith("/usr/share/hashcat/"), f["path"])):
    p = f["path"]
    if p in REPLACED_DOWNLOADS:
        continue  # A link to the library copy, catalogued as that entry's alias
    c = classify_image(p)
    if not c:
        ignored.append({"path": p, "reason": "not a wordlist for these categories (or a payload-like file target)"})
        continue
    cat, tech, desc, extra = c
    twin = by_norm_entry.get(f["norm_sha256"]) if f["norm_sha256"] else None
    if twin is not None and twin["category"] == cat and not extra.get("volume"):
        twin.setdefault("aliases", []).append(p)  # the same list shipped twice (john's and hashcat's best64)
        continue
    src = image_source(p)
    leaf = slug(os.path.basename(p).rsplit(".", 1)[0])
    iid = f"img-{src}-{leaf}"
    img_used[iid] += 1
    if img_used[iid] > 1:
        iid = f"{iid}-{img_used[iid]}"
    e = {"id": iid, "category": cat}
    if cat == "dns/subdomains" and f["lines"] and f["lines"] <= 20000:
        e["also"] = ["web/vhosts"]
    e.update({"tech": tags_of(iid, tech), "description": DESC_OVERRIDES.get(iid) or family_description(iid) or desc,
              "source": src})
    if extra.get("resolve"):
        e["package_resolve"] = extra["resolve"] + os.path.basename(p)
        e["resolved_today"] = p
    else:
        e["package_path"] = p
    e["lines"] = f["lines"]
    if extra.get("pairs"):
        e["format"] = "pairs-space"
        e["warnings"] = ["space-separated pairs: for Metasploit USERPASS_FILE; hydra -C needs the colon version the build derives"]
        e["derive_colon"] = True
    if extra.get("derive"):
        e["format"] = {"space": "pairs-space", "slash": "pairs-slash"}.get(extra["derive"], "csv")
        e["warnings"] = [{"space": "space-separated pairs: for Metasploit USERPASS_FILE; hydra -C needs the colon version the build derives",
                          "slash": "user/password pairs: hydra -C needs the colon version the build derives"}.get(
                              extra["derive"], "CSV: hydra -C needs the colon version the build derives")]
        e["derive_colon"] = True if extra["derive"] == "space" else extra["derive"]
    if extra.get("mask"):
        e["format"] = "mask"
    if extra.get("note"):
        e["note"] = extra["note"]
    if extra.get("download"):
        e["origin"] = "Dockerfile download (pinned SecLists commit); a library copy can replace it"
    if extra.get("volume"):
        e["origin"] = "nuclei templates volume, mounted at run time: never required"
    if (p in PROMPT_PATHS or PREV_IMAGE.get(iid, {}).get("required")) and not extra.get("volume"):
        # Once required, always required: a later prompt edit must not drop the build's check.
        e["required"] = True
        e["required_reason"] = "named by a prompt, skill or tool description today"
    image_entries.append(e)
    if f["norm_sha256"]:
        by_norm_entry.setdefault(f["norm_sha256"], e)
SYMLINK_ALIASES = {"/usr/share/wordlists/rockyou.txt": ["/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt"]}
for e in image_entries:
    for alias in SYMLINK_ALIASES.get(e.get("package_path"), []):
        e["aliases"] = [alias]
        if alias in PROMPT_PATHS:
            e["required"] = True
            e["required_reason"] = "named by a prompt, skill or tool description today"
# cracking/rules has a curated order, best66 then OneRule then dive: size means nothing for rules
#. rockyou is the offline start of creds/passwords, beside the library's online one.
CURATED = {"/usr/share/hashcat/rules/best66.rule": 1, "/usr/share/john/rules/OneRuleToRuleThemAll.rule": 2,
           "/usr/share/hashcat/rules/dive.rule": 3}
for e in image_entries:
    pp = e.get("package_path")
    if pp == "/usr/share/hashcat/rules/best66.rule":
        e["start"] = True; e["recommended"] = True; e["required"] = True
    if pp in CURATED:
        e["curated_rank"] = CURATED[pp]
        e["recommended"] = True
    if pp == "/usr/share/wordlists/rockyou.txt":
        e["offline_start"] = True; e["recommended"] = True
for e in image_entries:
    if e.get("aliases"):
        e["aliases"] = sorted(set(e["aliases"]))

# --------------------------------------------------------------------------- write catalogs

def ordered(es):
    return sorted(es, key=lambda e: (CATEGORIES.index(e["category"]), e["id"]))


GENERATOR = "tooling/scripts/wordlists (select_lists.py, build_library.py, write_catalog.py)"
DESCRIPTIONS = unique_descriptions(alive)
lib_entries = ordered([entry_yaml(r, LIB) for r in alive if r["status"] == "redistributable"])
for e in lib_entries:  # the image's best66 is the rules start: small and fast; OneRule stays recommended
    if e["category"] == "cracking/rules" and e.get("start"):
        e.pop("start", None); e.pop("required", None)
pend_entries = ordered([entry_yaml(r, PEND) for r in alive if r["status"] != "redistributable"])

# links: paths a model remembers from its training (SecLists' own layout, hashcat's rules folder),
# linked to the list the image ships, so a guessed path works. Unlike aliases they are never shown
# as a start's path: a sandbox on an older image has no such link.
_taken = ({e.get("package_path") for e in image_entries}
          | {a for e in image_entries + lib_entries for a in e.get("aliases", [])})
for e in lib_entries:
    up = (e.get("upstream") or {}).get("path")
    if e["source"] != "seclists" or not up or e["pack"] not in SHIPPED_PACKS:
        continue
    if {"pairs-to-colon", "pass-user-to-colon"} & set(e.get("cleaning", [])):
        continue  # rewritten as user:pass: no longer the file that path names
    names = [up]
    # SecLists added this prefix to the DirBuster lists; models still type the old name.
    head, base = os.path.split(up)
    if base.startswith(SECLISTS_DIRBUSTER_PREFIX):
        names.append(os.path.join(head, base[len(SECLISTS_DIRBUSTER_PREFIX):]))
    links = [lk for lk in ("/usr/share/seclists/" + n for n in names) if lk not in _taken]
    if links:
        e["links"] = links
        _taken.update(links)
_hashcat_rules = {os.path.basename(f["path"]) for f in IMG["files"] if f["path"].startswith("/usr/share/hashcat/rules/")}
for e in image_entries:
    pp = e.get("package_path") or ""
    # john's package carries hashcat-syntax rule files hashcat's own folder lacks (best64, OneRule...).
    if pp.startswith("/usr/share/john/rules/") and os.path.basename(pp) not in _hashcat_rules:
        e["links"] = ["/usr/share/hashcat/rules/" + os.path.basename(pp)]
local_tech =sorted({t for e in lib_entries + pend_entries + image_entries for t in e["tech"] if t not in VOCAB_IDS})

header = {
    "schema_version": 1,
    "generated": TODAY,
    "generator": GENERATOR,
    "categories": list(CATEGORIES),
    "notes": [
        "files: committed, cleaned copies under files/<source>/; each has its sha256 and its upstream reference.",
        "image: lists already in the Kali image (package_path, or package_resolve for paths that move with Python).",
        "pack: core = 1 MiB or less, or a start, recommended or remembered list; extended = the rest (only core ships, O4).",
        "tech ids come from agentic/tradecraft/vocab.json, plus the wordlist-local ids of tech-local.yaml.",
        "No payload list is ever catalogued.",
    ],
}
sources_yaml = {s: {k: SOURCES[s][k] for k in ("homepage", "licence", "commit") if SOURCES[s].get(k)} | (
    {"licence_file": licence_files[s]} if s in licence_files else {}) for s in used_sources}
for s_, meta in sources_yaml.items():
    if s_ in ("fuzzdb",):
        meta["note"] = "BSD-3-Clause and CC-BY-3.0 together (its _copyright.txt); the Skipfish dictionaries in it are Apache-2.0"
catalog = {**header, "sources": sources_yaml, "files": lib_entries, "image": ordered(image_entries),
           "ignored": sorted(ignored, key=lambda x: x["path"])}
_strip = lambda c: {k: v for k, v in c.items() if k != "generated"}
if PREV and _strip(PREV) == _strip(json.loads(json.dumps(catalog))):
    catalog["generated"] = PREV.get("generated", TODAY)
with open(os.path.join(LIB, "catalog.yaml"), "w") as fh:
    fh.write("# Wordlist catalog: the source of truth for /opt/wordlists (see PLAN.md, section 6).\n")
    fh.write("# Generated; edit the selection rules and rerun the tools rather than this file.\n")
    yaml.safe_dump(catalog, fh, sort_keys=False, allow_unicode=True, width=140)
pend_sources = sorted({r["source"] for r in alive if r["status"] != "redistributable"})
with open(os.path.join(PEND, "catalog.yaml"), "w") as fh:
    fh.write("# Lists whose source has NO licence: kept locally, never committed until the author grants permission.\n")
    yaml.safe_dump({**header, "licence_status": "pending-permission",
                    "sources": {s: {k: SOURCES[s][k] for k in ("homepage", "commit") if SOURCES[s].get(k)} for s in pend_sources},
                    "files": pend_entries}, fh, sort_keys=False, allow_unicode=True, width=140)
tech_counts = Counter(t for e in lib_entries + pend_entries + image_entries for t in e["tech"])

# --------------------------------------------------------------------------- tech-aliases.json
# The Kali build context is mcp/, so neither the build nor the runtime library can read Tradecraft's
# vocab.json: tech-aliases.json carries it (wl_common.tech_aliases; a test runs it as a --check).

all_tech = {t for e in lib_entries + image_entries for t in e["tech"]}
with open(os.path.join(LIB, "tech-aliases.json"), "w") as fh:
    json.dump(tech_aliases(VOCAB_PATH, all_tech), fh, indent=1, ensure_ascii=False, sort_keys=False)
    fh.write("\n")

# --------------------------------------------------------------------------- NOTICE.md
# GPL-2.0 §2(a), GPL-3.0 §5(a) and CC-BY-SA ask a modified copy to say so, with a date.

MOD_TEXT = {
    "lf": "line endings normalized to LF, byte-order mark removed",
    "transcode-cp1252": "lines in cp1252/Latin-1 re-encoded as UTF-8",
    "trim": "surrounding whitespace trimmed",
    "comments": "comment lines removed",
    "comment-header": "a prose comment header in the first lines removed",
    "payload-and-junk": "payload, control-character and junk lines removed",
    "robots-anchors": "robots.txt wildcard lines removed and $ anchors stripped",
    "dedupe": "duplicate lines removed (first occurrence kept)",
    "real-data": "lines naming real-world hosts, addresses or e-mail addresses removed",
    "pairs-to-colon": "space-separated user/password pairs rewritten as user:pass",
    "pass-user-to-colon": "password,username lines rewritten as user:pass",
}


def notice_md(entries: list[dict]) -> str:
    out = ["# Bundled wordlists: notice of origin and modification", "",
           "The files under `files/` are third-party wordlists, **not** covered by RedAmon's MIT licence. Each",
           "keeps its own licence, whose text is in `LICENSES/` (the `licence_file` of its entry in",
           "`catalog.yaml`). RedAmon redistributes them as separate files, unchanged in purpose.", "",
           "A file whose `sha256` differs from its `upstream.sha256` was **modified by RedAmon**. Its catalog",
           "entry records how (`cleaning`, `cleaning_removed`) and when (`modified`). The changes are limited",
           "to removing lines and normalizing format; no line was added, except where a list was built",
           "from structured upstream data (a CSV or YAML credential database converted to `user:pass`, or",
           "a per-technology split of such a list).", ""]
    by_src: dict[str, list[dict]] = defaultdict(list)
    for e in entries:
        by_src[e["source"]].append(e)
    for src in sorted(by_src):
        es = by_src[src]
        meta = SOURCES[src]
        mod = [e for e in es if e.get("modified")]
        out += [f"## {src}", "", f"- Upstream: {meta['homepage']}" + (f" (commit `{meta['commit']}`)" if meta.get("commit") else ""),
                f"- Licence: {meta['licence']}" + (f" (`{licence_files[src]}`)" if src in licence_files else ""),
                f"- Files: {len(es)}; byte-identical to upstream: {len(es) - len(mod)}; modified: {len(mod)}"]
        sub = sorted({e["licence"] for e in es if e["licence"] != meta["licence"]})
        if sub:
            out.append(f"- Sub-licences inside this source: {', '.join(sub)} (texts in `LICENSES/`)")
        if src == "fuzzdb":
            out.append("- fuzzdb is BSD-3-Clause and CC-BY-3.0 together; its Skipfish dictionaries are Apache-2.0, "
                       "Copyright 2010 Michal Zalewski (all three texts are in `LICENSES/fuzzdb.txt`).")
        sk = [e["id"] for e in es if e.get("attribution")]
        if sk:
            out.append(f"- Skipfish-derived lists ({', '.join(sk)}): upstream Skipfish dictionary, "
                       "Copyright 2010 Michal Zalewski, licensed under the Apache License 2.0.")
        if mod:
            dates = sorted({e["modified"] for e in mod})
            ops = sorted({o for e in mod for o in e.get("cleaning", []) if o in MOD_TEXT})
            out.append(f"- Modified by RedAmon on {', '.join(dates)}: " + "; ".join(MOD_TEXT[o] for o in ops)
                       + (". Some lists were built from structured upstream data (merged or converted to user:pass)"
                          if any(e.get("upstream", {}).get("merged_from") or any(c.startswith("split:") for c in e.get("cleaning", [])) for e in mod)
                          else "") + ".")
            out.append("- Modified files: " + ", ".join(f"`{e['id']}`" for e in sorted(mod, key=lambda e: e["id"])))
        out.append("")
    return "\n".join(out)


with open(os.path.join(LIB, "NOTICE.md"), "w") as fh:
    fh.write(notice_md(lib_entries))
with open(os.path.join(LIB, "tech-local.yaml"), "w") as fh:
    fh.write("# Wordlist-local technology ids: products agentic/tradecraft/vocab.json does not have.\n")
    yaml.safe_dump({"technologies": [{"id": t, "lists": tech_counts[t]} for t in local_tech]}, fh, sort_keys=False)

json.dump({"lib": len(lib_entries), "pending": len(pend_entries), "image": len(image_entries), "ignored": len(ignored),
           "local_tech": local_tech, "prompt_paths": sorted(PROMPT_PATHS)},
          open(os.path.join(RES, "profiles", "catalog_summary.json"), "w"), indent=1)
print(f"library {len(lib_entries)}  pending {len(pend_entries)}  image {len(image_entries)}  ignored {len(ignored)}  local tech {len(local_tech)}")
print("required image entries:", sum(1 for e in image_entries if e.get("required")))
known = {e.get("package_path") for e in image_entries} | {a for e in image_entries + lib_entries for a in e.get("aliases", [])}
print("prompt paths not in the catalog:", sorted(p for p in PROMPT_PATHS if p not in known))

# --------------------------------------------------------------------------- ship the core pack only

pruned = 0
for e in lib_entries:
    if e["pack"] not in SHIPPED_PACKS:
        path = os.path.join(LIB, e["file"])
        if os.path.exists(path):
            os.remove(path)
            pruned += 1
for dp, _, _ in sorted(os.walk(os.path.join(LIB, "files")), key=lambda x: -len(x[0])):
    if not os.listdir(dp):
        os.rmdir(dp)
print(f"pruned {pruned} files of packs not shipped ({', '.join(sorted(SHIPPED_PACKS))} ships)")
