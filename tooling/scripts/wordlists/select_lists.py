"""Selection rules: which file of which source becomes which catalog entry.

Writes profiles/selection.json: one entry per candidate list, with its origin, category, technologies,
licence and the transform to apply. No payload list is ever selected.

Usage: python3 -I select_lists.py --work-dir <dir> [--vocab agentic/tradecraft/vocab.json]
"""
from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wl_paths  # noqa: E402
from wl_common import load_vocab, tech_from_tokens  # noqa: E402

# Set by main(); module-level so the rules can run on a synthetic inventory in a test.
RESEARCH = ""
VOCAB: dict[str, str] = {}
INV: dict = {}
GIT = ""

SOURCES = {
    # id: (repo dir or None, SPDX, licence file in repo, homepage, status)
    "seclists": ("danielmiessler__SecLists", "MIT", "LICENSE", "https://github.com/danielmiessler/SecLists", "redistributable"),
    "assetnote": ("assetnote__wordlists", "Apache-2.0", "LICENSE", "https://wordlists.assetnote.io", "redistributable"),
    "commonspeak2": ("assetnote__commonspeak2-wordlists", "Apache-2.0", "LICENSE", "https://github.com/assetnote/commonspeak2-wordlists", "redistributable"),
    "n0kovo": ("n0kovo__n0kovo_subdomains", "GPL-3.0", "LICENSE", "https://github.com/n0kovo/n0kovo_subdomains", "redistributable"),
    "trickest": ("trickest__wordlists", "MIT", "LICENSE", "https://github.com/trickest/wordlists", "redistributable"),
    # _copyright.txt grants BSD and CC-BY-3.0 together; its Skipfish dictionaries are Apache-2.0.
    "fuzzdb": ("fuzzdb-project__fuzzdb", "BSD-3-Clause AND CC-BY-3.0", "_copyright.txt", "https://github.com/fuzzdb-project/fuzzdb", "redistributable"),
    "wfuzz": ("xmendez__wfuzz", "GPL-2.0", "LICENSE", "https://github.com/xmendez/wfuzz", "redistributable"),
    "paramminer": ("PortSwigger__param-miner", "Apache-2.0", "LICENSE", "https://github.com/PortSwigger/param-miner", "redistributable"),
    "samlists": ("the-xentropy__samlists", "MIT", "LICENSE", "https://github.com/the-xentropy/samlists", "redistributable"),
    "jeanphorn": ("jeanphorn__wordlist", "MIT", "LICENSE", "https://github.com/jeanphorn/wordlist", "redistributable"),
    "bflists": ("random-robbie__bruteforce-lists", "Apache-2.0", "LICENSE", "https://github.com/random-robbie/bruteforce-lists", "redistributable"),
    "probable": ("berzerk0__Probable-Wordlists", "CC-BY-SA-4.0", "License.txt", "https://github.com/berzerk0/Probable-Wordlists", "redistributable"),
    "defaultcreds": ("ihebski__DefaultCreds-cheat-sheet", "MIT", "LICENSE", "https://github.com/ihebski/DefaultCreds-cheat-sheet", "redistributable"),
    "manypasswords": ("many-passwords__many-passwords", "GPL-2.0", "LICENSE", "https://github.com/many-passwords/many-passwords", "redistributable"),
    "vhostscan": ("codingo__VHostScan", "GPL-3.0", "LICENSE", "https://github.com/codingo/VHostScan", "redistributable"),
    "altdns": ("infosec-au__altdns", "Apache-2.0", "LICENSE", "https://github.com/infosec-au/altdns", "redistributable"),
    "fuzztxt": ("Bo0oM__fuzz.txt", "WTFPL", "LICENSE.txt", "https://github.com/Bo0oM/fuzz.txt", "redistributable"),
    "apiwordlist": ("chrislockard__api_wordlist", "MIT", "LICENSE.md", "https://github.com/chrislockard/api_wordlist", "redistributable"),
    "dirsearch": ("maurosoria__dirsearch", "GPL-2.0", None, "https://github.com/maurosoria/dirsearch", "redistributable"),
    "notsosecure": ("NotSoSecure__password_cracking_rules", "MIT", "LICENSE", "https://github.com/NotSoSecure/password_cracking_rules", "redistributable"),
    "nsarules": ("NSAKEY__nsa-rules", "Fair", "LICENSE.md", "https://github.com/NSAKEY/nsa-rules", "redistributable"),
    "pantagrule": ("rarecoil__pantagrule", "MIT", "LICENSE", "https://github.com/rarecoil/pantagrule", "redistributable"),
    "optimised": ("stealthsploit__Optimised-hashcat-Rule", "MIT", "LICENSE", "https://github.com/stealthsploit/Optimised-hashcat-Rule", "redistributable"),
    "jwtsecrets": ("wallarm__jwt-secrets", "MIT", "LICENSE", "https://github.com/wallarm/jwt-secrets", "redistributable"),
    "graphqlwl": ("Escape-Technologies__graphql-wordlist", "AGPL-3.0", "LICENSE", "https://github.com/Escape-Technologies/graphql-wordlist", "redistributable"),
    "graphqlwl2": ("codingo__graphql-wordlist", "AGPL-3.0", "LICENSE", "https://github.com/codingo/graphql-wordlist", "redistributable"),
    "dnscan": ("rbsec__dnscan", "GPL-3.0", "LICENSE", "https://github.com/rbsec/dnscan", "redistributable"),
    "subbrute": ("TheRook__subbrute", "GPL-3.0", "LICENSE", "https://github.com/TheRook/subbrute", "redistributable"),
    "routersploit": ("threat9__routersploit", "BSD-3-Clause", "LICENSE", "https://github.com/threat9/routersploit", "redistributable"),
    "changeme": ("ztgrace__changeme", "GPL-3.0", "COPYING", "https://github.com/ztgrace/changeme", "redistributable"),
    "nettacker": ("OWASP__Nettacker", "Apache-2.0", "LICENSE", "https://github.com/OWASP/Nettacker", "redistributable"),
    "usernameanarchy": ("urbanadventurer__username-anarchy", "MIT", "LICENSE", "https://github.com/urbanadventurer/username-anarchy", "redistributable"),
    "dnsgen": ("AlephNullSK__dnsgen", "MIT", "LICENSE", "https://github.com/AlephNullSK/dnsgen", "redistributable"),
    "goaltdns": ("subfinder__goaltdns", "MIT", "LICENSE", "https://github.com/subfinder/goaltdns", "redistributable"),
    "dmut": ("bp0lr__dmut", "MIT", "LICENSE", "https://github.com/bp0lr/dmut", "redistributable"),
    "kaonashi": ("kaonashi-passwords__Kaonashi", "GPL-3.0", "LICENSE.txt", "https://github.com/kaonashi-passwords/Kaonashi", "redistributable"),
    # No licence: kept local, catalogued separately, never committed without permission.
    "kerbenum": ("attackdebris__kerberos_enum_userlists", "NOASSERTION", None, "https://github.com/attackdebris/kerberos_enum_userlists", "pending-permission"),
    "clem9669": ("clem9669__hashcat-rule", "NOASSERTION", None, "https://github.com/clem9669/hashcat-rule", "pending-permission"),
    "unicorn": ("Unic0rn28__hashcat-rules", "NOASSERTION", None, "https://github.com/Unic0rn28/hashcat-rules", "pending-permission"),
    "coffinxp": ("coffinxp__swagger", "NOASSERTION", None, "https://github.com/coffinxp/swagger", "pending-permission"),
    "apidocs": ("z5jt__API-documentation-Wordlist", "NOASSERTION", None, "https://github.com/z5jt/API-documentation-Wordlist", "pending-permission"),
    "dirbusterng": ("digination__dirbuster-ng", "NOASSERTION", None, "https://github.com/digination/dirbuster-ng", "pending-permission"),
    "wpplugins": ("randomrobbiebf__wordpress-plugin-list", "NOASSERTION", None, "https://github.com/randomrobbiebf/wordpress-plugin-list", "pending-permission"),
    "bhgraphql": ("dolevf__Black-Hat-GraphQL", "NOASSERTION", None, "https://github.com/dolevf/Black-Hat-GraphQL", "pending-permission"),
    "krazeplanet": (None, "NOASSERTION", None, "https://wordlists.krazeplanet.com", "pending-permission"),
    "leakypaths": ("ayoubfathi__leaky-paths", "NOASSERTION", None, "https://github.com/ayoubfathi/leaky-paths", "pending-permission"),
    "slu": ("insidetrust__statistically-likely-usernames", "NOASSERTION", None, "https://github.com/insidetrust/statistically-likely-usernames", "pending-permission"),
    "onelistforall": ("six2dez__OneListForAll", "NOASSERTION", None, "https://github.com/six2dez/OneListForAll", "pending-permission"),
    "robotsdisallowed": ("danielmiessler__RobotsDisallowed", "NOASSERTION", None, "https://github.com/danielmiessler/RobotsDisallowed", "pending-permission"),
    "hob0rules": ("praetorian-inc__Hob0Rules", "NOASSERTION", None, "https://github.com/praetorian-inc/Hob0Rules", "pending-permission"),
    "onerulestill": ("stealthsploit__OneRuleToRuleThemStill", "NOASSERTION", None, "https://github.com/stealthsploit/OneRuleToRuleThemStill", "pending-permission"),
}

# Where the same list exists in several sources, the earlier source wins the dedupe.
SOURCE_PREFERENCE = ["seclists", "trickest", "assetnote", "commonspeak2", "fuzzdb", "samlists", "paramminer",
                     "n0kovo", "probable", "defaultcreds", "manypasswords", "notsosecure", "optimised", "nsarules",
                     "pantagrule", "apiwordlist", "fuzztxt", "dirsearch", "wfuzz", "vhostscan", "altdns", "bflists",
                     "jeanphorn", "jwtsecrets", "graphqlwl", "graphqlwl2", "routersploit", "changeme", "nettacker",
                     "dnscan", "subbrute", "usernameanarchy", "dnsgen", "goaltdns", "dmut", "kaonashi", "krazeplanet", "onelistforall", "leakypaths", "robotsdisallowed", "slu", "hob0rules",
                     "onerulestill", "bhgraphql", "kerbenum", "clem9669", "unicorn", "coffinxp", "apidocs",
                     "dirbusterng", "wpplugins"]

TEXT_EXT = (".txt", ".lst", ".rule", ".hcmask", ".fuzz", "")
entries: list[dict] = []


def files(repo: str):
    for f in INV[repo]["files"]:
        if f["size"] is None or f["size"] == 0:
            continue
        yield f["path"], f["size"]


def stem(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    for suf in (".fuzz.txt", ".fuzzdb.txt", ".txt", ".lst", ".rule", ".hcmask", ".gz"):
        if name.lower().endswith(suf):
            name = name[: -len(suf)]
    return name


def tokens(s: str) -> list[str]:
    s = s.lower()
    parts = re.split(r"[^a-z0-9.+]+", s)
    out = [s] + parts
    # joined bigrams such as "apache-tomcat", "oracle-weblogic"
    for a, b in zip(parts, parts[1:]):
        out.append(f"{a}-{b}")
    return out


def tech_for(*names: str) -> list[str]:
    toks: list[str] = []
    for n in names:
        toks += tokens(n)
    return tech_from_tokens(toks, VOCAB)


def human(s: str) -> str:
    s = re.sub(r"[-_]+", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def add(source: str, category: str, path: str | None = None, *, url: str | None = None, local: str | None = None,
        tech: list[str] | None = None, desc: str = "", transform: str = "none", paths: list[str] | None = None,
        vendor_defaults: bool = False, licence: str | None = None, licence_file: str | None = None,
        out_name: str | None = None, also: list[str] | None = None, tags: list[str] | None = None):
    src = SOURCES[source]
    entries.append({
        "source": source, "category": category, "repo": src[0], "path": path, "paths": paths, "url": url,
        "local": local, "tech": tech or [], "description": desc, "transform": transform,
        "vendor_defaults": vendor_defaults, "licence": licence or src[1],
        "licence_file": licence_file, "status": src[4], "out_name": out_name, "also": also or [],
        "tags": tags or [],
    })

# ----------------------------------------------------------------------------- SecLists

def seclists():
    repo = SOURCES["seclists"][0]
    routers_users, routers_pass = [], []
    WEB_SKIP = re.compile(r"(LinuxFileList|default-web-root-directory|Public-Source-Repo-Issues|README|"
                          r"web-all-content-types|reverse-proxy-inconsistencies|oauth-oidc-scopes|tftp\.fuzz|"
                          r"SOAP-functions|JavaScript-Miners|/URLs/|/dutch/|trickest-robots-disallowed|"
                          r"trickest-cms-wordlist|Domino-Hunter/(LICENCE|dh\.pl)|SVNDigger-Project/(Licence|ReadMe)|"
                          r"Service-Specific/rstp|"
                          # an upload-filter bypass list (null-byte, CR/LF and double-dot variants), not discovery
                          r"web-extensions-big)", re.I)
    # Passwords from the breach of one named service are never selected. Kept: the
    # rockyou frequency slices (Kali already ships rockyou itself) and Twitter's own blocklist.
    LEAKED_KEEP = re.compile(r"Leaked-Databases/(rockyou-\d+|twitter-banned)\.txt$")
    WEB_FILES = re.compile(r"(files|extension|Backups|dotfile|Passwords\.fuzz|versioning_metafiles|Proxy-Auto|"
                           r"rssfeed|dsstore|WEB-INF|web-mutations|AdobeXML|Backdoors|Common-PHP-Filenames|"
                           r"SVNDigger-Project/(cat|all-extensionless|all\.txt))", re.I)
    for p, size in files(repo):
        low = p.lower()
        ext = os.path.splitext(low)[1]
        if ext not in TEXT_EXT and not p.startswith("Discovery/Web-Content/BurpSuite-ParamMiner/"):
            if not (p.endswith("sitecore") or p.endswith("modx-revolution-plugins")):
                continue
        name = stem(p)
        if p.startswith("Discovery/DNS/"):
            if name in ("tlds",):
                continue
            add("seclists", "dns/subdomains", p, desc=f"Subdomain labels: {human(name)} (SecLists)", tags=["also-vhosts-if-small"])
        elif p.startswith("Discovery/SNMP/"):
            add("seclists", "creds/passwords", p, tech=["snmp"], desc=f"SNMP community strings: {human(name)} (SecLists)")
        elif p.startswith("Discovery/Web-Content/"):
            if WEB_SKIP.search(p):
                continue
            rel = p[len("Discovery/Web-Content/"):]
            folder = rel.split("/")[0] if "/" in rel else ""
            lic = lic_file = None
            if "SVNDigger-Project" in p:
                lic, lic_file = "GPL-3.0", "Discovery/Web-Content/File-Extensions-Universal-SVNDigger-Project/Licence"
            elif "Domino-Hunter" in p:
                lic, lic_file = "GPL-2.0", "Discovery/Web-Content/Domino-Hunter/LICENCE"
            elif "DirBuster-2007" in p:
                lic = "CC-BY-SA-3.0"
            if folder == "BurpSuite-ParamMiner":
                add("seclists", "web/params", p, desc=f"HTTP header names, {human(name)} (Param Miner via SecLists)", tags=["headers"])
            elif name in ("burp-parameter-names", "url-params_from-top-55-most-popular-apps"):
                add("seclists", "web/params", p, desc=f"HTTP parameter names: {human(name)} (SecLists)")
            elif folder == "api":
                add("seclists", "web/dirs", p, tech=["api"] + tech_for(name), desc=f"API routes and objects: {human(name)} (SecLists)")
            elif folder in ("CMS", "Web-Servers", "Service-Specific", "Programming-Language-Specific", "LEGACY-SERVICES", "Domino-Hunter"):
                t = tech_for(name, *rel.split("/")[1:-1]) or (["cgi"] if folder == "LEGACY-SERVICES" else [])
                if folder == "Domino-Hunter":
                    t = ["lotus-domino"]
                cat = "web/files" if WEB_FILES.search(rel) else "web/dirs"
                add("seclists", cat, p, tech=t, desc=f"{human(name)} paths ({human(folder)}, SecLists)", licence=lic, licence_file=lic_file)
            elif "SVNDigger-Project" in p:
                sub = stem(p)
                t = tech_for(sub)
                cat = "web/dirs" if sub in ("all-dirs",) else "web/files"
                add("seclists", cat, p, tech=t, desc=f"SVNDigger: {human(sub)} names found in public repositories (SecLists)", licence=lic, licence_file=lic_file)
            else:
                cat = "web/files" if WEB_FILES.search(rel) else "web/dirs"
                add("seclists", cat, p, tech=tech_for(name), desc=f"{human(name)} (SecLists Web-Content)", licence=lic)
        elif p.startswith("Passwords/"):
            if re.search(r"PHP-Hashes|SCRABBLE|withcount|four-digit-pin|Wikipedia|-raw\.txt|passwords-dup|base64encoded", p):
                continue
            if ext not in (".txt", ".lst", "", ".csv"):
                continue
            rel = p[len("Passwords/"):]
            if rel.startswith("Leaked-Databases/") and not LEAKED_KEEP.search(p):
                continue
            if rel.startswith("Default-Credentials/"):
                sub = rel[len("Default-Credentials/"):]
                if sub.startswith("Routers/"):
                    if sub.endswith("_default-users.txt"):
                        routers_users.append(p)
                    elif sub.endswith("_default-passwords.txt"):
                        routers_pass.append(p)
                    else:
                        add("seclists", "creds/combos", p, tech=["routers"], desc="Router default logins, all vendors (SecLists)", vendor_defaults=True)
                    continue
                if sub.endswith(".csv"):
                    add("seclists", "creds/combos", p, tech=tech_for(name), transform="csv-combos",
                        desc=f"Default logins: {human(name)} (SecLists, user:pass)", vendor_defaults=True, out_name=name + ".txt")
                    continue
                cat = "creds/users" if "userlist" in low else "creds/passwords" if "passwordlist" in low else "creds/combos"
                add("seclists", cat, p, tech=tech_for(name.replace("-betterdefaultpasslist", ""), name), vendor_defaults=True,
                    desc=f"Default credentials: {human(name)} (SecLists)", tags=["auto-combos"])
                continue
            t = tech_for(name)
            if "SSH" in p:
                t = list(dict.fromkeys(t + ["ssh"]))
            if "WiFi-WPA" in p:
                t = list(dict.fromkeys(t + ["wifi"]))
            # Two files of this folder hold logins, not passwords: Mirai's "user pass" lines and the
            # heralding honeypot's "password,username" lines. build_library rewrites both as user:pass.
            pair_tag = {"mirai-botnet": ["space-pairs"], "python-heralding-sep2019": ["pass-user-csv"]}.get(name.lower(), [])
            add("seclists", "creds/passwords", p, tech=t, desc=f"Passwords: {human(name)} (SecLists {human(rel.split('/')[0]) if '/' in rel else 'Passwords'})", tags=["auto-combos", *pair_tag])
        elif p.startswith("Usernames/"):
            if "CommonAdminBase64" in p or ext not in (".txt", ".lst"):
                continue
            add("seclists", "creds/users", p, tech=tech_for(name), desc=f"Usernames: {human(name)} (SecLists)")
        elif p.startswith("Fuzzing/"):
            # SecLists' two Bo0oM copies are older versions of fuzz.txt: only the original ships.
            if re.search(r"Fuzzing/(extensions-|file-extensions)", p):
                add("seclists", "web/files", p, desc=f"File extensions: {human(name)} (SecLists)",
                    tags=["skipfish"] if "skipfish" in low else None)
    add("seclists", "creds/users", paths=routers_users, transform="merge", tech=["routers"], vendor_defaults=True,
        out_name="Passwords/Default-Credentials/routers-default-users.txt", desc=f"Router default usernames, {len(routers_users)} vendors merged (SecLists)")
    add("seclists", "creds/passwords", paths=routers_pass, transform="merge", tech=["routers"], vendor_defaults=True,
        out_name="Passwords/Default-Credentials/routers-default-passwords.txt", desc=f"Router default passwords, {len(routers_pass)} vendors merged (SecLists)")

# ----------------------------------------------------------------------------- Assetnote

def assetnote():
    base = os.path.join(RESEARCH, "raw", "files", "assetnote")
    ext_map = {"php": ["php"], "aspx_asp_cfm_svc_ashx_asmx": ["aspnet", "coldfusion"], "cgi_pl": ["cgi", "perl"],
               "jsp_jspa_do_action": ["java", "struts"], "asp_lowercase": ["aspnet"], "aspx_lowercase": ["aspnet"],
               "cfm": ["coldfusion"], "do": ["struts"], "jsp": ["java"], "pl": ["perl"]}
    for group in ("automated", "manual", "technologies"):
        d = os.path.join(base, group)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            key = re.sub(r"^httparchive_|_\d{4}_\d{2}_\d{2}\.txt$|\.txt$", "", fn)
            local = os.path.join(d, fn)
            if group == "technologies":
                continue  # these list the sites running a technology, not its paths: real-world targets
                add("assetnote", "web/dirs", url=f"assetnote/{group}/{fn}", local=local, tech=tech_for(key, key.replace("_", "-")),
                    desc=f"Paths seen on real {human(key)} sites (Assetnote, HTTP Archive Feb 2026)", out_name=f"technologies/{key}.txt")
            elif key == "parameters_top_1m":
                add("assetnote", "web/params", url=f"assetnote/{group}/{fn}", local=local,
                    desc="HTTP parameter names from the top 1M sites (Assetnote, HTTP Archive Feb 2026)", out_name="automated/parameters_top_1m.txt")
            else:
                add("assetnote", "web/files", url=f"assetnote/{group}/{fn}", local=local, tech=ext_map.get(key, []),
                    desc=f"{human(key)} file names {'seen on real sites (Assetnote, HTTP Archive Feb 2026)' if group == 'automated' else '(Assetnote manual list)'}",
                    out_name=f"{group}/{key}.txt")


def simple_git(source: str, rules):
    repo = SOURCES[source][0]
    for p, size in files(repo):
        r = rules(p)
        if r:
            cat, t, desc, extra = r
            add(source, cat, p, tech=t, desc=desc, **extra)

# ----------------------------------------------------------------------------- the others

def r_commonspeak2(p):
    if p == "routes/rails-1k-sample-august-2018.txt":
        return "web/dirs", ["rails"], "Rails routes sample from public code (Commonspeak2)", {}
    if p == "wordswithext/aspx.txt":
        return "web/files", ["aspnet"], ".aspx file names from public datasets (Commonspeak2)", {}


def r_n0kovo(p):
    if p.endswith(".txt"):
        return "dns/subdomains", [], f"Subdomain labels harvested from TLS certificates: {human(stem(p))} (n0kovo)", {}


def r_trickest(p):
    if p.startswith("technologies/") and p.endswith(".txt"):
        n = stem(p)
        base = n.replace("-all-levels", "")
        lvl = "every directory level" if n.endswith("-all-levels") else "base paths"
        return "web/dirs", tech_for(base), f"{human(base)} paths from its source code, {lvl} (trickest)", {"tags": ["source-code"]}
    if p.startswith("robots/") and p.endswith(".txt"):
        return "web/dirs", [], f"robots.txt disallowed paths, {human(stem(p))} (trickest)", {"tags": ["robots"]}
    if p == "inventory/parameters.txt":
        return "web/params", [], "HTTP parameter names seen on bug bounty programs (trickest)", {}


def r_fuzzdb(p):
    if not p.endswith(".txt"):
        return None
    n = stem(p)
    if p.startswith("discovery/dns/") and n in ("alexaTop1mAXFRcommonSubdomains", "dnsmapCommonSubdomains"):
        return "dns/subdomains", [], f"Subdomain labels: {human(n)} (fuzzdb)", {"tags": ["also-vhosts-if-small"]}
    if p.startswith("discovery/predictable-filepaths/"):
        rel = p[len("discovery/predictable-filepaths/"):]
        if rel.startswith(("password-file-locations", "filename-dirname-bruteforce/raft-")) or "readme" in rel.lower():
            return None
        folder = rel.split("/")[0] if "/" in rel else ""
        if folder == "filename-dirname-bruteforce":
            cat = "web/files" if re.search(r"Ext|3Char", n) else "web/dirs"
            return cat, [], f"{human(n)} (fuzzdb brute-force list)", {"tags": ["skipfish"]} if "skipfish" in n.lower() else {}
        if folder in ("backdoors", "php") or n in ("UnixDotfiles", "Randomfiles", "proxy-conf"):
            return "web/files", tech_for(n, folder), f"{human(n)} file names (fuzzdb)", {}
        if folder == "login-file-locations":
            return "web/dirs", tech_for(n), f"Login page locations: {human(n)} (fuzzdb)", {}
        t = tech_for(n, folder) or (["cgi"] if folder == "cgi" else [])
        return "web/dirs", t, f"{human(n)} paths ({human(folder) or 'general'}, fuzzdb)", {}
    if p.startswith("wordlists-user-passwd/"):
        rel = p[len("wordlists-user-passwd/"):]
        if rel in ("passwds/phpbb.txt", "faithwriters.txt"):
            return None  # named breaches
        if n.lower() == "readme":
            return None  # the folder's notes and links, not a list
        folder = rel.split("/")[0] if "/" in rel else ""
        t = tech_for(folder, n)
        low = n.lower()
        if "userpass" in low or "login_password" in low:
            cat = "creds/combos"
        elif "user" in low or "login" in low or folder == "names":
            cat = "creds/users"
        else:
            cat = "creds/passwords"
        vd = folder in ("db2", "oracle", "postgres", "tomcat", "generic-listpairs")
        return cat, t, f"{human(n)} (fuzzdb {human(folder) or 'credentials'})", {"vendor_defaults": vd, "tags": ["auto-combos"]}


def r_wfuzz(p):
    if not (p.startswith("wordlist/") and p.endswith(".txt")):
        return None
    n = stem(p)
    if p.startswith("wordlist/general/"):
        if n in ("http_methods", "test"):
            return None
        cat = "web/files" if n in ("extensions_common", "mutations_common") else "web/dirs"
        return cat, [], f"{human(n)} (wfuzz general list)", {}
    if p == "wordlist/others/names.txt":
        return "creds/users", [], "Common names (wfuzz)", {}
    if p == "wordlist/others/common_pass.txt":
        return "creds/passwords", [], "Common passwords (wfuzz)", {}
    if p.startswith("wordlist/vulns/") and not re.search(r"dirTraversal|sql_inj|tests", n):
        t = tech_for(n) or (["cgi"] if n == "cgis" else ["glassfish"] if n == "sunas" else [])
        return "web/dirs", t, f"{human(n)} known paths (wfuzz)", {}
    if p.startswith("wordlist/webservices/"):
        return ("web/dirs" if "dirs" in n else "web/files"), ["api"], f"Web service {human(n)} (wfuzz)", {}


def r_paramminer(p):
    if p in ("resources/params", "resources/assetnote-params"):
        return "web/params", [], f"HTTP parameter names: {human(stem(p))} (Param Miner)", {"out_name": p + ".txt"}
    if p == "resources/headers":
        return "web/params", [], "HTTP header names (Param Miner)", {"out_name": p + ".txt", "tags": ["headers"]}
    if p == "resources/fierce-subdomains":
        return "dns/subdomains", [], "Subdomain labels (fierce, via Param Miner)", {"out_name": p + ".txt", "tags": ["also-vhosts-if-small"]}


def r_samlists(p):
    if not p.endswith(".txt"):
        return None
    n = stem(p)
    if "parameters" in n:
        return "web/params", [], f"HTTP parameter names from Common Crawl: {human(n)} (samlists)", {}
    if "directories" in n:
        return "web/dirs", [], f"Directory names from GitHub repositories: {human(n)} (samlists)", {}
    if "files" in n:
        return "web/files", [], f"File names from GitHub repositories: {human(n)} (samlists)", {}


def r_jeanphorn(p):
    if not p.endswith(".txt"):
        return None
    n = stem(p)
    # leaked/ holds a named breach; it only surfaced as a duplicate of a SecLists copy.
    if p.startswith("passwords/"):
        return "creds/passwords", tech_for(n), f"Passwords: {human(n)} (jeanphorn)", {"tags": ["auto-combos"]}
    if p.startswith("usernames") or n == "usernames":
        return "creds/users", [], f"Usernames: {human(n)} (jeanphorn)", {}


BF_SKIP = {"windows-lfi", "needstobefixed", "reallysafe-not", "honey", "pods", "combined_directories", "LICENSE"}
BF_EXT = {"7z", "apk", "asax", "ashx", "asmx", "asp", "aspx", "cfm", "cs", "csproj", "dll", "exe", "htm", "ini", "iso",
          "js", "log", "old", "pdfs", "pem", "php", "ppk", "rar", "rpt", "svc", "wad", "xlsx", "yaml", "sql", "xml", "zips"}
BF_FILES = {"dotfiles", "env", "git_config", "htaccess", "keys", "npmrc", "perl-files", "properties-files", "webconfig", "config"}


def r_bflists(p):
    if "/" in p or not (p.endswith(".txt") or p == "htaccess"):
        return None
    n = stem(p)
    if n in BF_SKIP:
        return None
    if n == "params":
        return "web/params", [], "HTTP parameter names (bruteforce-lists)", {}
    if n in BF_EXT:
        return "web/files", tech_for(n), f".{n} file names (bruteforce-lists)", {}
    if n in BF_FILES:
        return "web/files", tech_for(n), f"{human(n)} file names (bruteforce-lists)", {"out_name": p if p.endswith(".txt") else p + ".txt"}
    return "web/dirs", tech_for(n), f"{human(n)} paths (bruteforce-lists)", {}


def r_probable(p):
    n = stem(p)
    if p.startswith("Real-Passwords/") and p.endswith(".txt"):
        t = ["wifi"] if "WPA" in p else []
        return "creds/passwords", t, f"Real passwords sorted by probability: {human(n)} (Probable-Wordlists)", {}
    if p == "Dictionary-Style/Technical_and_Default/Password_Default_ProbWL.txt":
        return "creds/passwords", [], "Default and technical passwords (Probable-Wordlists)", {}
    if p == "Dictionary-Style/Technical_and_Default/Username_Default_ProbWL.txt":
        return "creds/users", [], "Default and technical usernames (Probable-Wordlists)", {}
    if p.startswith("Analysis-Files/") and p.endswith(".rule"):
        return "cracking/rules", [], f"hashcat rules derived from real passwords: {human(n)} (Probable-Wordlists)", {}


def r_vhostscan(p):
    if p.startswith("VHostScan/wordlists/") and p.endswith(".txt"):
        return "web/vhosts", [], f"Virtual host names: {human(stem(p))} (VHostScan)", {}


def r_altdns(p):
    if p == "words.txt":
        return "dns/subdomains", [], "Subdomain permutation words (altdns)", {"tags": ["permutations"]}


def r_fuzztxt(p):
    if p == "fuzz.txt":
        return "web/dirs", [], "Sensitive files and paths, hand-curated (Bo0oM fuzz.txt)", {}
    if p == "extensions.txt":
        return "web/files", [], "Backup and temporary file extensions (Bo0oM fuzz.txt)", {}


def r_apiwordlist(p):
    if p.endswith(".txt"):
        return "web/dirs", ["api"], f"API {human(stem(p))} (api_wordlist)", {}


def r_dirsearch(p):
    if p == "db/dicc.txt":
        return "web/dirs", [], "dirsearch's default dictionary (paths with %EXT% placeholders)", {}
    if p.startswith("db/categories/") and p.endswith(".txt"):
        rel = p[len("db/categories/"):]
        n = stem(p)
        folder = rel.split("/")[0] if "/" in rel else ""
        if n == "aggressive":
            return None
        cat = "web/files" if n in ("extensions", "backups", "conf", "db", "keys", "logs", "vcs") else "web/dirs"
        return cat, tech_for(n, folder), f"{human(n)} ({human(folder) or 'general'}, dirsearch categories)", {}


def r_rules(source, label):
    def rule(p):
        if p.endswith((".rule", ".hcmask")) or p.endswith(".rule.gz") or p.endswith(".gz") and "rules/" in p:
            extra = {"transform": "gunzip", "out_name": p[:-3]} if p.endswith(".gz") else {}
            if p.endswith(".gz") and not p[:-3].endswith(".rule"):
                extra["out_name"] = p[:-3] + ".rule"
            kind = "hashcat mask file" if p.endswith(".hcmask") else "hashcat rules"
            return "cracking/rules", [], f"{kind}: {human(stem(p))} ({label})", extra
    return rule


def krazeplanet():
    d = os.path.join(RESEARCH, "raw", "krazeplanet")
    src = open(os.path.join(d, "data.js")).read()
    meta = {e["name"]: e for e in json.loads(src[src.index("["): src.rindex("]") + 1])}
    general = {"admin-panel-paths", "cgi-bin", "git", "phpinfo", "swagger", "onelistforallmicro", "rix4uni-fav"}
    files_ = {"bak", "old", "conf", "cnf", "sql", "yml", "yaml", "json", "js", "sh", "java", "jsp", "jspx", "do"}
    for fn in sorted(os.listdir(os.path.join(d, "files"))):
        n = fn[:-4]
        m = meta.get(fn, {})
        cat_site = m.get("category", "")
        if cat_site == "Vulnerability Payloads" or n in ("csv", "xlsx", "zip", "tar", "py", "bug-bounty-subdomains"):
            continue
        if cat_site == "Technologies":
            cat, t = "web/dirs", tech_for(n, n.replace("-readme", ""))
        elif n in general:
            cat, t = "web/dirs", tech_for(n)
        elif n in files_:
            cat, t = "web/files", tech_for(n)
        elif n == "parameters":
            cat, t = "web/params", []
        elif n == "default-username-password":
            cat, t = "creds/combos", []
        else:
            continue
        add("krazeplanet", cat, url=f"https://wordlists-cdn.krazeplanet.com/{fn}", local=os.path.join(d, "files", fn), tech=t,
            desc=(m.get("description") or human(n)) + " (krazeplanet)", vendor_defaults=(cat == "creds/combos"), out_name=fn)


PAYLOAD_TOPICS = {"command_injection", "commands_linux", "commands_osx", "commands_windows", "crlf", "deserialization",
                  "lfi", "log4j", "nosql", "open_redirect", "rfi", "sqli", "ssi_esi", "ssrf", "ssti", "traversal", "xpath",
                  "xslt", "xss", "xxe", "alphanum_case", "dorks", "malicious", "uri_fuzzing", "http_methods", "cors",
                  "reverse_proxy_inconsistencies", "gtld", "sql", "schemes", "secret_keywords", "ldap_attributes", "websocket",
                  "permutations", "fuzz_mutations", "upload_variants", "lang_english", "lang_finnish", "lang_french",
                  "lang_spanish", "error", "help", "readme", "root", "test", "editor", "linux", "mac", "windows", "microsoft"}
OLFA_EXT = {"asax", "ascx", "asmx", "asp", "c", "cpp", "cs", "css", "dll", "do", "html", "inc", "ini", "jar", "java",
            "javascript", "jsf", "json", "jsp", "mdb", "mdf", "pdb", "perl", "php", "python", "resx", "ruby", "sh", "sln",
            "sql", "svc", "swf", "tpl", "txt", "vb", "xml", "yaml", "zip", "iso", "apk", "extensions", "log", "db_backups",
            "dotfiles", "htaccess", "env", "git_config", "npmrc", "properties", "web_files", "config", "conf", "source"}


def r_onelistforall(p):
    if p == "onelistforallmicro.txt":
        return "web/dirs", [], "OneListForAll micro: consolidated discovery list (six2dez)", {}
    m = re.match(r"dict/(.+)_short\.txt$", p)
    if not m:
        return None
    topic = m.group(1)
    if topic in PAYLOAD_TOPICS:
        return None
    if topic == "parameters":
        return "web/params", [], "HTTP parameter names (OneListForAll)", {}
    if topic in ("subdomains", "dns"):
        return "dns/subdomains", [], f"Subdomain labels: {human(topic)} (OneListForAll)", {}
    if topic in ("usernames", "names"):
        return "creds/users", [], f"Usernames: {human(topic)} (OneListForAll)", {}
    if topic == "default_credentials":
        return "creds/combos", [], "Default credentials (OneListForAll)", {"vendor_defaults": True, "tags": ["auto-combos"]}
    if topic == "jwt":
        return "creds/passwords", ["jwt"], "JWT signing secrets (OneListForAll)", {}
    cat = "web/files" if topic in OLFA_EXT else "web/dirs"
    return cat, tech_for(topic, topic.replace("_", "-")), f"{human(topic)} (OneListForAll short)", {}


def r_slu(p):
    keep = {"awesome-mix-vol1.txt", "awesome-mix-vol2.txt", "jsmith.txt", "jsmith2.txt", "john.smith.txt", "johnsmith.txt",
            "smithj.txt", "john.txt", "smith.txt", "service-accounts.txt", "test-accounts.txt", "jjs.txt", "john.s.txt",
            "us-census-base-lists/j.smith-x98800.txt", "us-census-base-lists/james.m-x142844.txt"}
    if p in keep:
        return "creds/users", [], f"Statistically likely usernames, format {human(stem(p))} (insidetrust)", {}
    if p.startswith("weak-corporate-passwords/"):
        return "creds/passwords", [], f"Weak corporate passwords: {human(stem(p))} (insidetrust)", {}


def r_robots(p):
    if p in ("curated.txt", "top100.txt", "top1000.txt", "top10000.txt", "archive/InterestingDirectories.txt"):
        return "web/dirs", [], f"robots.txt disallowed paths: {human(stem(p))} (RobotsDisallowed)", {"tags": ["robots"]}


def r_leaky(p):
    if p == "leaky-paths.txt":
        return "web/dirs", [], "High-signal leaky paths and misconfigurations (leaky-paths)", {}


def r_jwtsecrets(p):
    if p == "jwt.secrets.list":
        return "creds/passwords", ["jwt"], "Known JWT signing secrets, for hashcat -m 16500 or jwt_tool -C (wallarm)", {"out_name": "jwt.secrets.txt"}


def r_graphqlwl(label):
    def rule(p):
        if p.startswith("wordlists/") and p.endswith(".txt"):
            n = stem(p)
            kind = re.sub(r"Wordlist.*$", "", n)
            size = re.search(r"(\d+k)", p)
            words = re.sub(r"([a-z])([A-Z])", lambda m: m.group(1) + " " + m.group(2), kind).lower()
            return "web/params", ["graphql"], f"GraphQL {words} names from public schemas{', top ' + size.group(1) if size else ''} ({label})", {"tags": ["graphql-schema"]}
    return rule


def r_bhgraphql(p):
    if p == "ch04/common-graphql-endpoints.txt":
        return "web/dirs", ["graphql"], "Common GraphQL endpoint paths (Black Hat GraphQL)", {}


def r_dnscan(p):
    m = re.match(r"subdomains(-uk)?(?:-(\d+))?\.txt$", p)
    if m:
        uk = " (UK)" if m.group(1) else ""
        top = f", top {m.group(2)}" if m.group(2) else ""
        return "dns/subdomains", [], f"Subdomain labels most common in about 86,000 zone files{uk}{top} (dnscan)", {"tags": ["also-vhosts-if-small"]}


def r_subbrute(p):
    if p in ("names.txt", "names_small.txt", "windows/names_small.txt"):
        return "dns/subdomains", [], f"Subdomain labels: {human(stem(p))} (subbrute)", {"tags": ["also-vhosts-if-small"]}


def r_routersploit(p):
    base = "routersploit/resources/wordlists/"
    m = {"defaults.txt": ("creds/combos", [], "Default logins of routers, appliances and services, user:pass (RouterSploit)", {"vendor_defaults": True}),
         "passwords.txt": ("creds/passwords", ["routers"], "Default and common passwords of network devices (RouterSploit)", {}),
         "usernames.txt": ("creds/users", ["routers"], "Default usernames of network devices (RouterSploit)", {}),
         "snmp.txt": ("creds/passwords", ["snmp"], "SNMP community strings (RouterSploit)", {})}
    if p.startswith(base):
        return m.get(p[len(base):])


def r_nettacker(p):
    base = "nettacker/lib/payloads/"
    m = {"passwords/top_1000_common_passwords.txt": ("creds/passwords", [], "Top 1,000 common passwords (OWASP Nettacker)", {}),
         "wordlists/admin_wordlist.txt": ("web/dirs", [], "Admin panel paths (OWASP Nettacker)", {}),
         "wordlists/config_wordlist.txt": ("web/files", [], "Configuration file names (OWASP Nettacker)", {}),
         "wordlists/dir_wordlist.txt": ("web/dirs", [], "Common directories (OWASP Nettacker)", {}),
         "wordlists/pma_wordlist.txt": ("web/dirs", ["phpmyadmin"], "phpMyAdmin locations (OWASP Nettacker)", {}),
         "wordlists/wp_plugin_small.txt": ("web/dirs", ["wordpress"], "Common WordPress plugins (OWASP Nettacker)", {}),
         "wordlists/wp_theme_small.txt": ("web/dirs", ["wordpress"], "Common WordPress themes (OWASP Nettacker)", {}),
         "wordlists/wp_timethumbs.txt": ("web/dirs", ["wordpress"], "WordPress TimThumb script locations (OWASP Nettacker)", {})}
    if p.startswith(base):
        return m.get(p[len(base):])


def r_usernameanarchy(p):
    m = re.match(r"names/facebook/(first|last)names-top(\d+)\.txt$", p)
    if m:
        kind = "First names" if m.group(1) == "first" else "Last names"
        return "creds/users", [], f"{kind}, top {m.group(2)}, to build usernames (username-anarchy, Facebook data)", {"tags": ["names"]}


def r_permutation(label):
    def rule(p):
        if p in ("words.txt", "words2.txt", "dnsgen/words.txt", "dics/extras.txt"):
            return "dns/subdomains", [], f"Subdomain permutation words: {human(stem(p))} ({label})", {"tags": ["permutations"]}
    return rule


def r_kaonashi(p):
    if p.startswith("rules/") and p.endswith(".rule"):
        return "cracking/rules", [], f"hashcat rules from the Kaonashi project: {human(stem(p))} (RootedCON 2019)", {}
    if p == "masks/kaonashi.hcmask":
        return "cracking/rules", [], "hashcat masks sorted by success, from real passwords (Kaonashi)", {}


def r_kerbenum(p):
    if p.endswith(".txt"):
        return "creds/users", ["active_directory"], f"Usernames for Kerberos user enumeration: {human(stem(p))} (attackdebris)", {}


def r_pending_rules(label):
    def rule(p):
        if p.endswith(".rule"):
            return "cracking/rules", [], f"hashcat rules: {human(stem(p))} ({label})", {}
    return rule


def r_coffinxp(p):
    if p == "swagger-wordlist.txt":
        return "web/dirs", ["api", "swagger"], "Swagger and OpenAPI documentation paths (coffinxp)", {}


def r_apidocs(p):
    if p == "API-Documentation-Wordlist/api-documentation-endpoint.txt":
        return "web/dirs", ["api", "swagger"], "API documentation endpoints: Swagger, OpenAPI, GraphQL consoles (z5jt)", {}
    if p == "General-API-Wordlist/API_wordlist":
        return "web/dirs", ["api"], "Common API paths (z5jt)", {"out_name": "General-API-Wordlist/API_wordlist.txt"}


def r_dirbusterng(p):
    if not (p.startswith("wordlists/") and p.endswith(".txt")) or "/stress/" in p:
        return None
    n = stem(p)
    if p.endswith("others/common_pass.txt"):
        return "creds/passwords", [], "Common passwords (dirbuster-ng)", {}
    if p.endswith("others/names.txt"):
        return "creds/users", [], "Common names (dirbuster-ng)", {}
    if "/vulns/" in p:
        return "web/dirs", tech_for(n) or (["cgi"] if n == "cgis" else []), f"{human(n)} known paths (dirbuster-ng)", {}
    cat = "web/files" if n in ("extensions_common", "mutations_common", "indexes") else "web/dirs"
    return cat, [], f"{human(n)} (dirbuster-ng)", {}


def r_wpplugins(p):
    if p == "wp-plugins.lst":
        return "web/dirs", ["wordpress"], "WordPress plugin slugs, broad list (randomrobbiebf)", {"out_name": "wp-plugins.txt"}


def main(argv=None):
    global RESEARCH, VOCAB, INV, GIT
    a = wl_paths.parse("Select the candidate lists (writes profiles/selection.json).", library=False, pending=False, argv=argv)
    RESEARCH = a.work_dir
    VOCAB = load_vocab(a.vocab)
    INV = json.load(open(os.path.join(RESEARCH, "profiles", "inventory_git.json")))
    GIT = os.path.join(RESEARCH, "raw", "git")
    entries.clear()
    seclists()
    assetnote()
    simple_git("commonspeak2", r_commonspeak2)
    simple_git("n0kovo", r_n0kovo)
    simple_git("trickest", r_trickest)
    simple_git("fuzzdb", r_fuzzdb)
    simple_git("wfuzz", r_wfuzz)
    simple_git("paramminer", r_paramminer)
    simple_git("samlists", r_samlists)
    simple_git("jeanphorn", r_jeanphorn)
    simple_git("bflists", r_bflists)
    simple_git("probable", r_probable)
    add("defaultcreds", "creds/combos", "DefaultCreds-Cheat-Sheet.csv", transform="csv-combos", vendor_defaults=True,
        out_name="defaultcreds-combos.txt", desc="Default logins of about 3,600 products (DefaultCreds cheat sheet, user:pass)", tags=["split-by-tech"])
    add("manypasswords", "creds/combos", "passwords.csv", transform="csv-combos", vendor_defaults=True,
        out_name="manypasswords-combos.txt", desc="Default logins of IoT devices and web apps (many-passwords, user:pass)", tags=["split-by-tech"])
    simple_git("vhostscan", r_vhostscan)
    simple_git("altdns", r_altdns)
    simple_git("fuzztxt", r_fuzztxt)
    simple_git("apiwordlist", r_apiwordlist)
    simple_git("dirsearch", r_dirsearch)
    # OneRuleToRuleThemStill is not selected: Kali's john package ships it (/usr/share/john/rules/),
    # so the image catalogues it.
    for s, label in (("notsosecure", "OneRuleToRuleThemAll, NotSoSecure"), ("nsarules", "NSAKEY"), ("pantagrule", "pantagrule"),
                     ("optimised", "Optimised OneRuleToRuleThemAll"), ("hob0rules", "Hob0Rules, Praetorian")):
        simple_git(s, r_rules(s, label))
    simple_git("jwtsecrets", r_jwtsecrets)
    simple_git("graphqlwl", r_graphqlwl("Escape Technologies"))
    simple_git("graphqlwl2", r_graphqlwl("codingo"))
    simple_git("bhgraphql", r_bhgraphql)
    simple_git("dnscan", r_dnscan)
    simple_git("subbrute", r_subbrute)
    simple_git("routersploit", r_routersploit)
    cm = sorted(p for p, _ in files(SOURCES["changeme"][0]) if p.startswith("creds/") and p.endswith(".yml"))
    add("changeme", "creds/combos", paths=cm, transform="changeme-yaml", vendor_defaults=True, out_name="changeme-combos.txt",
        desc=f"Default logins of {len(cm)} products (changeme credential database, user:pass)", tags=["split-by-tech"])
    simple_git("nettacker", r_nettacker)
    simple_git("usernameanarchy", r_usernameanarchy)
    simple_git("dnsgen", r_permutation("dnsgen"))
    simple_git("goaltdns", r_permutation("goaltdns"))
    simple_git("dmut", r_permutation("dmut"))
    simple_git("kaonashi", r_kaonashi)
    simple_git("kerbenum", r_kerbenum)
    simple_git("clem9669", r_pending_rules("clem9669"))
    simple_git("unicorn", r_pending_rules("Unic0rn28"))
    simple_git("coffinxp", r_coffinxp)
    simple_git("apidocs", r_apidocs)
    simple_git("dirbusterng", r_dirbusterng)
    simple_git("wpplugins", r_wpplugins)
    krazeplanet()
    simple_git("onelistforall", r_onelistforall)
    simple_git("slu", r_slu)
    simple_git("robotsdisallowed", r_robots)
    simple_git("leakypaths", r_leaky)
    out = {"sources": {k: {"repo": v[0], "licence": v[1], "licence_file": v[2], "homepage": v[3], "status": v[4],
                           "commit": INV[v[0]]["head"] if v[0] in INV else None} for k, v in SOURCES.items()},
           "preference": SOURCE_PREFERENCE, "entries": entries}
    json.dump(out, open(os.path.join(RESEARCH, "profiles", "selection.json"), "w"), indent=1)
    from collections import Counter
    print(len(entries), "candidates")
    print(Counter((e["status"], e["category"]) for e in entries).most_common())


if __name__ == "__main__":
    main()
