"""Shared logic for the wordlist research pipeline: decoding, category-aware cleaning,
real-world data detection, format detection, profiling and technology tagging.

Stdlib only. Run with `python3 -I` on downloaded (untrusted) files.
"""
from __future__ import annotations

import csv
import hashlib
import heapq
import html
import io
import ipaddress
import json
import re
import urllib.parse

CATEGORIES = (
    "web/dirs", "web/files", "web/params", "web/vhosts", "dns/subdomains",
    "creds/users", "creds/passwords", "creds/combos", "cracking/rules",
)
CREDS = ("creds/users", "creds/passwords", "creds/combos")
SMALL, MEDIUM = 5_000, 50_000

# ---------------------------------------------------------------- decoding

def decode_lines(raw: bytes, *, transcode: bool = False) -> tuple[list[str], dict]:
    """Bytes -> lines, LF-normalized. Invalid UTF-8 lines are dropped and counted, unless
    `transcode` is set: credential lists keep them as cp1252 (a Latin-1 superset), written back as
    UTF-8, because a password with an umlaut is still a password."""
    stats = {"bom": raw.startswith(b"\xef\xbb\xbf"), "crlf": raw.count(b"\r\n"), "invalid_utf8": 0, "transcoded": 0}
    if stats["bom"]:
        raw = raw[3:]
    out = []
    for bline in raw.split(b"\n"):
        if bline.endswith(b"\r"):
            bline = bline[:-1]
        try:
            out.append(bline.decode("utf-8"))
        except UnicodeDecodeError:
            if transcode:
                try:
                    out.append(bline.decode("cp1252"))
                except UnicodeDecodeError:  # five bytes cp1252 leaves undefined: Latin-1 maps them all
                    out.append(bline.decode("latin-1"))
                stats["transcoded"] += 1
            else:
                stats["invalid_utf8"] += 1
    if out and out[-1] == "":
        out.pop()
    return out, stats

# ---------------------------------------------------------------- real-world data

# TLDs that real organizations use and that do not collide with common file extensions
# (sh, py, pl, rs, md, do, so, zip, js… are left out on purpose).
REAL_TLDS = set("""com net org edu gov mil int io co ai info biz us uk de fr it es nl be ch at se no dk fi cz ru ua
cn jp kr in br ar mx au nz ca za tr ir il gr pt ro hu sk bg hr si lt lv ee ie sg hk tw my id th vn pk eu me tv cc
xyz online site tech store club live cloud space website digital agency media news shop""".split())

PLACEHOLDER_DOMAINS = set("""example.com example.net example.org example.edu test.com domain.tld domain.com
yourdomain.com yoursite.com mysite.com site.com company.com acme.com foo.com bar.com target.com victim.com
attacker.com evil.com hacker.com hax0r.com localhost.com email.com mail.com sample.com dummy.com abc.com xyz.com
contoso.com fabrikam.com corp.com internal.com intranet.com""".split())

# Public platforms, standards bodies and package/vendor domains: naming them identifies no target.
PUBLIC_DOMAINS = set("""google.com googleapis.com gstatic.com youtube.com facebook.com twitter.com x.com
linkedin.com instagram.com microsoft.com windows.net azure.com azurewebsites.net office.com live.com
outlook.com apple.com icloud.com amazon.com amazonaws.com cloudfront.net github.com github.io githubusercontent.com
gitlab.com bitbucket.org atlassian.net atlassian.com npmjs.com npmjs.org pypi.org python.org ruby-lang.org
rubygems.org php.net java.com oracle.com apache.org w3.org ietf.org iana.org mozilla.org wordpress.org wordpress.com
drupal.org joomla.org jquery.com cloudflare.com akamai.net fastly.net heroku.com herokuapp.com digitalocean.com
docker.com docker.io kubernetes.io k8s.io jenkins.io jenkins-ci.org elastic.co grafana.com prometheus.io
redhat.com ubuntu.com debian.org centos.org mysql.com postgresql.org mongodb.com redis.io nginx.org nginx.com
adobe.com macromedia.com sun.com ibm.com cisco.com vmware.com salesforce.com force.com shopify.com wix.com
squarespace.com blogspot.com blogger.com gravatar.com bootstrapcdn.com jsdelivr.net unpkg.com cdnjs.com
yahoo.com bing.com baidu.com yandex.ru vk.com wikipedia.org wikimedia.org archive.org gnu.org sourceforge.net
schema.org openid.net oauth.net swagger.io openapis.org postman.com tooljet.io""".split())

FREE_MAIL = set("gmail.com googlemail.com hotmail.com outlook.com live.com yahoo.com aol.com icloud.com "
                "protonmail.com proton.me gmx.com gmx.de web.de mail.ru yandex.ru qq.com 163.com".split())

# Tokens that look like domains but are file names, framework names or parameter names.
FALSE_POSITIVE_RE = re.compile(
    r"(^|[/\\])config\.ru$|(^|\W)(asp|ado|vb|autotest|dot|nhibernate|log4)\.net\b|kubernetes\.io/serviceaccount"
    r"|^rft\.[a-z]+$|\b(?:com|org|net|io|edu|gov)\.[a-z0-9_]+\.[a-z0-9_.]+", re.I)
DOMAIN_RE = re.compile(r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?![\w-])", re.I)
# \w in the local part: a mojibake or non-Latin local part at a free-mail domain is still an
# address (the independent scan found two the ASCII-only form missed).
EMAIL_RE = re.compile(r"[\w.%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "ac", "gov", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _allowed_domain(host: str) -> bool:
    reg = _registrable(host)
    return reg in PLACEHOLDER_DOMAINS or reg in PUBLIC_DOMAINS or reg.startswith("example.")


STRONG_TLDS = {"com", "net", "org", "edu", "gov", "mil", "int", "info", "biz"}
# TLDs that are also common file extensions or project-name suffixes: a bare two-label name with one
# of them (php.info, read.me, engine.io) is far more often a file than a host.
AMBIGUOUS_2L = {"info", "in", "me", "tv", "io", "ai", "co", "it", "us", "cc", "news", "online", "site", "tech",
                "store", "club", "live", "cloud", "space", "website", "digital", "agency", "media", "shop", "xyz"}
# ccTLDs that collide with identifiers in parameter names (page.id, user.pk, report.it …).
PARAM_CC_EXCLUDE = {"id", "pk", "ph", "me", "tv", "cc", "it", "in", "us", "is", "to", "co", "ai", "io", "eu", "de"}


def _email_domain(dom: str) -> str | None:
    """The registrable domain of an email's domain part, ignoring trailing file extensions
    (`alice@example.com.csr`); None when no label is a real TLD (`icon@2x.png`)."""
    labels = dom.lower().split(".")
    for i in range(len(labels) - 1, 0, -1):
        if labels[i] in REAL_TLDS:
            return _registrable(".".join(labels[: i + 1]))
    return None


# Any address-shaped token in a credential list: a password list loses almost nothing by dropping
# it, and an address there is someone's. `p@ssw0rd` has no domain, so it stays.
EMAIL_ANY_RE = re.compile(r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}")


def real_data_reason(line: str, *, vendor_defaults: bool = False, category: str = "web/dirs") -> str | None:
    """Why a line names real-world data, or None. Heuristic: removed lines are reviewed.

    Category-aware: a domain-looking string is a legitimate entry in a password or username list
    (people use "hotmail.com" as a password), so the domain rule applies only to web and DNS lists,
    and to parameter lists only for unambiguous domains. An email address is removed everywhere,
    except a vendor's documented default account in a default-credential list."""
    for m in EMAIL_RE.finditer(line):
        host = m.group(1).lower()
        dom = _email_domain(host)
        # FREE_MAIL first: several free-mail providers are also PUBLIC_DOMAINS, which made
        # personal addresses at them pass as "public platform".
        if (dom or _registrable(host)) in FREE_MAIL:
            return "email:personal"
        if dom is not None and _allowed_domain(dom):
            continue
        if dom is None:
            # No label in REAL_TLDS. A two-letter alphabetic TLD is still a country (".pl", ".ae"):
            # an address. Anything else is a file name such as icon@2x.png.
            tld = host.split(".")[-1]
            if not (tld.isalpha() and len(tld) == 2):
                continue
        if vendor_defaults:
            continue  # a product's documented default account
        return "email"
    if category in CREDS and not vendor_defaults and EMAIL_ANY_RE.search(line):
        return "email"
    for m in IPV4_RE.finditer(line):
        ip = m.group(1)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue  # version numbers such as 8.12.0.700
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
            continue
        start, end = m.start(), m.end()
        before = line[start - 1] if start else ""
        after = line[end] if end < len(line) else ""
        if before.isalpha() or before in "-_" or after.isalpha() or after in "-_":  # phpMyAdmin-4.0.10.11, upgrade-1.6.0.0-…
            continue
        return "ip:public"
    if category in CREDS:
        return None
    cleaned = FALSE_POSITIVE_RE.sub(" ", line) if FALSE_POSITIVE_RE.search(line) else line
    for m in DOMAIN_RE.finditer(cleaned):
        host, tld_raw = m.group(1), m.group(2)
        tld = tld_raw.lower()
        if tld not in REAL_TLDS or tld_raw != tld:  # Misc.News, BEBO.COM: names, not hosts
            continue
        labels = host.split(".")
        if len(labels) < 2 or not any(c.isalpha() for c in labels[-2]):
            continue
        if labels[-2] != labels[-2].lower():  # Kconfig.net, Makefile.in
            continue
        if len(labels) == 2 and tld in AMBIGUOUS_2L:  # php.info, read.me, engine.io: file and project names
            continue
        if _allowed_domain(host):
            continue
        if category == "web/params":
            second = labels[-2].lower()
            unambiguous = (tld in STRONG_TLDS or host.lower().startswith("www.")
                           or second in ("co", "com", "org", "net", "ac", "gov", "edu")
                           or (host == line.strip() and tld not in PARAM_CC_EXCLUDE and len(second) >= 4))
            if not unambiguous:
                continue
        return "domain"
    return None

# ---------------------------------------------------------------- format detection

URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
COMBO_RE = re.compile(r"^[^:\s]{0,64}:[^\n]{0,128}$")
EXT_RE = re.compile(r"^\.?[A-Za-z0-9_~-]{1,10}$")
FILENAME_RE = re.compile(r"^[^/\s]+\.[A-Za-z0-9~_-]{1,8}$")
LABEL_RE = re.compile(r"^[a-z0-9_*-]+(?:\.[a-z0-9_-]+)*$", re.I)
# Only forms with a separator: a bare "password" or "username" in the first lines is the top entry
# of a ranked list, not a header.
HEADER_LINES = {"username:password", "user:pass", "user:password", "login:password", "username,password",
                "user,pass", "login,password", "username password", "user pass"}


def space_pair_to_colon(line: str) -> str:
    """A space-separated `user pass` line as `user:pass`: split on the first space
    only, since passwords can hold spaces; a one-field line is a user with an empty password."""
    user, sep, password = line.partition(" ")
    return f"{user}:{password}" if sep else f"{line}:"


def blank_password(combo: str) -> str:
    """user:(none) and the other blank markers of BLANK as user: (an empty password)."""
    user, _, password = combo.partition(":")
    return f"{user}:" if password.strip().lower() in BLANK else combo


HERALDING_BLANK = "$BLANKPASS"


def pass_user_to_colon(line: str) -> str:
    """A `password,username` line (the heralding honeypot's captures) as `username:password`.
    The username is the last field: a password can hold commas, the captured usernames do not."""
    password, _, user = line.rpartition(",")
    return f"{user}:{'' if password == HERALDING_BLANK else password}"


# Lines of a source tree that a deployed server of a compiled stack never serves: Java, .NET and
# Go sources and build files (most of trickest's tomcat list). Test folders are not
# counted: a PHP site serves its tests/ folder, and finding one exposed is worth it.
SOURCE_TREE_RE = re.compile(r"\.(java|class|groovy|scala|kt|cs|vb|csproj|vbproj|sln|resx|go|mod|gradle|pom)$|(^|/)src/(main|test)/", re.I)


def sample(lines: list[str], n: int = 20000) -> list[str]:
    if len(lines) <= n:
        return lines
    step = len(lines) / n
    return [lines[int(i * step)] for i in range(n)]


def detect_format(lines: list[str], category: str) -> str:
    s = [x for x in sample(lines) if x.strip()]
    if not s:
        return "empty"
    if category == "cracking/rules":
        return "mask" if any(x.startswith("?") for x in s[:50]) else "rule"
    n = len(s)
    share = lambda pred: sum(1 for x in s if pred(x)) / n
    if share(lambda x: URL_RE.match(x)) > 0.5:
        return "urls"
    if category == "creds/combos" or (category in CREDS and share(lambda x: COMBO_RE.match(x)) > 0.8):
        return "combos"
    if category in CREDS:
        return "words"
    if share(lambda x: x.startswith("/")) > 0.5:
        return "paths"
    if share(lambda x: x.startswith(".") and EXT_RE.match(x)) > 0.6:
        return "extensions"
    if category in ("dns/subdomains", "web/vhosts") and share(lambda x: LABEL_RE.match(x)) > 0.8:
        return "labels"
    if share(lambda x: FILENAME_RE.match(x)) > 0.5:
        return "filenames"
    return "words"

# ---------------------------------------------------------------- cleaning

# Attack strings that do not belong in a discovery list (payloads are out of scope, plan D10):
# traversal, null bytes, script/markup injection, SQL and template injection, command injection,
# and the local files those payloads target.
PAYLOAD_RE = re.compile(
    r"(\.\./|\.\.\\|%2e%2e|%252e|\.\.%2f|\.\.;/|%00|<script|javascript:|onerror\s*=|onload\s*=|alert\(|"
    r"'\s*or\s|\"\s*or\s|'\s*and\s|\"\s*and\s|union\s+(all\s+)?select|sleep\(|benchmark\(|waitfor\s+delay|pg_sleep|\{\{.*\}\}|\$\{[^}]*\}|<%=|"
    r";\s*(cat|id|ls|whoami)\b|\|\s*(id|whoami)\b|`[^`]+`|\$\([^)]+\)|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|<!entity|<\?xml)",
    re.I)
MARKUP_RE = re.compile(r"<\s*/?[a-z!]", re.I)
# What PAYLOAD_RE misses in literal form: command execution, Windows system paths, dot-run
# traversal, SQL with "+" for spaces, the cloud metadata address, escaped null bytes, and raw
# CR/LF injection (`.php%0a`, `;%0aa.css`). Checked on the raw line and on its decoded form.
PAYLOAD_EXTRA_RE = re.compile(
    r"(cmd\.exe\?|[|;]\s*(cat|id|ls|dir|echo|type|uname|whoami|ping|sleep|wget|curl|nc)(\s|$|[|;&])|"
    r"\.(bat|cmd)\?&?\s*(dir|type)\b|\bc:\\|winnt[\\/]|"
    r"(^|/)\.{3,}(/|$)|\.{3,}[\\*]|\bunion\b.{0,20}\bselect\b|169\.254\.169\.254|/proc/self/|\\x00|\\u0000|%0[ad])",
    re.I)
# C0 controls, zero-width and bidi characters: never part of a real path, and they hide variants
# such as ".p<U+200B>hp" from every other check.
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f​-‏‪-‮⁠-⁤⁦-⁩﻿]")
# Overlong UTF-8 and IIS %u forms are mapped before URL decoding, which would otherwise turn them
# into replacement characters (`%C0%AE%C0%AE%C0%AF` is "../").
OVERLONG_RE = re.compile(r"%c0%ae|%c0%af|%c1%9c|%c1%1c|%e0%80%ae|%u002e|%u002f|%u005c|%u2215|%u2216|%uff0e", re.I)
OVERLONG = {"%c0%ae": ".", "%c0%af": "/", "%c1%9c": "\\", "%c1%1c": "\\", "%e0%80%ae": ".", "%u002e": ".",
            "%u002f": "/", "%u005c": "\\", "%u2215": "/", "%u2216": "\\", "%uff0e": "."}
PCT_U_RE = re.compile(r"%u([0-9a-fA-F]{4})")
JUNK_REASONS = {"payload", "control", "too-long", "prose", "markup", "quoted", "placeholder", "ip-not-label"}
# A `#` line with a space near the top of a credential list is the file's prose header ("# Top 500
# chinese weak passwords"): hydra would try it as a password. A `#`-prefixed token stays.
CREDS_HEADER_LINES = 5


def decoded(line: str) -> str:
    """The line with overlong, URL (single and double) and HTML encodings undone; used only to
    look for payloads, never written to a list."""
    if not any(c in line for c in "%&+"):
        return line
    x = OVERLONG_RE.sub(lambda m: OVERLONG[m.group(0).lower()], line)
    # Any other IIS %uXXXX form (`%u200f`, a bidi mark hiding a file-extension spoof).
    x = PCT_U_RE.sub(lambda m: chr(int(m.group(1), 16)), x)
    for _ in range(3):
        y = html.unescape(urllib.parse.unquote_plus(x))
        if y == x:
            break
        x = y
    return x


def junk_reason(line: str, category: str) -> str | None:
    """Why a discovery-list line is a payload or noise, or None."""
    if CONTROL_RE.search(line):
        return "control"
    dec = decoded(line)
    for form in (line, dec) if dec != line else (line,):
        if PAYLOAD_RE.search(form) or PAYLOAD_EXTRA_RE.search(form):
            return "payload"
    if dec != line and (MARKUP_RE.search(dec) or CONTROL_RE.search(dec) or "\n" in dec or "\r" in dec):
        return "payload"
    if len(line) > 200:
        return "too-long"
    if line.count(" ") >= 3:
        return "prose"
    if MARKUP_RE.search(line):
        return "markup"
    if line[:1] in ("'", '"'):
        return "quoted"
    if category in ("web/vhosts", "dns/subdomains"):
        if "%s" in line:
            return "placeholder"
        if IPV4_RE.fullmatch(line):
            return "ip-not-label"
    return None


def robots_entry(line: str) -> str | None:
    """A robots.txt Disallow value as a discovery path: the `$` end anchor is stripped, and a
    wildcard pattern, which no server serves literally, is dropped."""
    if "*" in line:
        return None
    return line[:-1] if line.endswith("$") else line


def clean(lines: list[str], category: str, *, vendor_defaults: bool = False,
          robots: bool = False) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """Category-aware cleaning. Returns (kept, removed[(line, reason)], operations applied)."""
    ops = ["lf"]
    kept: list[str] = []
    removed: list[tuple[str, str]] = []
    web = category.startswith(("web/", "dns/"))
    creds = category in CREDS
    rules = category == "cracking/rules"
    seen: set[str] = set()
    for i, line in enumerate(lines):
        if rules:
            if line.strip() == "":
                continue
            kept.append(line)
            continue
        if web:
            line = line.strip()
            if category in ("web/vhosts", "dns/subdomains") and line.endswith(".%s"):
                line = line[:-3]  # VHostScan template: "dev.%s" is the label "dev"
            if robots and line:
                entry = robots_entry(line)
                if entry is None:
                    removed.append((line, "robots-wildcard"))
                    continue
                line = entry
        if line == "" or (not web and line.strip() == ""):
            continue
        if web and line.startswith("#"):
            removed.append((line, "comment"))
            continue
        if creds and i < CREDS_HEADER_LINES and line.startswith("#") and " " in line:
            removed.append((line, "comment-header"))
            continue
        if category == "creds/combos" and ":" not in line:
            removed.append((line, "not-a-pair"))
            continue
        if web:
            jr = junk_reason(line, category)
            if jr:
                removed.append((line, jr))
                continue
        if i < 3 and line.strip().lower() in HEADER_LINES:
            removed.append((line, "header"))
            continue
        reason = real_data_reason(line, vendor_defaults=vendor_defaults, category=category)
        if reason:
            removed.append((line, reason))
            continue
        if web and URL_RE.match(line):
            removed.append((line, "url"))
            continue
        if line in seen:
            continue
        seen.add(line)
        kept.append(line)
    if web:
        ops += ["trim", "comments", "payload-and-junk"]
        if robots:
            ops += ["robots-anchors"]
    if creds:
        ops += ["comment-header"]
    if not rules:
        ops += ["dedupe", "real-data"]
    return kept, removed, ops

# ---------------------------------------------------------------- profiling

def tier(n: int) -> str:
    return "small" if n <= SMALL else "medium" if n <= MEDIUM else "large"


def profile(lines: list[str], category: str) -> dict:
    s = sample(lines)
    n = len(s) or 1
    fmt = detect_format(lines, category)
    warnings = []
    if fmt == "paths":
        warnings.append("leading slash: with ffuf use -u http://target immediately followed by FUZZ")
    if any("%EXT%" in x for x in s[:5000]):
        warnings.append("contains %EXT% placeholders (dirsearch syntax): with ffuf add -D -e php,html (dirsearch is not installed)")
    if category.startswith("web/") and sum(1 for x in s if "?" in x) / n > 0.1:
        warnings.append("many entries carry a query string")
    if category.startswith("web/") and sum(1 for x in s if " " in x) / n > 0.05:
        warnings.append("many entries contain spaces")
    if sum(1 for x in s if x.startswith("#/")) / n > 0.01:
        warnings.append("hash routes (#/...) are never sent to the server")
    return {"lines": len(lines), "format": fmt, "tier": tier(len(lines)), "warnings": warnings,
            "longest": max((len(x) for x in s), default=0)}

# ---------------------------------------------------------------- technology tagging

def load_vocab(path: str) -> dict[str, str]:
    """alias/name/id (lowercase) -> vocab technology id."""
    v = json.load(open(path))
    m: dict[str, str] = {}
    for t in v["technologies"]:
        for k in [t["id"], t["name"], *t.get("aliases", [])]:
            m[k.lower()] = t["id"]
    return m


# Wordlist-local technology ids, for products vocab.json lacks,
# plus spelling variants that map onto vocab ids.
LOCAL_TECH_ALIASES = {
    "tomcat": "tomcat", "apache-tomcat": "tomcat", "apachetomcat": "tomcat", "tomcat_mgr": "tomcat",
    "springboot": "spring", "spring-boot": "spring", "java-spring-boot": "spring", "actuator": "spring",
    "nextjs": "nextjs", "next": "nextjs", "node": "nodejs", "nodejs": "nodejs", "express": "express",
    "wp": "wordpress", "wordpress": "wordpress", "woocommerce": "woocommerce", "wp-plugins": "wordpress",
    "wp-themes": "wordpress", "wp_plugins": "wordpress", "wp_themes": "wordpress", "wp-content": "wordpress",
    "iis": "iis", "aspnet": "aspnet", "asp.net": "aspnet", "dotnet": "aspnet", "asp": "aspnet", "aspx": "aspnet",
    "ashx": "aspnet", "asmx": "aspnet", "svc": "aspnet", "cs": "aspnet", "vb": "aspnet", "ascx": "aspnet",
    "asax": "aspnet", "dll": "aspnet", "webconfig": "aspnet", "php": "php", "phpunit": "php",
    "jsp": "java", "jspx": "java", "jsf": "java", "do": "struts", "action": "struts", "java": "java",
    "jar": "java", "web-inf": "java", "web_inf": "java", "j2ee": "java", "javaservlets": "java",
    "cfm": "coldfusion", "coldfusion": "coldfusion", "pl": "perl", "perl": "perl", "cgi": "cgi",
    "py": "python", "python": "python", "rb": "ruby", "ror": "rails", "ruby_rails": "rails", "rails": "rails",
    "golang": "golang", "go": "golang", "k8s": "kubernetes", "kubernetes": "kubernetes", "docker": "docker",
    "docker-api": "docker", "ec2": "aws", "aws": "aws", "azure": "azure", "mssql": "mssql", "mysql": "mysql",
    "postgres": "postgresql", "postgresql": "postgresql", "oracle": "oracle", "db2": "db2",
    "elasticsearch": "elasticsearch", "elasticsearch-kibana": "elasticsearch", "kibana": "kibana",
    "grafana": "grafana", "prometheus": "prometheus", "prometheus-alertmanager": "prometheus",
    "jenkins": "jenkins", "jenkins-hudson": "jenkins", "gitlab": "gitlab", "confluence": "confluence",
    "confluence-administration": "confluence", "sharepoint": "sharepoint", "jboss": "jboss",
    "weblogic": "weblogic", "oracle-weblogic": "weblogic", "websphere": "websphere",
    "ibm-websphere-application-server": "websphere", "glassfish": "glassfish",
    "glassfish-sun-microsystems": "glassfish", "sunappserverglassfish": "glassfish",
    "aem": "adobe-aem", "adobe-aem": "adobe-aem", "adobe_aem": "adobe-aem", "adobecq-aem": "adobe-aem",
    "adobe_experience_manager": "adobe-aem", "solr": "solr", "nuxt": "nuxt", "vue": "vue", "react": "react",
    "angular": "angular", "django": "django", "flask": "flask", "laravel": "laravel", "larv": "laravel",
    "symfony": "symfony", "magento": "magento", "drupal": "drupal", "joomla": "joomla", "graphql": "graphql",
    "swagger": "swagger", "api": "api", "sap": "sap", "sap-netweaver": "sap", "sap-analytics-cloud": "sap",
    "phpmyadmin": "phpmyadmin", "php_myadmin": "phpmyadmin", "adminer": "adminer", "nginx": "nginx",
    "apache": "apache", "apache-axis": "apache-axis", "apache_axis": "apache-axis", "axis": "apache-axis",
    "umbraco": "umbraco", "umbraco-cms": "umbraco", "sitecore": "sitecore", "sitefinity": "sitefinity",
    "kentico": "kentico", "dotnetnuke": "dotnetnuke", "liferay": "liferay", "keycloak": "keycloak",
    "consul": "consul", "hashicorp-consul-api": "consul", "vault": "vault", "hashicorp-vault": "vault",
    "roundcube": "roundcube", "zend": "zend", "yii": "yii", "cherrypy": "cherrypy", "cakephp": "cakephp",
    "codeigniter": "codeigniter", "fastapi": "fastapi", "frontpage": "frontpage", "domino": "lotus-domino",
    "lotusnotes": "lotus-domino", "fatwire": "fatwire", "vignette": "vignette", "hyperion": "oracle-hyperion",
    "netware": "netware", "iplanet": "iplanet", "jrun": "jrun", "siteminder": "siteminder",
    "peoplesoft": "peoplesoft", "bitnami": "bitnami", "ssh": "ssh", "ftp": "ftp", "telnet": "telnet",
    "vnc": "vnc", "rdp": "rdp", "snmp": "snmp", "smb": "smb", "windows": "windows", "routers": "routers",
    "iot": "iot", "jwt": "jwt", "wso2": "wso2", "openwrt": "openwrt", "pulsesecure": "pulse-secure",
    "pulsesecure-vpn": "pulse-secure", "hp-system-management-homepage": "hp-smh",
    "hp_system_mgmt_homepage": "hp-smh", "citrix": "citrix", "avaya": "avaya", "scada": "scada",
    "mcp": "mcp-server", "mcp-server": "mcp-server", "adfs": "adfs", "owa": "exchange", "http_owa": "exchange",
    "exchange": "exchange", "bitrix": "bitrix", "shopware": "shopware", "prestashop": "prestashop",
    "opencart": "opencart", "phpbb": "phpbb", "ghost": "ghost", "strapi": "strapi", "directus": "directus",
    "craftcms": "craftcms", "modx": "modx", "piwik": "matomo", "matomo": "matomo", "mautic": "mautic",
    "zammad": "zammad", "sylius": "sylius", "bagisto": "bagisto", "bolt": "bolt", "crater": "crater",
    "django-cms": "django", "dolibarr": "dolibarr", "erpnext": "erpnext", "espocrm": "espocrm",
    "fatfreecrm": "fatfreecrm", "flarum": "flarum", "forkcms": "forkcms", "grav": "grav", "keystonejs": "keystonejs",
    "nopcommerce": "nopcommerce", "octobercms": "octobercms", "opensourcepos": "opensourcepos",
    "pagekit": "pagekit", "pico": "pico", "pyrocms": "pyrocms", "snipe-it": "snipe-it", "statamic": "statamic",
    "suitecrm": "suitecrm", "vanilla": "vanilla", "yetiforcecrm": "yetiforcecrm", "aimeos": "aimeos",
    "php-nuke": "php-nuke", "php_nuke": "php-nuke", "flyspray": "flyspray", "caobox": "caobox-cms",
    "caobox-cms": "caobox-cms", "bluedit": "bluedit", "shopify": "shopify", "oracle-ebs": "oracle-ebs",
    "oracle9i": "oracle", "oracleappserver": "oracle", "salesforce": "salesforce", "ispsystem": "ispsystem",
    "jersey": "jersey", "log4j": "log4j", "android": "android",
    "adobexml": "adobe", "fatwirecms": "fatwire", "http_post_microsoft": "iis",
    "microsoft-forefront-identity-manager": "forefront-identity-manager", "symphony-267-xslt-cms": "symphony-cms",
    "hikvision": "hikvision", "dahua": "dahua", "axis-camera": "axis-camera", "mongodb": "mongodb", "redis": "redis",
    "memcached": "memcached", "elastic": "elasticsearch", "rabbitmq": "rabbitmq", "activemq": "activemq",
    "couchdb": "couchdb", "cassandra": "cassandra", "zabbix": "zabbix", "nagios": "nagios", "splunk": "splunk",
    "jupyter": "jupyter", "airflow": "airflow", "portainer": "portainer", "sonarqube": "sonarqube",
    "nexus": "nexus", "artifactory": "artifactory", "kafka": "kafka", "mikrotik": "mikrotik", "cisco": "cisco",
    "fortinet": "fortinet", "fortigate": "fortinet", "paloalto": "paloalto", "juniper": "juniper", "ubiquiti": "ubiquiti",
    "zyxel": "zyxel", "netgear": "netgear", "tplink": "tp-link", "tp-link": "tp-link", "dlink": "d-link", "d-link": "d-link",
    "huawei": "huawei", "vmware": "vmware", "esxi": "vmware", "idrac": "idrac", "ilo": "hp-ilo", "ipmi": "ipmi",
    "camera": "ip-camera", "printer": "printer", "voip": "voip", "asterisk": "asterisk",
}


def tech_ids(token: str, vocab: dict[str, str]) -> list[str]:
    t = token.lower().strip()
    out = []
    if t in LOCAL_TECH_ALIASES:
        out.append(LOCAL_TECH_ALIASES[t])
    elif t in vocab:
        out.append(vocab[t])
    return out


def tech_from_tokens(tokens: list[str], vocab: dict[str, str]) -> list[str]:
    found: list[str] = []
    for tok in tokens:
        for tid in tech_ids(tok, vocab):
            if tid not in found:
                found.append(tid)
    return found

# ---------------------------------------------------------------- credential databases

BLANK = {"<blank>", "(blank)", "blank", "(none)", "none", "<none>", "n/a", "na", "<<<no password>>>", "<no password>",
         "(no password)", "nopassword", "<empty>", "(empty)", "empty", "-", "unknown", "(unknown)"}


def csv_combos(raw: bytes) -> tuple[list[str], list[str]]:
    """CSV with a user and a password column -> user:pass lines, plus the product of each line."""
    text = raw.decode("utf-8", "replace")
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return [], []
    head = [h.strip().lower() for h in rows[0]]
    def col(*keys):
        for i, h in enumerate(head):
            if any(k in h for k in keys):
                return i
        return None
    u, p = col("user", "login"), col("pass")
    prod = col("product", "vendor", "manufacturer", "model", "device")
    if u is None or p is None:
        return [], []
    lines, prods = [], []
    for r in rows[1:]:
        if len(r) <= max(u, p):
            continue
        user, pw = r[u].strip(), r[p].strip()
        user = "" if user.lower() in BLANK else user
        pw = "" if pw.lower() in BLANK else pw
        if not user and not pw:
            continue
        if ":" in user or "\n" in user or "\n" in pw:
            continue
        lines.append(f"{user}:{pw}")
        prods.append(r[prod].strip() if prod is not None and len(r) > prod else "")
    return lines, prods

# ---------------------------------------------------------------- deduplication

K = 256


def norm_sha(lines: list[str]) -> str:
    uniq = sorted(set(x.strip() for x in lines if x.strip() and not x.strip().startswith("#")))
    return hashlib.sha256("\n".join(uniq).encode()).hexdigest()


def sketch(lines: list[str]) -> list[int]:
    """Bottom-k sketch with a stable hash, so near-duplicate decisions are the same on every run
    (the built-in hash() is randomized per process)."""
    b2 = hashlib.blake2b
    return heapq.nsmallest(K, {int.from_bytes(b2(x.encode(), digest_size=8).digest(), "big") for x in lines})


def jaccard(a: list[int], b: list[int]) -> float:
    if not a or not b:
        return 0.0
    sa, sb = set(a), set(b)
    union = heapq.nsmallest(K, sa | sb)
    return sum(1 for h in union if h in sa and h in sb) / len(union)


# ---------------------------------------------------------------- tech-aliases.json


def tech_aliases(vocab_path: str, catalog_tech) -> dict:
    """tech-aliases.json: Tradecraft's vocab ids, names and aliases, the wordlist-local aliases,
    and every technology id the catalog uses, lowercased, mapped onto one id."""
    aliases: dict[str, str] = {}
    for t in json.load(open(vocab_path))["technologies"]:
        for k in [t["id"], t["name"], *t.get("aliases", [])]:
            aliases.setdefault(k.lower().strip(), t["id"])
    for k, v in LOCAL_TECH_ALIASES.items():
        aliases[k.lower()] = v
    for t in catalog_tech:
        aliases.setdefault(t, t)
    return {"schema_version": 1, "source": "agentic/tradecraft/vocab.json + LOCAL_TECH_ALIASES + catalog tech ids",
            "aliases": dict(sorted(aliases.items()))}
