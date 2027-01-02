#!/usr/bin/env python3
"""Generate recon/injection_points/core/messages.json from its third-party sources.

    python3 tooling/scripts/import_injection_point_lists.py            # write the file and the licence texts
    python3 tooling/scripts/import_injection_point_lists.py --check    # exit 1 when the file is not what the pins give

Standard library only. Reads the pinned commits below and nothing else, and sorts
its output, so a rerun gives no diff. Every entry of a source ends up in the file:
imported (`literals`, `patterns`, `values`) or in `rejected` with the reason. A
silent drop is a bug.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.request
from pathlib import Path

try:
    from re import _parser as sre_parse     # Python 3.11+
except ImportError:                         # pragma: no cover
    import sre_parse

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "recon" / "injection_points" / "core"
RAW = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"

NUCLEI = ("projectdiscovery/nuclei-templates", "243ea17f97aa656d40c34fa04639e72f3d44466f", "MIT", "LICENSE.md")
ZAP = ("zaproxy/zap-extensions", "c9c65ae7efcb17511c735c915f51cc7694654fb4", "Apache-2.0", "LICENSE")
TINJA = ("Hackmanit/TInjA", "507d903e1bb27073418daea4b1aec146b8775f48", "Apache-2.0", "LICENSE")
TABLE = ("Hackmanit/template-injection-table", "4be3ec7f8a7de162dd3bb340b54560938bfdfab2", "Apache-2.0", "LICENSE")
PATT = ("swisskyrepo/PayloadsAllTheThings", "64f85aa79357842eba645256bf4976f8871ee2ad", "MIT", "LICENSE")

_ZAP_JAVA = "addOns/ascanrules/src/main/java/org/zaproxy/zap/extension/ascanrules/"
FILES = [
    (NUCLEI, "dast/vulnerabilities/sqli/sqli-error-based.yaml", "nuclei_sql"),
    (NUCLEI, "dast/vulnerabilities/injection/xpath-error-based.yaml", "nuclei_xpath"),
    (ZAP, _ZAP_JAVA + "SqlInjectionScanRule.java", "zap_sql"),
    (ZAP, _ZAP_JAVA + "XpathInjectionScanRule.java", "zap_xpath"),
    (ZAP, "addOns/ascanrulesAlpha/src/main/resources/org/zaproxy/zap/extension/ascanrulesAlpha/resources/"
          "LdapErrors.properties", "zap_ldap"),
    (TINJA, "pkg/engines.go", "tinja"),
    (TABLE, "engines.js", "table"),
    (PATT, "Server Side Template Injection/README.md", "patt_template"),
    (PATT, "Server Side Template Injection/Java.md", "patt_template"),
    (PATT, "Server Side Template Injection/JavaScript.md", "patt_template"),
    (PATT, "Server Side Template Injection/PHP.md", "patt_template"),
    (PATT, "Server Side Template Injection/Python.md", "patt_template"),
    (PATT, "Server Side Template Injection/Ruby.md", "patt_template"),
    (PATT, "Server Side Template Injection/ASP.md", "patt_template"),
    (PATT, "NoSQL Injection/README.md", "patt_nosql"),
    (PATT, "LDAP Injection/README.md", "patt_ldap"),
]

WINDOW = 600
MIN_KEY = 4
MIN_LDAP = 14

#: Our own, for driver texts neither list knows (measured against the real drivers).
OWN_PATTERNS = [
    (r"syntax error at or near", "sql", "postgresql"),
    (r"unterminated quoted (?:string|identifier) at or near", "sql", "postgresql"),
    (r"trailing junk after (?:numeric literal|parameter)", "sql", "postgresql"),
    (r"zero-length delimited identifier", "sql", "postgresql"),
    (r"Incorrect syntax near", "sql", "mssql"),
    (r"An object or column name is missing or empty", "sql", "mssql"),
    (r'unrecognized token: "', "sql", "sqlite"),
]

#: Our own: no imported list covers template engines. Names only an engine's own error
#: carries, so a page about templates does not match.
OWN_LITERALS = [
    ("jinja2.exceptions.", "template", "jinja2"), ("django.template.exceptions.", "template", "django"),
    ("mako.exceptions.", "template", "mako"), ("tornado.template.parseerror", "template", "tornado"),
    ("twig\\error\\", "template", "twig"), ("twig_error_syntax", "template", "twig"),
    ("smartycompilerexception", "template", "smarty"), ("freemarker.core.", "template", "freemarker"),
    ("freemarker template error", "template", "freemarker"),
    ("org.apache.velocity.exception.", "template", "velocity"),
    ("org.thymeleaf.exceptions.", "template", "thymeleaf"),
    ("liquid::syntaxerror", "template", "liquid"), ("slim::parser::syntaxerror", "template", "slim"),
    ("while compiling ejs", "template", "ejs"), ("template render error:", "template", "nunjucks"),
]

#: What a directory's own message names. The LDAP list also holds phrases any form
#: validation, login page or library prints ("Invalid syntax", "not a valid value"),
#: and one of those in a refusal would read as an LDAP bug.
_OF_A_DIRECTORY = re.compile(
    r"ldap|\bdn\b|\brdn\b|rootdse|root dse|object ?class|\boid\b|matching ?rule|\bfilter\b|search (?:base|scope)"
    r"|adsi|e_ads_|s_ads_|error_ds_|\bdsas?\b|entryaci|acituple|\bdit\b|lcup|0x[08]000|attribute ?type|non-leaf"
    r"|distinguished name|directory server", re.I)

#: Imported texts that other software prints as well.
_PRINTED_BY_OTHERS = {
    "unexpected token:": "JavaScript and template parsers print it too; HSQLDB's longer messages are kept",
}

#: A word pages use everywhere. An expression that also holds a rarer fixed piece is
#: looked up by that one.
_COMMON = frozenset({"warning", "exception", "driver", "error", "sql server", " sql server", "syntax error"})

_ENGINE = {
    "microsoftsqlserver": "mssql", "microsoftaccess": "access", "ibmdb2": "db2", "drizzel": "drizzle",
    "sapmaxdb": "maxdb", "apachederby": "derby", "raimadatabasemanager": "raima", "hypersonic": "hsqldb",
    "sybase_any": "sybase", "generic": "",
}
#: Printed for more than one database: they name the family, not the engine.
_NO_ENGINE = (
    "sqlstate[hy", "odbc driver does not support", "net.sourceforge.jtds.jdbc", "[odbc driver manager]",
    r"SQLSTATE\[\d+\]: Syntax error or access violation", "[microsoft]",
)


def fetch(source: tuple, path: str) -> str:
    repo, commit, _, _ = source
    url = RAW.format(repo=repo, commit=commit, path=urllib.request.quote(path))
    with urllib.request.urlopen(url, timeout=60) as answer:  # noqa: S310 - pinned https URLs
        return answer.read().decode("utf-8")


# ---------------------------------------------------------------------------
# Readers: yield (text, is_regex, family, engine)
# ---------------------------------------------------------------------------

def read_nuclei(text: str, family: str):
    """Matchers name the engine in a comment, extractors in `name:`."""
    engine, in_regex = "", False
    for line in text.splitlines():
        stripped = line.strip()
        comment = re.match(r"#\s*([A-Za-z0-9 ]+)$", stripped)
        name = re.match(r"name:\s*([a-z0-9]+)$", stripped)
        if stripped in ("extractors:", "matchers:", "payloads:", "fuzzing:"):
            in_regex = False
        elif stripped == "regex:":
            in_regex = True
        elif stripped.startswith("- type:"):
            in_regex, engine = False, ""
        elif in_regex and comment:
            engine = comment.group(1).lower().replace(" ", "")
        elif name:
            engine = name.group(1)
        elif in_regex and stripped.startswith('- "'):
            # The template carries HTML-escaped characters (`[^&lt;&quot;]+`).
            raw = html.unescape(json.loads(stripped[2:]))
            yield raw, True, family, engine if family == "sql" else ""


def _java_strings(block: str):
    for match in re.finditer(r'"((?:[^"\\]|\\.)*)"', re.sub(r"//[^\n]*", "", block)):
        yield re.sub(r"\\(.)", r"\1", match.group(1))


def java_to_python(expression: str) -> str:
    """`\\Q...\\E` marks literal text in a Java expression."""
    return re.sub(r"\\Q(.*?)(?:\\E|$)", lambda m: re.escape(m.group(1)), expression, flags=re.S)


def read_zap_sql(text: str):
    enum = text[text.index("enum RDBMS {"):text.index("private final String name;")]
    for block in re.finditer(r"\n        ([A-Z0-9_]+)\((.*?)(?=\n        [A-Z0-9_]+\(|\Z)", enum, re.S):
        engine = block.group(1).lower()
        for i, value in enumerate(_java_strings(block.group(2))):
            if i:               # the first string is the display name
                yield java_to_python(value), True, "sql", engine


def read_zap_xpath(text: str):
    block = text[text.index("DEFAULT_ERRORS ="):text.index("DEFAULT_DISABLED_ERRORS")]
    for value in _java_strings(block):
        yield value.replace("\\]", "]"), False, "xpath", ""


def zap_xpath_disabled(text: str) -> list:
    """What ZAP itself leaves out."""
    block = text[text.index("DEFAULT_DISABLED_ERRORS ="):]
    return _java_strings(block[:block.index(";")])


def read_zap_ldap(text: str):
    for line in text.splitlines():
        match = re.match(r"ascanalpha\.ldapinjection\.(\w+)\.errormessages\s*=\s*(.+)", line)
        if match:
            engine = "active_directory" if match.group(1) == "activedirectory" else ""
            for phrase in match.group(2).split(":"):
                yield phrase.strip(), False, "ldap", engine


# ---------------------------------------------------------------------------
# Expressions
# ---------------------------------------------------------------------------

def _pieces(parsed) -> list:
    """The fixed texts every match of an expression must contain."""
    out, current = [], ""
    for op, value in parsed:
        name = str(op)
        if name == "LITERAL":
            current += chr(value)
            continue
        out.append(current)
        current = ""
        if name == "SUBPATTERN":
            out += _pieces(value[3])
        elif name in ("MAX_REPEAT", "MIN_REPEAT") and value[0] >= 1:
            out += _pieces(value[2])
    out.append(current)
    return [p for p in out if p]


def key_of(expression: str) -> tuple:
    """(key, literal text or None). The key is the longest fixed piece, a rare one first."""
    parsed = sre_parse.parse(expression, re.I)
    literal = all(str(op) == "LITERAL" for op, _ in parsed)
    pieces = [p.lower() for p in _pieces(parsed)]
    long_enough = [p for p in pieces if len(p) >= MIN_KEY]
    rare = [p for p in long_enough if p.strip() not in _COMMON]
    best = max(rare or long_enough or [""], key=lambda p: (len(p), p))
    return best, (pieces[0] if literal and pieces else None)


class Lists:
    def __init__(self):
        self.literals: dict = {}
        self.patterns: dict = {}
        self.rejected: list = []

    def reject(self, source: str, text: str, reason: str) -> None:
        row = {"source": source, "text": text, "reason": reason}
        if row not in self.rejected:
            self.rejected.append(row)

    def add(self, source: str, text: str, is_regex: bool, family: str, engine: str) -> None:
        engine = _ENGINE.get(engine, engine)
        if not text:
            return self.reject(source, text, "empty")
        if "<REGEX_LITERAL>" in text:
            return self.reject(source, text, "a placeholder of the source, not a message")
        plain = re.sub(r"\\(.)", r"\1", text).lower()
        if plain in _PRINTED_BY_OTHERS:
            return self.reject(source, text, _PRINTED_BY_OTHERS[plain])
        if not is_regex:
            if family == "ldap" and len(text) < MIN_LDAP:
                return self.reject(source, text, f"shorter than {MIN_LDAP} characters")
            if family == "ldap" and not _OF_A_DIRECTORY.search(text):
                return self.reject(source, text, "names nothing of a directory: ordinary pages print it too")
            return self._literal(text.lower(), family, engine)
        try:
            key, literal = key_of(text)
            re.compile(text, re.I)
        except (re.error, ValueError, OverflowError) as exc:
            return self.reject(source, text, f"not a Python expression: {exc}")
        if literal is not None:
            return self._literal(literal, family, engine)
        if len(key) < MIN_KEY:
            return self.reject(source, text, f"no fixed piece of {MIN_KEY} characters to look it up by")
        if text in _NO_ENGINE:
            engine = ""
        known = self.patterns.get((text, family))
        if known is not None and known["engine"] != engine:
            known["engine"] = ""
        elif known is None:
            self.patterns[(text, family)] = {"regex": text, "key": key, "window": WINDOW, "family": family,
                                             "engine": engine}
        return None

    def _literal(self, text: str, family: str, engine: str) -> None:
        if text in _NO_ENGINE:
            engine = ""
        known = self.literals.get((text, family))
        if known is None:
            self.literals[(text, family)] = {"text": text, "family": family, "engine": engine}
        elif known["engine"] != engine:
            known["engine"] = ""        # two databases print it


# ---------------------------------------------------------------------------
# Values: probes.py holds the constants; this proves where each came from
# ---------------------------------------------------------------------------

def _probe_constants() -> dict:
    sys.path.insert(0, str(REPO))
    from recon.injection_points.core import probes
    return {"error": [probes.TEMPLATE_ERROR], "changed": list(probes.TEMPLATE_CHANGED),
            "wrappers": list(probes.WRAPPERS)}


def check_values(texts: dict, lists: Lists) -> dict:
    values = _probe_constants()
    go = dict(re.findall(r'^var (\w+) = "((?:[^"\\]|\\.)*)"', texts["tinja"], re.M))
    published = {name: re.sub(r"\\(.)", r"\1", text) for name, text in go.items() if not name.startswith("resp")}
    for value in values["error"] + values["changed"]:
        if value not in published.values():
            raise SystemExit(f"probes.py: {value!r} is not a value TInjA publishes")
        if value not in texts["table"].replace("\\\\", "\\").replace('\\"', '"') and \
                html.escape(value, quote=False) not in texts["table"]:
            lists.reject("Hackmanit/template-injection-table", value, "imported from TInjA; the table spells it differently")
    chosen = set(values["error"] + values["changed"])
    for name, text in sorted(published.items()):
        if text not in chosen:
            lists.reject("Hackmanit/TInjA", text, f"{name}: the four universal values already cover every engine tried")
    # A wrapper is a published expression with its text taken out: `{{7*7}}` -> `{{%s}}`.
    known = texts["patt_template"] + "\n".join(published.values())
    for wrapper in values["wrappers"]:
        # The variable name in Velocity's `#set($x=...)` is ours.
        opening = wrapper.replace("%%", "%").split("%s")[0].replace("$x=", "$")
        if opening not in known:
            raise SystemExit(f"probes.py: no published expression opens with {opening!r}")
    for needed, name in (("[$ne]", "patt_nosql"), ("*", "patt_ldap")):
        if needed not in texts[name]:
            raise SystemExit(f"{name}: {needed!r} is gone from the source")
    return values


def build() -> tuple:
    lists, texts, sources, licences = Lists(), {}, [], {}
    for source, path, kind in FILES:
        repo, commit, licence, licence_path = source
        text = fetch(source, path)
        texts[kind] = texts.get(kind, "") + text
        sources.append({"repo": repo, "commit": commit, "path": path, "licence": licence})
        if repo not in licences:
            licences[repo] = fetch(source, licence_path)
    readers = {
        "nuclei_sql": lambda t: read_nuclei(t, "sql"), "nuclei_xpath": lambda t: read_nuclei(t, "xpath"),
        "zap_sql": read_zap_sql, "zap_xpath": read_zap_xpath, "zap_ldap": read_zap_ldap,
    }
    counts = {}
    for kind, reader in readers.items():
        repo = NUCLEI[0] if kind.startswith("nuclei") else ZAP[0]
        rows = list(reader(texts[kind]))
        if not rows:
            raise SystemExit(f"{kind}: nothing read, the source changed its shape")
        counts[kind] = len(rows)
        for text, is_regex, family, engine in rows:
            lists.add(repo, text, is_regex, family, engine)
    for text in zap_xpath_disabled(texts["zap_xpath"]):
        lists.reject(ZAP[0], text, "off by default in ZAP: any failed XSLT step prints it")
    for text, family, engine in OWN_PATTERNS:
        lists.add("RedAmon", text, True, family, engine)
    for text, family, engine in OWN_LITERALS:
        lists.add("RedAmon", text, False, family, engine)
    values = check_values(texts, lists)
    document = {
        "sources": sorted(sources, key=lambda s: (s["repo"], s["path"])),
        "literals": sorted(lists.literals.values(), key=lambda r: (r["family"], r["text"])),
        "patterns": sorted(lists.patterns.values(), key=lambda r: (r["family"], r["regex"])),
        "values": values,
        "rejected": sorted(lists.rejected, key=lambda r: (r["source"], r["text"])),
    }
    return json.dumps(document, indent=1, ensure_ascii=False) + "\n", licences, counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="write nothing; fail when the file differs")
    args = parser.parse_args()
    text, licences, counts = build()
    document = json.loads(text)
    print(f"read {sum(counts.values())} entries {counts}: {len(document['literals'])} literals, "
          f"{len(document['patterns'])} patterns, {len(document['rejected'])} rejected")
    outputs = {CORE / "messages.json": text}
    outputs.update({CORE / "LICENSES" / (repo.replace("/", "_") + ".txt"): body for repo, body in licences.items()})
    if args.check:
        stale = [p.name for p, body in outputs.items() if not p.exists() or p.read_text(encoding="utf-8") != body]
        print("up to date" if not stale else f"differs: {', '.join(stale)}")
        return 1 if stale else 0
    for path, body in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
