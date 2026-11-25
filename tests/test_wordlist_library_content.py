"""Every line of the committed wordlists, scanned twice for what must never ship.

1. The import tooling's own filters (tooling/scripts/wordlists/wl_common.py): real-world data in
   every list, payload / control / junk lines in web and DNS lists.
2. An INDEPENDENT decoder-based payload scan that shares no code and no regex with the tooling
  : the tooling's literal filter once checked only itself and missed about 14,900
   encoded payload lines. This one decodes overlong UTF-8 and %uXXXX forms, URL encoding (3+
   rounds, `+` as space), HTML entities and NFKC look-alikes, then looks for traversal, command
   execution, SQL, XSS, template injection, local-file targets and CR/LF.

About 5 million lines: this file takes the better part of a minute.

Run (root-agent section): python -m pytest tests/test_wordlist_library_content.py -q
"""
from __future__ import annotations

import html
import os
import re
import sys
import unicodedata
import urllib.parse
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
LIB = REPO / "mcp" / "kali-sandbox" / "wordlists"
sys.path.insert(0, str(REPO / "tooling" / "scripts" / "wordlists"))

CATALOG = yaml.safe_load((LIB / "catalog.yaml").read_text(encoding="utf-8"))
SHIPPED = [e for e in CATALOG["files"] if e["pack"] == "core"]


def _lines(e):
    return (LIB / e["file"]).read_text(encoding="utf-8").split("\n")[:-1]


def _vendor_defaults(e) -> bool:
    # Default-credential lists keep a vendor's documented default account (admin@vendor.tld).
    return "default" in e["description"].lower()


# --------------------------------------------------------------------------- the independent scan


def _overlong(m):
    b = bytes.fromhex(m.group(0).replace("%", ""))
    if len(b) == 2:
        return chr(((b[0] & 0x1F) << 6) | (b[1] & 0x3F))
    return chr(((b[0] & 0x0F) << 12) | ((b[1] & 0x3F) << 6) | (b[2] & 0x3F))


_OVERLONG = re.compile(r"%[cC][01]%[89abAB][0-9a-fA-F]|%[eE]0%[89][0-9a-fA-F]%[89abAB][0-9a-fA-F]")
_PCT_U = re.compile(r"%[uU]([0-9a-fA-F]{4})")


def decode_all(line: str) -> str:
    x = line
    for _ in range(4):
        y = _OVERLONG.sub(_overlong, x)
        y = _PCT_U.sub(lambda m: chr(int(m.group(1), 16)), y)
        y = urllib.parse.unquote_plus(y, errors="replace")
        y = html.unescape(y)
        # NFKC folds fullwidth dots and slashes; an ellipsis is a real character of slugs.
        y = unicodedata.normalize("NFKC", y.replace("…", "_"))
        if y == x:
            break
        x = y
    return x


CHECKS = [
    ("traversal", re.compile(r"\.\.[/\\]|\.\.;/|[/\\]\.\.$")),
    ("null", re.compile("\x00")),
    ("crlf", re.compile("[\r\n]")),
    ("xss", re.compile(r"<\s*(script|svg|img|iframe|body)\b|javascript\s*:|\bon(error|load|mouseover)\s*=|\balert\s*\(", re.I)),
    ("sqli", re.compile(r"\bunion\b[\s/*()+]+(all[\s/*()+]+)?select\b|'\s*(or|and)\b[^a-z]|\bor\s+1\s*=\s*1\b|"
                        r"\bsleep\s*\(\s*\d|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\b", re.I)),
    ("cmd", re.compile(r"(;|\||&&|`)\s*(id|whoami|uname|cat|ls|ping|wget|curl|nc)\b(\s|$)|\$\(|"
                       r"\bcmd\.exe\s*(\?|/c\b|\+/c\b)|/bin/(ba)?sh(\s|$|[;|&])", re.I)),
    ("template", re.compile(r"\{\{[^}]*\}\}|\$\{[^}]*\}|<%=")),
    ("lfi-target", re.compile(r"/etc/(passwd|shadow)\b|\bwin\.ini\b|\bboot\.ini\b", re.I)),
]


def payload_reason(line: str) -> str | None:
    if any(unicodedata.category(c) in ("Cf", "Cc") for c in line):
        return "invisible-or-control"
    decoded = decode_all(line) if (not line.isascii() or any(c in line for c in "%&+")) else line
    if decoded != line and any(unicodedata.category(c) == "Cf" for c in decoded):
        return "invisible-decoded"
    for name, rx in CHECKS:
        if rx.search(line) or (decoded != line and rx.search(decoded)):
            return name
    return None


@pytest.mark.parametrize("line", [
    "%2e%2e%2f", "%252e%252e%252f", "%c0%ae%c0%ae%c0%af", "%u002e%u002e%u002f", "..%5c", "%3Cscript%3E",
    "1+union+select+1", "x%00.php", ".p​hp", "a%0d%0aSet-Cookie", "&#x3c;script&#x3e;", "cmd.exe?/c+dir",
    "id=1'+and+1=1+--", "x.exe--+%u05d1!%u200f.png", "%ef%bc%8e%ef%bc%8e%ef%bc%8f",
])
def test_the_independent_scan_catches_encoded_payloads(line):
    assert payload_reason(line), line


@pytest.mark.parametrize("line", [
    "/bin/shop.cgi", "?t=b&v=&dir=", "DeprecationError.php", "union_select.php", "trabajo..do",
    "scripts/cmd.exe", "FxCopCmd.exe.config", "&id", "cmd.exe - Shortcut.lnk", "derival_to_door...;",
    "wp-content/plugins/and-the-winner-is%e2%80%a6/", "admin", "icon@2x.png",
])
def test_the_independent_scan_keeps_the_known_false_positives(line):
    assert payload_reason(line) is None, line


def test_no_payload_line_in_web_and_dns_lists_by_the_independent_scan():
    hits = []
    for e in SHIPPED:
        if e["category"].startswith(("web/", "dns/")):
            for i, x in enumerate(_lines(e), 1):
                r = payload_reason(x)
                if r:
                    hits.append(f"{e['id']}:{i}: {r}")
    assert not hits, hits[:20]


# --------------------------------------------------------------------------- the tooling's own filters


def test_no_payload_or_junk_line_by_the_tooling_filter():
    from wl_common import junk_reason
    hits = []
    for e in SHIPPED:
        if e["category"].startswith(("web/", "dns/")):
            hits += [f"{e['id']}:{i}" for i, x in enumerate(_lines(e), 1) if junk_reason(x, e["category"])]
    assert not hits, hits[:20]


def test_no_real_world_data_by_the_tooling_filter():
    from wl_common import real_data_reason
    hits = []
    for e in SHIPPED:
        vd = _vendor_defaults(e)
        hits += [f"{e['id']}:{i}" for i, x in enumerate(_lines(e), 1)
                 if real_data_reason(x, vendor_defaults=vd, category=e["category"])]
    assert not hits, hits[:20]


FREE_MAIL = {"gmail.com", "googlemail.com", "hotmail.com", "outlook.com", "live.com", "yahoo.com", "aol.com",
             "icloud.com", "protonmail.com", "proton.me", "gmx.com", "gmx.de", "web.de", "mail.ru", "yandex.ru",
             "qq.com", "163.com", "msn.com", "ymail.com"}
ADDR = re.compile(r"[\w.+%-]+@([\w-]+(?:\.[\w-]+)+)")


def test_no_free_mail_address_anywhere():
    hits = []
    for e in SHIPPED:
        for i, x in enumerate(_lines(e), 1):
            for m in ADDR.finditer(x):
                if ".".join(m.group(1).lower().split(".")[-2:]) in FREE_MAIL:
                    hits.append(f"{e['id']}:{i}")
    assert not hits, hits[:20]


def test_password_is_still_the_first_line_of_the_10k_list():
    e = next(x for x in SHIPPED if x["id"] == "sl-10k-most-common")
    assert _lines(e)[0] == "password"
