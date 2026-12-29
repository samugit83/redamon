"""What of a chain finding's text may be copied onto the agent's own Vulnerability.

A ChainFinding's raw fields are stripped for readers below Raw data
(stepContent.ts), but a Vulnerability {source: "agent"} is read by every Read
holder: the graph, the board, the report, MCP and the export, and it survives
the session's delete. Masking credentials shape by shape in free
text fails both ways: a new shape leaks, and a proof line that only looks like
one (sqlmap's `-p id`, an `/etc/passwd` read, an auth-bypass payload) is
destroyed. So the writer decides per sighting, not per substring:

- A sighting that bears a credential never has its free text copied. The board
  gets a title built from the structured fields, a fixed sentence and no
  evidence; the username is not written either. The ChainFinding keeps the
  full text in the session, where it was always readable.
- Any other sighting keeps its text. Only known passwords are masked, in every
  spelling, then the token shapes of cypherfix_triage.evidence.
  redact_secret_shapes, which is not changed here: the review bundle's hash is
  built on it. The known passwords come from structured fields, never guessed
  from text: the ones the analysis itself named, and the ones recorded earlier
  in the same chat (another step's exploit, the run's accumulated credentials),
  of which the weak ones are dropped (`strong_earlier_secrets`). A password
  recovered only after a finding was promoted does not re-mask the text that
  finding already stored; only later sightings are masked with it.

The detector errs on the side of templating. A false positive costs a finding
its prose on the board; a false negative leaks a credential to every reader.
"""
from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence
from urllib.parse import quote, quote_plus, unquote, unquote_plus

from cypherfix_triage.evidence import redact_secret_shapes

MASK = "[REDACTED]"
#: What the board shows instead of a credential-bearing sighting's text.
CREDENTIAL_DESCRIPTION = (
    "The RedAmon agent used or recovered credentials for this service; the values are kept out of the "
    "Priority Board. The evidence is in the session that found it."
)
#: A dump's rows are as sensitive as a credential, and routinely hold some.
EXFILTRATION_DESCRIPTION = (
    "The RedAmon agent exfiltrated data from this service; the data is kept out of the Priority Board. "
    "The evidence is in the session that found it."
)
#: The same, for a caller that has no structured fields to build a title from.
CREDENTIAL_WITHHELD = "[credential details withheld]"

#: Always templated, whatever the text says.
CREDENTIAL_FINDING_TYPES = frozenset({"credential_found", "data_exfiltration"})
CREDENTIAL_WEAKNESSES = frozenset({"default_credentials", "weak_credentials", "credential_exposure"})

#: Below this length, or a common word, a known secret is masked and looked for
#: only as a whole word: "ab" or "admin" matched inside every word would shred
#: the text and template every finding.
_SHORT = 4
_COMMON = frozenset({
    "admin", "administrator", "root", "user", "test", "guest", "password", "pass", "passwd",
    "tomcat", "oracle", "postgres", "mysql", "default", "changeme", "letmein", "welcome",
    "manager", "toor", "qwerty", "secret", "login", "true", "false", "null", "none", "empty",
})

#: A password recorded EARLIER in the chat (another step's exploit, the run's
#: accumulated credentials) is dropped, neither masked nor a template trigger,
#: when it is weak (`_weak`: short, a common word, all digits) or, below this
#: length, a plain lowercase word (`_looks_secret` fails: `shadow`, `monkey`).
#: Such a default also appears in proof lines that have nothing to do with it
#: (`/admin/item.php`, `root:x:0:0`, a port), and masking it there would blank
#: an unrelated finding. A short value that looks like a password (`Summer1`,
#: `abc123`, `Xk9#mQ2`) is kept. The current analysis's own passwords keep the
#: looser rule: they belong to the finding at hand.
EARLIER_SECRET_MIN_LENGTH = 8


def strong_earlier_secrets(values) -> List[str]:
    """The earlier-in-the-chat passwords strong enough to mask; the rest are dropped."""
    kept: List[str] = []
    for value in values or ():
        text = str(value or "").strip()
        if not text or text in kept or _weak(text):
            continue
        if len(text) < EARLIER_SECRET_MIN_LENGTH and not _looks_secret(text):
            continue
        kept.append(text)
    return kept


_KW = r"(?:password|passwd|passphrase|pwd)"
_CREDENTIAL_TOOLS = re.compile(r"(?i)\b(?:hydra|medusa|ncrack|sshpass|crackmapexec|nxc|evil-winrm|mysql|mariadb)\b")
#: The detector's signals, each a credential on its own. Not `passwd` after a
#: slash (an /etc/passwd read is the canonical RCE and LFI proof) nor a form or
#: query field named password (`&password=' OR '1'='1` is an injection payload).
_SIGNALS = (
    # password: x / password=x / password is x / password for admin: x / pwd: x / pass=x
    re.compile(r"(?i)(?<![/&?\w.\-\"'])(?:" + _KW + r"|pass)\b(?:[^\S\n]+\w+){0,2}[^\S\n]*"
               r"(?:[:=]|\bis\b|\bwas\b)"),
    # DB_PASSWORD=x, MYSQL_ROOT_PASSWORD=x, $db_pass = 'x', AWS_SECRET=x
    re.compile(r"(?i)(?<![a-z0-9_])[a-z0-9_]*_(?:password|passwd|pass|pwd|secret)\b[^\S\n]*[:=]"),
    # a column of a dumped table or CSV: `| password |`, `id,username,password`, `(…, password_hash)`
    re.compile(r"(?im)(?:^|[,|\t(])[^\S\n]*(?:user_)?(?:pass(?:word|wd)?|passwd|pwd)(?:_?hash)?[^\S\n]*"
               r"(?=[,|\t)]|$)"),
    re.compile(r"(?i)(?<!\S)--pass(?:word|wd)?\b"),
    re.compile(r"(?<!\S)-U[^\S\n]+\S+%\S"),                       # smbclient -U user%pass
    re.compile(r"(?i)(?<!\S)-u[^\S\n]+['\"]?(?![a-z][\w+.-]*://)[^\s:'\"/]+:[^\s'\"]"),   # curl -u user:pass
    re.compile(r"(?:^|[\s>])PASS[^\S\n]+\S", re.M),               # FTP
    re.compile(r"\bAUTH[^\S\n]+\S"),                               # Redis
    re.compile(r"(?i)\bcommunity[^\S\n]+string\b"),               # SNMP
    re.compile(r"(?i)\b[a-z][\w+.-]*://[^/\s:@]+:[^/\s]*@"),      # user:password@ in a URL
    re.compile(r"(?i)\b(?:hashcat|john)\b"),
    re.compile(r"(?m)^[^\S\n]*[0-9a-fA-F]{16,}:\S"),              # a cracked hash:plain line
    re.compile(r"\$(?:1|2[aby]?|5|6|y|apr1|P|H)\$[./\w]{2,}"),      # a crypt(3) or phpass hash
    re.compile(r"(?im)^[^\s:]+:\d+:[0-9a-f]{32}:[0-9a-f]{32}:::"),    # a secretsdump NTLM line
)
#: password "x" / pass Winter2024! with no separator: a credential when the
#: value is quoted or looks like a password (`password reset` does not).
_KEYWORD_VALUE = re.compile(r"(?i)(?<![/&?\w.-])(?:" + _KW + r"|pass)[^\S\n]+"
                            r"(?P<value>\"(?:\\.|[^\"\\\n])+\"|'(?:\\.|[^'\\\n])+'|\S+)")
#: A form or query field named password, and a quoted JSON or dict key: a
#: credential only when the value is a real one. An injection payload
#: (`&password=' OR '1'='1`, `{"password":{"$ne":null}}`) or a dummy (`b`, `x`)
#: is the proof of a different flaw.
_FORM_FIELD = re.compile(r"(?i)[&?](?:password|passwd|pass|pwd)=(?P<value>[^&\s]*)")
_QUOTED_KEY = re.compile(r"(?i)[\"'](?:" + _KW + r"|pass)[\"'][^\S\n]*:[^\S\n]*"
                         r"(?P<q>[\"'])(?P<value>(?:\\.|(?!(?P=q))[^\\\n])*)(?P=q)")
#: A cloud or API secret assigned a value (`"SecretAccessKey":"…"`, `SECRET_KEY='…'`,
#: `"session_token":"…"`). The key ends at the secret word, so
#: `secretsmanager:GetSecretValue` is not one.
_SECRET_KEY = re.compile(r"(?i)(?<![a-z0-9])(?:[a-z0-9]+[_-])*"
                         r"(?:secret(?:[_-]?access)?(?:[_-]?key)?|client[_-]?secret|api[_-]?key|private[_-]?key"
                         r"|access[_-]?token|auth[_-]?token|session[_-]?token)"
                         r"[\"']?[^\S\n]*[:=][^\S\n]*[\"']?(?P<value>[^\s\"',;}]+)")
#: The bare word, except where it names no credential: a CORS header or
#: option, and a proof that something answers without one.
_CREDENTIAL_WORD = re.compile(r"(?i)\b(?:credentials?|creds)\b")
_NO_CREDENTIAL_BEFORE = re.compile(r"(?i)(?:allow-|\b(?:without|no|missing|any)[^\S\n]+)$")
_NO_CREDENTIAL_AFTER = re.compile(r"(?i)^[\"']?[^\S\n]*[:=][^\S\n]*[\"']?(?:include|same-origin|omit|true|false)\b")
_INJECTION = re.compile(r"(?i)['\"(){}]|--|/\*|\bunion\b[^\S\n]+select\b"
                        r"|\b(?:or|and)\b[^\S\n]+\S+[^\S\n]*=|\$(?:ne|gt|lt|regex|where)\b")
#: user:secret@host, as psexec and the impacket tools take it.
_AT_PAIR = re.compile(r"(?<![\w/@:.-])[\w.+-]{1,64}:(?P<secret>[^\s@'\"/]+)@[\w\[]")
#: A credential tool's password flag; sqlmap's `-p id` or nmap's `-p 22` is not one.
_TOOL_P_FLAG = re.compile(r"(?<!\S)-p(?:[^\S\n]+|(?=[^\s-]))\S")
#: A pair is a credential only beside a word that says so, and only when its
#: secret looks like one (`alg:none` or `role:admin` beside "valid" does not).
_PAIR_WORD = re.compile(r"(?i)\b(?:cracked|dumped|valid|found|success(?:ful)?|logged|accepted|decod(?:e|es|ed))\b"
                        r"|(?i:(?<![/\w])login(?![.?\w]))")       # login, never /login, login.php, login?x
_COLON_PAIR = re.compile(r"(?<![\w/@.:\\-])(?P<user>[\w.@+-]{1,64}):(?![/\\:\s])(?P<secret>\S+)")
#: The secret is read in a lookahead, so matches overlap: in a chain
#: (`dumped -> svc -> Svc.Pass.77`) the first pair must not consume the user
#: of the next one as its secret.
_SLASH_PAIR = re.compile(r"(?<![\w/.:@-])['\"]?[\w.@+-]{1,64}['\"]?[^\S\n]+/[^\S\n]+['\"]?(?=(?P<secret>[^\s'\"/]+))")
_ARROW_PAIR = re.compile(r"(?<![\w/.-])[\w.@+-]{1,64}[^\S\n]*->[^\S\n]*(?=(?P<secret>\S+))")
#: A quoted user:secret (a passphrase may hold spaces), and the default pair
#: whose secret is its user (admin:admin, tomcat:tomcat).
_QUOTED_PAIR = re.compile(r"(?P<q>['\"])[\w.@+-]{1,64}:(?!//)(?!\d{1,5}(?P=q))(?:\\.|(?!(?P=q))[^\\\n])+(?P=q)")
_SAME_PAIR = re.compile(r"(?<![\w/@.:-])(?P<user>[A-Za-z][\w.-]{2,63}):(?P=user)\b")
_PASSWD_ENTRY = re.compile(r"^[x*!]?:?\d+:\d+:")      # root:x:0:0:..., an /etc/passwd line
_PORTISH = re.compile(r"^\d{1,5}(?:[/,)\]]|$)")
_DIGESTS = frozenset({"md5", "sha", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3",
                      "blake2b", "blake2s", "crc32"})

_WEAKNESS_LABELS = {
    "sqli": "SQL injection", "nosqli": "NoSQL injection", "cmdi": "Command injection",
    "rce": "Remote code execution",
    "ssti": "Server-side template injection", "ssrf": "Server-side request forgery",
    "xxe": "XML external entity", "lfi": "Local file inclusion", "rfi": "Remote file inclusion",
    "path_traversal": "Path traversal", "deserialization": "Insecure deserialization",
    "file_upload": "Unrestricted file upload", "auth_bypass": "Authentication bypass",
    "idor": "Insecure direct object reference", "broken_access_control": "Broken access control",
    "xss": "Cross-site scripting", "open_redirect": "Open redirect", "csrf": "Cross-site request forgery",
    "cors_misconfig": "CORS misconfiguration", "jwt_weakness": "JWT weakness",
    "default_credentials": "Default credentials", "weak_credentials": "Weak credentials",
    "credential_exposure": "Credential exposure", "sensitive_file": "Sensitive file exposure",
    "info_disclosure": "Information disclosure", "misconfiguration": "Misconfiguration",
    "request_smuggling": "HTTP request smuggling", "cache_poisoning": "Web cache poisoning",
    "takeover": "Subdomain takeover", "dos": "Denial of service",
}
_TYPE_LABELS = {
    "credential_found": "Credentials found", "exploit_success": "Successful credential attack",
    "access_gained": "Access gained with credentials", "data_exfiltration": "Data exfiltration",
}


@dataclass(frozen=True)
class CleanText:
    title: str
    description: str
    evidence: str
    credential_bearing: bool


def is_credential_finding(finding_type, weakness) -> bool:
    return (str(finding_type or "").strip().lower() in CREDENTIAL_FINDING_TYPES
            or str(weakness or "").strip().lower() in CREDENTIAL_WEAKNESSES)


def _looks_secret(value: str) -> bool:
    """A value with a digit, a symbol or mixed case, or a long one; a plain
    lowercase word (`none`, `admin`) is a label, not a password."""
    value = value.strip(".,;:)]}'\"")
    return bool(value) and (bool(re.search(r"[\d\W_]", value)) or value != value.lower() or len(value) >= 10)


def _credential_pair(line: str) -> bool:
    if not _PAIR_WORD.search(line):
        return False
    if _QUOTED_PAIR.search(line) or _SAME_PAIR.search(line):
        return True
    for match in _COLON_PAIR.finditer(line):
        user, secret = match.group("user"), match.group("secret")
        if (re.fullmatch(r"[\d.]+", user) or user.lower() in _DIGESTS or _PORTISH.match(secret)
                or _PASSWD_ENTRY.match(secret) or not _looks_secret(secret)):
            continue
        return True
    # `-> Welcome back` or `-> Dashboard` is a page, not a password: an arrow
    # or slash pair needs a digit or a symbol in its secret.
    return any(re.search(r"[\d\W_]", m.group("secret").strip(".,;:)]}'\""))
               and not _PORTISH.match(m.group("secret"))
               for pattern in (_SLASH_PAIR, _ARROW_PAIR) for m in pattern.finditer(line))


def has_credential_signal(text) -> bool:
    """The narrow text detector: a credential keyword with a value, a password
    flag of a credential tool, a protocol's password command, a URL's
    user:password, a cracked-hash line, or a user:secret pair beside a word
    like "cracked", "valid" or "login"."""
    text = str(text or "")
    if any(signal.search(text) for signal in _SIGNALS):
        return True
    for match in _CREDENTIAL_WORD.finditer(text):
        if not (_NO_CREDENTIAL_BEFORE.search(text[:match.start()])
                or _NO_CREDENTIAL_AFTER.match(text[match.end():])):
            return True
    for pattern in (_FORM_FIELD, _QUOTED_KEY, _SECRET_KEY):
        for match in pattern.finditer(text):
            value = unquote_plus(match.group("value"))
            if not value or _INJECTION.search(value) or not _looks_secret(value):
                continue
            # A JWT or a cloud key the token shapes already mask keeps its
            # sighting's text (the masked value, beside its alg:none proof).
            if pattern is _SECRET_KEY and redact_secret_shapes(value) != value:
                continue
            return True
    for match in _KEYWORD_VALUE.finditer(text):
        value = match.group("value")
        if value[0] in "'\"" or (re.search(r"[\d\W_]", value.strip(".,;:)]}")) or value != value.lower()):
            return True
    if any(not m.group("secret").isdigit() and _looks_secret(m.group("secret")) for m in _AT_PAIR.finditer(text)):
        return True
    for line in text.split("\n"):
        if _CREDENTIAL_TOOLS.search(line) and _TOOL_P_FLAG.search(line):
            return True
        if _credential_pair(line):
            return True
    return False


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def _forms(value: str) -> set:
    """A secret as a text may spell it: quoted, escaped, JSON or URL encoded."""
    forms = {value, _unescape(value), unquote(value), unquote_plus(value), quote(value, safe=""),
             quote(quote(value, safe=""), safe=""), quote_plus(value), html.escape(value, quote=True),
             json.dumps(value)[1:-1], value.replace("'", "\\'"), value.replace('"', '\\"'),
             re.sub(r"([^\w\s])", r"\\\1", value)}
    return {f for f in forms if f and f.strip() and f not in MASK}


def _weak(value: str) -> bool:
    return len(value) < _SHORT or value.lower() in _COMMON or value.isdigit()


def _secret_forms(secrets: Iterable) -> list:
    forms = set()
    for secret in secrets or ():
        if secret is not None and str(secret).strip():
            forms |= _forms(str(secret).strip())
    return sorted(forms, key=len, reverse=True)


def _pattern(form: str):
    return re.compile(r"(?<!\w)" + re.escape(form) + r"(?!\w)") if _weak(form) else None


def contains_known_secret(text, secrets: Iterable) -> bool:
    text = str(text or "")
    for form in _secret_forms(secrets):
        pattern = _pattern(form)
        if (pattern.search(text) if pattern else form in text):
            return True
    return False


def mask_known_secrets(text, secrets: Iterable) -> str:
    out = str(text or "")
    for form in _secret_forms(secrets):
        pattern = _pattern(form)
        out = pattern.sub(MASK, out) if pattern else out.replace(form, MASK)
    return out


def is_credential_bearing(texts: Sequence, *, finding_type="", weakness="", credential_attack=False,
                          known_secrets: Iterable = ()) -> bool:
    joined = "\n".join(str(t or "") for t in texts)
    return (is_credential_finding(finding_type, weakness) or credential_attack is True
            or contains_known_secret(joined, known_secrets) or has_credential_signal(joined))


def location_label(base_url: str = "", host: str = "", port: Optional[int] = None) -> str:
    """scheme://host[:port], else host:port, else host."""
    if base_url:
        return base_url
    if not host:
        return ""
    shown = f"[{host}]" if ":" in host else host
    return f"{shown}:{port}" if port else shown


def credential_title(category: str = "", finding_type: str = "", location: str = "") -> str:
    label = (_WEAKNESS_LABELS.get(str(category or "").lower())
             or _TYPE_LABELS.get(str(finding_type or "").lower())
             or "Finding involving credentials")
    return f"{label} on {location}" if location else label


#: redact_secret_shapes reads `passwd: x` as an assignment, so "read
#: /etc/passwd: root:x:0:0:..." loses the proof. A path's file name is not a
#: password: it is set aside while the token shapes run.
_PASSWD_PATH = re.compile(r"(?<=/)passwd\b")
_PASSWD_PLACEHOLDER = "\ue000\ue001"


def _token_shapes(text: str) -> str:
    if _PASSWD_PLACEHOLDER in text:
        return redact_secret_shapes(text)
    shielded = _PASSWD_PATH.sub(_PASSWD_PLACEHOLDER, text)
    return redact_secret_shapes(shielded).replace(_PASSWD_PLACEHOLDER, "passwd")


def clean_finding_text(title, description, evidence, *, finding_type="", weakness="", category="",
                       credential_attack=False, known_secrets: Iterable = (), location="") -> CleanText:
    """The title, description and evidence the board may show for one sighting."""
    secrets = list(known_secrets or ())
    if is_credential_bearing([title, description, evidence], finding_type=finding_type, weakness=weakness,
                             credential_attack=credential_attack, known_secrets=secrets):
        exfiltrated = str(finding_type or "").strip().lower() == "data_exfiltration"
        return CleanText(credential_title(category or weakness, finding_type, location),
                         EXFILTRATION_DESCRIPTION if exfiltrated else CREDENTIAL_DESCRIPTION, "", True)
    return CleanText(*(_token_shapes(mask_known_secrets(t, secrets))
                       for t in (title, description, evidence)), False)


def redact_finding_texts(texts: Sequence, *, known_secrets: Iterable = (), credentials: bool = False) -> List[str]:
    """`texts` as the board may show them when there are no structured fields to
    build a title from: every one withheld when they bear a credential."""
    texts = [str(t or "") for t in texts]
    if credentials or is_credential_bearing(texts, known_secrets=known_secrets):
        return [CREDENTIAL_WITHHELD for _ in texts]
    return [_token_shapes(mask_known_secrets(t, known_secrets)) for t in texts]


def redact_finding_text(text, *, known_secrets: Iterable = (), credentials: bool = False) -> str:
    return redact_finding_texts([text], known_secrets=known_secrets, credentials=credentials)[0]
