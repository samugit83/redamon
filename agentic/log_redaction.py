# Two copies of this file must stay byte-identical: agentic/log_redaction.py
# (edit this one) and recon_orchestrator/log_archive/redaction.py (copy it over).
# tests/test_log_redaction_copies.py fails when they differ.
"""Secret redaction for log text, shared by the agent and the orchestrator.

The agent's logging filter runs every record through `redact_text`. The
orchestrator runs scan detail through it after the run, because scanners write
that detail raw. Standard library only: the copy runs in the orchestrator image.

It works on plain text. Redact a JSON document value by value before encoding
it: a token shape that abuts a closing quote takes the quote with it.
"""
import re

# The log archive's meta records which version redacted a file, so bump this
# whenever the patterns change.
REDACTION_VERSION = 2

_REDACTED = "[REDACTED]"

# Headers whose whole value is a credential.
_SECRET_HEADER = r"(?:proxy-authorization|authorization|set-cookie|cookie)"

# A value already reduced to the marker and nothing else, so a second pass (or
# a record the agent redacts twice) leaves it alone instead of taking the rest
# of the line.
_ONLY_THE_MARKER = r"(?![ \t]*" + re.escape(_REDACTED) + r"[ \t]*(?:['\"\r\n]|\\[rn]|$))"

# A value runs to the end of its line or to a JSON-escaped line break, so in a
# dumped HTTP request the next header survives. A backslash escape is taken
# whole, and no character can start both alternatives, so a long run of
# backslashes costs linear time, not exponential.
_LINE_VALUE = r"(?:\\(?![rn])[^\r\n]|[^\\\r\n])+"


def _quoted_value(quote_group: str) -> str:
    """`_LINE_VALUE` that also stops at the unescaped quote held by `quote_group`."""
    return r"(?:\\(?![rn])[^\r\n]|(?!(?P=%s))[^\\\r\n])+" % quote_group


# A pattern with a `keep` group keeps that text and replaces only the rest, so a
# reader still sees which header or element was removed.
_REDACT_PATTERNS = [
    # The header patterns come first: an earlier pattern would turn part of a
    # header's value into the marker and leave the rest of it in clear.
    # A header that opens a quoted token: curl's -H 'Cookie: a=1; b=2', or
    # "Authorization: Basic ..." in an argv list. The value ends at the closing
    # quote, so the quote and the rest of the command survive.
    re.compile(
        r"(?i)(?P<keep>(?P<q>['\"])[ \t]*" + _SECRET_HEADER + r"[ \t]*:[ \t]*)"
        + _quoted_value("q")
    ),
    # The same header as a quoted key with a quoted value: a headers dict or
    # JSON object, {'Cookie': 'a=1', 'Accept': '*/*'}.
    re.compile(
        r"(?i)(?P<keep>(?P<q>['\"])" + _SECRET_HEADER + r"(?P=q)[ \t]*:[ \t]*(?P<v>['\"]))"
        + _quoted_value("v")
    ),
    # A bare Cookie or Set-Cookie line. Its value holds spaces and semicolons
    # (a=1; b=2, Expires=Wed, 21 Oct ...), so only the line's end bounds it.
    # After a JSON-escaped line break ("\r\nCookie:") there is no word boundary.
    re.compile(
        r"(?i)(?P<keep>(?:\b|(?<=\\[rn]))(?:set-)?cookie[ \t]*:" + _ONLY_THE_MARKER + r"[ \t]*)"
        + _LINE_VALUE
    ),
    # A bare Basic credential, which the Bearer and key=value patterns miss (the
    # scheme word is too short). Its token is base64, a closed shape, so the
    # match stops with it and the rest of the line survives. A token glued to a
    # character base64 cannot hold ("auth-disabled", "<from-vault>") is a word,
    # not a credential, and is left alone.
    re.compile(
        r"(?i)(?P<keep>(?:\b|(?<=\\[rn]))(?:proxy-)?authorization[ \t]*:[ \t]*basic[ \t]+)"
        r"[A-Za-z0-9+/]+={0,2}(?=[\s'\"`,;.|)\]}>\\]|$)"
    ),
    # GMP credentials: python-gvm's debug log carries the authenticate and
    # create_credential commands. XML text cannot hold a raw "<".
    re.compile(r"(?i)(?P<keep><(?:password|login)(?:\s[^<>]*)?>)[^<\r\n]+"),
    re.compile(r"gh[posru]_[A-Za-z0-9]{20,}"),                    # GitHub PAT / OAuth
    # A private plugin's access key: whole, so the repositories it opens go with its token.
    re.compile(r"rdmk1\.[A-Za-z0-9_-]+\.github_pat_[A-Za-z0-9_]+"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),                  # fine-grained PAT
    re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),                        # OpenAI-style keys
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),                 # Slack tokens
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}"),             # Bearer <token>
    # header/kv value. It skips a value that is already the marker: its class
    # takes quotes, so it would eat the closing quote the header patterns kept.
    re.compile(r"(?i)(authorization|api[-_]?key|x-api-key|token)\s*[:=](?!\s*"
               + re.escape(_REDACTED) + r")\s*[^\s,;]{6,}"),
    re.compile(r"https?://[^/\s:@]+:[^/\s@]+@"),                  # user:pass@ in URLs (x-access-token:...@)
    re.compile(r"AKIA[0-9A-Z]{16}"),                             # AWS access key id
    re.compile(r"tvly-[A-Za-z0-9_\-]{16,}"),                     # Tavily search key
    re.compile(r"AIza[A-Za-z0-9_\-]{30,}"),                      # Google / Gemini key
    re.compile(r"xai-[A-Za-z0-9]{20,}"),                         # xAI (Grok) key
    re.compile(r"apikey_[A-Za-z0-9]{16,}_[A-Za-z0-9]{16,}"),     # TypeSafe (Jev) key
    # ProjectDiscovery Cloud key: what vulnx sends upstream, opaque and long.
    re.compile(r"(?i)\bpdcp[-_]?(?:api[-_]?)?key\s*[:=]\s*[^\s,;\"']{8,}"),
]


def _replacement(pat: "re.Pattern[str]") -> str:
    return r"\g<keep>" + _REDACTED if "keep" in pat.groupindex else _REDACTED


def _redact_text(text: str) -> str:
    for pat in _REDACT_PATTERNS:
        text = pat.sub(_replacement(pat), text)
    return text


def redact_text(text: str) -> str:
    """Public secret-scrubber. Used by session_log to redact event field values
    BEFORE json.dumps, so the JSONL stream stays valid JSON (the line-level
    RedactingFilter can eat a trailing quote/brace when a token shape abuts it)."""
    return _redact_text(text)
