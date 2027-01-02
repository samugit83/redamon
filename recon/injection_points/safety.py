"""What this module may request, and which kind of value it may carry.

No setting lifts a rule of this file. A page or field refused here is stored as
``skipped`` with the reason, so an operator sees what was not looked at.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit

from recon.helpers.ai_signal_catalog import is_ai_prompt_param, is_ai_rag_path, match_ai_path
from recon.helpers.resource_enum.classification import _name_words
from recon.helpers.url_leaks import inspect_url
from recon.injection_points.collect import OBSERVED, QUERY, Field, Target
from recon.injection_points.core.probes import NARROW, WIDENING
from recon.route_exposure import seeds
from recon.route_exposure.harvest import as_served, base_of, unsafe_reason

#: A route that ends in one of these only reads: a value that matches more rows
#: shows more rows. In any other POST it could change them all.
READ_WORDS = frozenset("search filter find query lookup list autocomplete suggest browse".split())
#: `/cart/add-to-list` ends in one of them and writes all the same.
_WRITE_WORDS = seeds.STATE_CHANGING_TOKENS | frozenset(
    "add append archive assign clear copy create edit import insert mark merge move new post publish put patch "
    "register rename replace save set store submit subscribe sync update upload".split())

#: Whole path words of a page that talks to a model; the catalog knows no `/api/assistant`.
_AI_WORDS = frozenset("assistant chatbot copilot llm gpt ai".split())

_PASSWORD = frozenset("password passwd pwd passphrase".split())
_PAYMENT = frozenset("card cvv cvc csc ccv iban creditcard cardnumber ccnumber ccnum ccno ccexp".split())
_CSRF = re.compile(r"csrf|xsrf|nonce|verificationtoken|authenticity_?token", re.IGNORECASE)

#: A field with one of these names tells the page what to do, and its value says what.
_ACTION_NAMES = frozenset("action act do cmd command op operation task mode method func function event verb".split())
_ACTS = seeds.STATE_CHANGING_TOKENS | {"put", "patch"}

#: inspect_url's reasons that hold for a page of the live site too.
_USES_UP = frozenset({"one_time_link", "state_changing", "web_shell", "unparseable", "unjudged"})

#: unsafe_reason's word -> the reason a field stores.
_PATH_REASON = {"state_changing": "state_changing", "auth": "login",
                "template": "out_of_scope", "static": "out_of_scope"}


def reads_only(path: str) -> bool:
    """The last word of a path says that the page only looks something up."""
    last = (path or "").rstrip("/").rsplit("/", 1)[-1]
    if "%" in last:
        return False            # the server reads another word than we do
    words = seeds.tokens(re.sub(r"\.[A-Za-z]{2,5}$", "", last))
    return bool(words) and words[-1] in READ_WORDS and not _WRITE_WORDS & set(words)


def tiers(method: str, path: str) -> frozenset:
    if method == "GET" or (method == "POST" and reads_only(path)):
        return frozenset({NARROW, WIDENING})
    return frozenset({NARROW})


def is_ai_endpoint(target: Target) -> bool:
    """Every test value would be a paid model call, and a chatbot may act on it.

    The path is read here as well: the operator can switch the stored labels off."""
    label = target.ai_interface_type
    if (label and label != "non-llm") or target.ai_rag or target.ai_chat:
        return True
    path = as_served(target.path)
    if match_ai_path(path) or is_ai_rag_path(path):
        return True
    words = {w for segment in path.split("/") for w in seeds.tokens(segment)}
    return bool(words & _AI_WORDS) and any(is_ai_prompt_param(f.name) for f in target.fields.values())


def acts(target: Target) -> bool:
    """`?action=delete`, `_method=PUT`, a button "Delete": the path says nothing, the
    request changes something all the same."""
    if target.changes_state:
        return True
    fields = [f.value for f in target.fields.values() if names_an_action(f.name)]
    # Every contact form has a button "Send"; the switch for form tests covers those.
    buttons = [text for button in target.buttons for text in button]
    return (any(set(seeds.tokens(text)) & _ACTS for text in fields)
            or any(set(seeds.tokens(text)) & _ACTS - {"send"} for text in buttons))


def names_an_action(name: str) -> bool:
    return bool(set(_name_words(name)) & _ACTION_NAMES)


def _form_reason(target: Target) -> str:
    for field in target.fields.values():
        parts = _name_words(field.name)
        # `cc_number` is `ccnumber`.
        words = {*parts, *(a + b for a, b in zip(parts, parts[1:]))}
        if field.input_type == "password" or words & _PASSWORD:
            return "login"
        if field.input_type == "file":
            return "file_upload"
        if _CSRF.search(field.name) or (field.hidden and "token" in words):
            return "csrf"
        if words & _PAYMENT:
            return "payment"
    return "multipart" if target.body_format == "multipart" else ""


def is_one_time_link(target: Target) -> bool:
    """Opening the address uses it up: an invitation, a reset, a confirmation. From an
    archive any secret in it is somebody's; from the live crawl it is our own session."""
    seen = [(f.name, f.value) for f in target.fields.values() if f.position == QUERY and f.value_from == OBSERVED]
    found = inspect_url(target.url + ("?" + urlencode(seen) if seen else ""))
    return found["quarantined"] if target.archive_only else bool(_USES_UP & set(found["reasons"]))


def skip_reason(target: Target, guard) -> str:
    """Why no request goes to this page, "" when one may. ``guard`` is the run's
    scope guard: url -> bool."""
    reason = unsafe_reason(target.path)
    if reason:
        return _PATH_REASON.get(reason, "out_of_scope")
    if is_one_time_link(target) or acts(target):
        return "state_changing"
    if is_ai_endpoint(target):
        return "ai_endpoint"
    if target.unread and (target.method == "POST"
                          or any(f.hidden and names_an_action(f.name) for f in target.fields.values())):
        return "form_unread"
    if target.method not in ("GET", "POST"):
        return "method"
    if target.declared_only and target.method != "GET":
        return "declared_only"
    if target.is_form or target.method == "POST":
        reason = _form_reason(target)
        if reason:
            return reason
    if target.method == "POST" and target.body_format not in ("form", "json"):
        return "format_unknown"
    return "" if guard(target.url) else "out_of_scope"


def may_open(url: str, guard) -> bool:
    """May this address be asked for as it is: the same rules as for a page under test."""
    base = base_of(url)
    if not base:
        return False
    parts = urlsplit(url)
    fields = {(name, QUERY): Field(name, QUERY, value, OBSERVED)
              for name, value in parse_qsl(parts.query, keep_blank_values=True)}
    return not skip_reason(Target(base, parts.path or "/", "GET", fields=fields), guard)
