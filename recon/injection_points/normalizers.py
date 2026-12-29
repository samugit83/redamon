"""The ``combined_result["injection_point_scan"]`` payload: flat values and
string lists only, and nothing random or read from a hidden field.

``family`` names a finding and makes its id; the class and the engine may
become known only in a later scan and never do.
"""

from __future__ import annotations

from recon.injection_points import classify
from recon.injection_points.collect import Field, Target
from recon.route_exposure.signals import mask_text
from recon.serialized_scan.normalizers import safe_snippet

SOURCE = "injection_point_scan"
MAX_FIELDS = 5000
MAX_FINDINGS = 1000
MAX_EVIDENCE = 120
JEV_SOURCE = "jev_classifier"

SSRF = "ssrf"
NAME_ONLY = "name_only"
CONFIDENCE_NAME_ONLY = 0.3
CONFIDENCE_ARCHIVED = 0.2
ARCHIVED_NOTE = "Seen only in web archives; the page may no longer exist."

#: The findings recon proves by itself; everything else is a lead.
PROVEN = {"open_redirect": "low", "verbose_error": "low"}

#: One fixed label per family: the Scan Timeline recognises a finding by its name.
FAMILY_LABELS = {
    "query": "Possible query injection (SQL, XPath or similar)",
    "nosql": "Possible NoSQL injection",
    "ldap": "Possible LDAP injection",
    "template": "Possible template injection",
    SSRF: "Possible SSRF",
    "redirect": "Open redirect",
    "error": "Error page with internal details",
}

_REASON_TEXT = {
    classify.NAME: "its name",
    classify.VALUE_IS_URL: "its value, a web address",
    classify.DECLARED_URL: "the API specification, which declares a web address",
    classify.ROUTE: "the page it belongs to",
}


def finding_name(family: str, field_name: str, method: str, where: str = "value") -> str:
    place = "in a field name," if where == "name" else "in field"
    return f'{FAMILY_LABELS[family]} {place} "{field_name}" ({method})'


def build_finding(target: Target, field: Field, *, family: str, injection_class: str, proof: str,
                  confidence: float, description: str, where: str = "value", engine: str = "",
                  payload: str = "", evidence: str = "", subtype: str = "") -> dict:
    return {
        "source": SOURCE,
        "family": family,
        "name": finding_name(family, field.name, target.method, where),
        "description": description,
        "injection_class": injection_class,
        "severity": PROVEN.get(injection_class, "info"),
        "needs_agent_confirmation": injection_class not in PROVEN,
        "confidence": round(float(confidence), 2),
        "injection_engine": engine,
        "injection_proof": proof,
        "injection_payload": payload,
        "injection_field": field.name,
        "injection_position": field.position,
        "injection_where": where,
        "injection_subtype": subtype,
        "evidence_snippet": evidence,
        "baseurl": target.baseurl,
        "path": target.path,
        "http_method": target.method,
    }


def ssrf_lead(target: Target, field: Field, jev_fetch: int | None = None) -> dict:
    because = [_REASON_TEXT[r] for r in field.hint_reasons]
    because = ", ".join(because[:-1]) + " and " + because[-1]
    text = (f"The server may fetch the address given in this field: {because} say so. "
            "Nothing was sent to test it.")
    if target.archive_only:
        text += " " + ARCHIVED_NOTE
    lead = build_finding(
        target, field, family=SSRF, injection_class="ssrf", proof=NAME_ONLY,
        confidence=CONFIDENCE_ARCHIVED if target.archive_only else CONFIDENCE_NAME_ONLY,
        description=text, subtype=classify.subtype(field, target))
    if jev_fetch is not None:
        lead.update(injection_jev_fetch=jev_fetch, injection_jev_source=JEV_SOURCE)
    return lead


#: What was sent, what happened, what stays unknown; one text per proof, so that the same
#: finding reads the same after every scan.
_PROOF_TEXT = {
    "error_message": "A value with {trigger} made the page show a known error message, every time; a harmless "
                     "value never did. How far the input can be used is not known.",
    "boolean": "A condition that is always true and one that is always false, added to the value, gave two "
               "different pages, three times in a row. Which data can be reached is not known.",
    "pair": "One {single} changed the page and {paired} did not, every time. This is how an input that is part "
            "of a query behaves; the query itself was not seen.",
    "operator": "A 'not equal' operator in place of the value gave another page than an 'equal' operator, "
                "every time. Which data can be reached is not known.",
    "wildcard": "A lone * found entries and an ordinary symbol did not, every time, and a letter spelled as only "
                "a directory filter reads it found what the letter finds. The filter itself was not seen.",
    "evaluated": "The server did a multiplication written in template syntax, twice with different numbers. "
                 "What else the template can do is not known.",
    "redirected": "The page sends visitors to any address given in this field.",
    "error_page": "A broken value makes the server show its framework's own error page, with internal details.",
}
_IN_SCRIPT = " Both were written in JavaScript, as a MongoDB $where condition reads them."
_TRIGGERS = {"ldap": ("a parenthesis", "parenthesis", "an escaped one"),
             "template": ("template signs", "template sign", "an escaped one")}


def tested_finding(target: Target, field: Field, lead, where: str) -> dict:
    """A core.tester.Lead as a finding. The page's own text is masked and cut."""
    trigger, single, paired = _TRIGGERS.get(lead.family, ("a quote", "quote", "two quotes"))
    return build_finding(
        target, field, family=lead.family, injection_class=lead.injection_class, proof=lead.proof,
        confidence=lead.confidence, where=where, engine=lead.engine, payload=lead.payload,
        evidence=safe_snippet(mask_text(lead.evidence), MAX_EVIDENCE),
        description=_PROOF_TEXT[lead.proof].format(trigger=trigger, single=single, paired=paired)
        + (_IN_SCRIPT if lead.engine == "javascript" else ""))


def field_entry(target: Target, field: Field, result: str = "", reason: str = "", tested_at: str = "",
                note: tuple | None = None) -> dict:
    """What the graph learns about one field. ``result`` is left out when no
    test was switched on, so an earlier one is kept. ``note`` is Jev's reading of an
    unexplained break, (kind, confidence): it goes with the result, never alone."""
    entry = {
        "baseurl": target.baseurl, "path": target.path, "method": target.method,
        "position": field.position, "name": field.name, "type": field.type, "category": field.category,
        "hidden": field.hidden, "hints": list(field.hints), "hint_reasons": list(field.hint_reasons),
    }
    if result:
        entry.update(result=result, reason=reason, tested_at=tested_at)
        if note:
            entry.update(jev_error=note[0], jev_error_confidence=note[1])
    return entry


def build_result(*, findings: list = (), fields: list = (), endpoints: list = (), posts: list = (), services: list = (),
                 summary: dict | None = None, error: str = "") -> dict:
    findings, fields, posts = list(findings), list(fields), list(posts)
    base = {
        "targets": 0, "fields": len(fields), "tested": 0, "quiet": 0, "reacted": 0, "blocked": 0,
        "skipped": {}, "requests_sent": 0, "posts_sent": 0, "soap_services": len(services), "messages_loaded": True,
        "names_dropped": 0, "format_unknown": 0, "started_at": "", "finished_at": "",
    }
    base.update(summary or {})
    leads = sum(1 for f in findings if f["needs_agent_confirmation"])
    base.update(leads=leads, findings=len(findings) - leads, posts_sent=sum(p["posts_sent"] for p in posts),
                fields_cut=max(0, len(fields) - MAX_FIELDS), findings_cut=max(0, len(findings) - MAX_FINDINGS),
                error=error)
    return {"summary": base, "findings": findings[:MAX_FINDINGS], "fields": fields[:MAX_FIELDS],
            "endpoints": list(endpoints), "posts": posts, "services": list(services)}
