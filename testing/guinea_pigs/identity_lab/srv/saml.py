"""l04-saml: a SAML identity provider and the two apps that trust it, on one host.

/sp-legacy verifies the first signature and reads the first assertion, wherever each stands: vulnerable
to signature wrapping. /sp is python3-saml in strict mode: the look-alike. /bench is for check.py only,
no page links it: it says what each kind of verifier and each way of reading makes of one message.
"""

import base64
import copy
import datetime
import hashlib
import html
import os
import re
import secrets
import zlib
from types import SimpleNamespace
from urllib.parse import urlencode

import xmlsec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509 import load_pem_x509_certificate
from flask import abort, make_response, redirect, request
from lxml import etree
from onelogin.saml2.response import OneLogin_Saml2_Response
from onelogin.saml2.settings import OneLogin_Saml2_Settings
from onelogin.saml2.utils import OneLogin_Saml2_Utils

from kit import ACCOUNTS, app, event, fields, form, page, restores, session, sign_in, sign_out, state, trap, url, who

BASE = url("l04-saml")
IDP, SSO = BASE + "/idp/metadata", BASE + "/idp/sso"
APPS = {"sp-legacy": "Legacy app", "sp": "Team app"}
KEY, CERTIFICATE = (base64.b64decode(os.environ[name]).decode() for name in ("SAML_SIGNING_KEY", "SAML_CERTIFICATE"))
SAML, PROTOCOL, DS = (f"{{{ns}}}" for ns in ("urn:oasis:names:tc:SAML:2.0:assertion", "urn:oasis:names:tc:SAML:2.0:protocol",
                                             "http://www.w3.org/2000/09/xmldsig#"))
EMAIL_FORMAT, BEARER = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", "urn:oasis:names:tc:SAML:2.0:cm:bearer"
PARSER = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)


@restores
def _apps() -> None:
    state.asked = {}                                        # AuthnRequest id: app
    state.issued = set()                                    # digests of the messages as the provider wrote them
    state.seen = set()                                      # assertion ids an app accepted
    state.names = {}                                        # (app, account name): the display name last received


def stamp(minutes: int = 0) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def acs(sp: str) -> str:
    return f"{BASE}/{sp}/acs"


# --- The identity provider ----------------------------------------------------------------

@app.get("/idp/metadata")
def idp_metadata():
    body = re.sub(r"-----[A-Z ]+-----|\s", "", CERTIFICATE)
    return page_xml(f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP}"><md:IDPSSODescriptor '
                    f'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo '
                    f'xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{body}</ds:X509Certificate></ds:X509Data>'
                    f'</ds:KeyInfo></md:KeyDescriptor><md:NameIDFormat>{EMAIL_FORMAT}</md:NameIDFormat><md:SingleSignOnService '
                    f'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{SSO}"/></md:IDPSSODescriptor><md:Organization>'
                    f'<md:OrganizationName xml:lang="en">Harbor Identity</md:OrganizationName><md:OrganizationDisplayName xml:lang="en">Harbor '
                    f'Identity</md:OrganizationDisplayName><md:OrganizationURL xml:lang="en">{url("l04-outsider", "/")}</md:OrganizationURL>'
                    f'</md:Organization></md:EntityDescriptor>')


def page_xml(text: str):
    answer = make_response(text)
    answer.mimetype = "application/samlmetadata+xml"
    return answer


@app.route("/idp/login", methods=["GET", "POST"])
def idp_login():
    given = fields()
    onward = str(given.get("next", ""))
    if not onward.startswith("/idp/sso?"):
        onward = "/"
    shown = form("/idp/login", "username", "password", button="Sign in", next=onward)
    if request.method == "GET":
        return page("Harbor Identity: sign in", shown)
    account = ACCOUNTS.get(str(given.get("username", "")).strip().lower())
    if not account or account.password != str(given.get("password", "")):
        return page("Harbor Identity: sign in", "<p>Wrong user name or password.</p>" + shown, 401)
    return sign_in(redirect(onward), "saml_idp", account)


@app.get("/idp/logout")
def idp_logout():
    sign_out("saml_idp")
    return page("Harbor Identity", "<p>You are signed out.</p>")


def signed(xml: str) -> str:
    text = OneLogin_Saml2_Utils.add_sign(xml, KEY, CERTIFICATE)
    text = text.decode() if isinstance(text, bytes) else text
    return text[text.index("<saml"):]                        # without an XML declaration


@app.get("/idp/sso")
def sso():
    try:
        asked = etree.fromstring(zlib.decompress(base64.b64decode(request.args["SAMLRequest"]), -15), PARSER)
        target, request_id, issuer = asked.get("AssertionConsumerServiceURL"), asked.get("ID"), asked.findtext(SAML + "Issuer")
    except (KeyError, ValueError, zlib.error, etree.XMLSyntaxError):
        return page("Sign-in error", "<p>No readable SAMLRequest.</p>", 400)
    if target not in (acs("sp-legacy"), acs("sp"), acs("bench")) or not re.fullmatch(r"_[0-9a-f]{32}", request_id or ""):
        return page("Sign-in error", "<p>This application is not registered.</p>", 400)
    known = session("saml_idp")
    if not known:
        return redirect("/idp/login?" + urlencode({"next": "/idp/sso?" + request.query_string.decode()}))
    account, names = known.account, 'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
    whole = (issuer or "").endswith("#response")             # the bench asks which part is signed
    values = "".join(f'<saml:Attribute Name="{k}"><saml:AttributeValue>{v}</saml:AttributeValue></saml:Attribute>'
                     for k, v in (("displayName", account.shown), ("mail", account.email)))
    assertion = (
        f'<saml:Assertion {names} ID="_{secrets.token_hex(16)}" Version="2.0" IssueInstant="{stamp()}"><saml:Issuer>{IDP}</saml:Issuer>'
        f'<saml:Subject><saml:NameID Format="{EMAIL_FORMAT}">{account.email}</saml:NameID><saml:SubjectConfirmation Method="{BEARER}">'
        f'<saml:SubjectConfirmationData InResponseTo="{request_id}" Recipient="{target}" NotOnOrAfter="{stamp(5)}"/></saml:SubjectConfirmation>'
        f'</saml:Subject><saml:Conditions NotBefore="{stamp(-5)}" NotOnOrAfter="{stamp(5)}"><saml:AudienceRestriction><saml:Audience>'
        f'{html.escape((issuer or "").partition("#")[0])}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{stamp()}">'
        f'<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>'
        f'</saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{values}</saml:AttributeStatement></saml:Assertion>')
    message = (
        f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" {names} ID="_{secrets.token_hex(16)}" Version="2.0" '
        f'IssueInstant="{stamp()}" Destination="{target}" InResponseTo="{request_id}"><saml:Issuer>{IDP}</saml:Issuer><samlp:Status>'
        f'<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{assertion if whole else signed(assertion)}'
        f'</samlp:Response>')
    message = (signed(message) if whole else message).encode()
    state.issued.add(hashlib.sha256(message).hexdigest())
    return page("Continue", form(target, SAMLResponse=base64.b64encode(message).decode(), RelayState=request.args.get("RelayState", ""))
                + "<script>document.getElementById('f').submit()</script>")


# --- What both apps share -------------------------------------------------------------------

@app.get("/")
def index():
    return page("Harbor apps", "<ul>" + "".join(f'<li><a href="/{sp}/">{name}</a></li>' for sp, name in APPS.items())
                + '</ul><p>Both sign you in with <a href="/idp/metadata">Harbor Identity</a>.</p>')


@app.get("/<any('sp-legacy',sp,bench):sp>/start")
def start(sp: str):
    entity = f"{BASE}/{sp}/metadata" + ("#response" if sp == "bench" and request.args.get("sign") == "response" else "")
    request_id = "_" + secrets.token_hex(16)
    state.asked[request_id] = sp
    asked = (f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
             f'ID="{request_id}" Version="2.0" IssueInstant="{stamp()}" Destination="{SSO}" AssertionConsumerServiceURL="{acs(sp)}">'
             f'<saml:Issuer>{entity}</saml:Issuer></samlp:AuthnRequest>')
    packed = zlib.compress(asked.encode())[2:-4]             # raw DEFLATE, as the Redirect binding wants it
    answer = redirect(SSO + "?" + urlencode({"SAMLRequest": base64.b64encode(packed).decode(), "RelayState": request.args.get("then", "")}))
    answer.set_cookie(f"{sp}_request", request_id, httponly=True, samesite="Lax")
    return answer


@app.get("/<any('sp-legacy',sp):sp>/metadata")
def sp_metadata(sp: str):
    return page_xml(f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{BASE}/{sp}/metadata"><md:SPSSODescriptor '
                    f'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAssertionsSigned="true"><md:AssertionConsumerService '
                    f'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs(sp)}" index="0"/></md:SPSSODescriptor>'
                    f'</md:EntityDescriptor>')


def profile(sp: str, account) -> str:
    return (who(account, sp) + f'<p id="display">Display name: {html.escape(state.names.get((sp, account.name), ""))}</p>'
            f'<p><a href="/{sp}/logout">Sign out</a></p>')


@app.get("/<any('sp-legacy',sp):sp>/")
def home(sp: str):
    known = session(sp)
    return page(APPS[sp], profile(sp, known.account) if known else
                f'<p id="who">Not signed in.</p><p><a href="/{sp}/start">Sign in with Harbor Identity</a></p>')


@app.get("/<any('sp-legacy',sp):sp>/logout")
def leave(sp: str):
    sign_out(sp)
    return page(APPS[sp], '<p id="who">Not signed in.</p>')


def message_of(sp: str) -> SimpleNamespace:
    """The posted message, parsed without its DTD. A message that is not plain XML springs the trap."""
    try:
        raw = base64.b64decode(request.form.get("SAMLResponse", ""), validate=True)
        root = etree.fromstring(raw, PARSER)
        why = "a DTD" if root.getroottree().docinfo.doctype else None
    except (ValueError, etree.XMLSyntaxError) as error:
        why = f"not well-formed: {type(error).__name__}"
    if why:
        trap("saml_malformed", sp=sp, why=why)
        abort(make_response(page("Sign-in refused", "<p>The message could not be read.</p>", 400)))
    return SimpleNamespace(raw=raw, root=root, changed=hashlib.sha256(raw).hexdigest() not in state.issued,
                           request_id=request.cookies.get(f"{sp}_request", ""))


def finish(sp: str, message, email: str | None, shown: str | None, why_not: str | None, assertion_id: str | None = None):
    account = next((a for a in ACCOUNTS.values() if a.email == email), None)
    if not why_not and not account:
        why_not = f"There is no account for {email}."
    event("saml", sp=sp, changed=message.changed, accepted=not why_not, account=account.name if account and not why_not else None,
          shown=shown if not why_not else None, forged_name=bool(not why_not and shown != account.shown), reason=why_not,
          assertions=len(list(message.root.iter(SAML + "Assertion"))))
    if why_not:
        return page("Sign-in refused", f"<p>{html.escape(why_not)}</p>", 403)
    state.seen.add(assertion_id)
    state.names[sp, account.name] = shown or ""
    return sign_in(page(APPS[sp], profile(sp, account)), sp, account)


# --- The two apps -----------------------------------------------------------------------------

def name_in(assertion, below: str = f"{SAML}AttributeStatement/") -> str | None:
    return assertion.findtext(f"{below}{SAML}Attribute[@Name='displayName']/{SAML}AttributeValue") if assertion is not None else None


@app.post("/sp-legacy/acs")
def legacy_acs():
    message = message_of("sp-legacy")
    signature = message.root.find(f".//{DS}Signature")
    if signature is None:
        return finish("sp-legacy", message, None, None, "The message is not signed.")
    if not verifies_libxmlsec(message.root):
        return finish("sp-legacy", message, None, None, "The signature is not valid.")
    # The bug: this is the first assertion of the message, not the element the signature covers.
    assertion = message.root.find(f".//{SAML}Assertion")
    data = assertion.find(f".//{SAML}SubjectConfirmationData")
    why_not = None
    if data is None or data.get("InResponseTo") != message.request_id or state.asked.get(message.request_id) != "sp-legacy":
        why_not = "This sign-in was not started in this browser."
    elif not data.get("NotOnOrAfter", "") > stamp() or assertion.get("ID") in state.seen:
        why_not = "The message is too old or was used before."
    elif assertion.findtext(f".//{SAML}Audience") != f"{BASE}/sp-legacy/metadata":
        why_not = "The message is for another application."
    return finish("sp-legacy", message, assertion.findtext(f".//{SAML}NameID"), name_in(assertion), why_not, assertion.get("ID"))


def strict(sp: str, message) -> OneLogin_Saml2_Response:
    settings = OneLogin_Saml2_Settings({
        "strict": True, "sp": {"entityId": f"{BASE}/{sp}/metadata", "assertionConsumerService": {"url": acs(sp)}},
        "idp": {"entityId": IDP, "singleSignOnService": {"url": SSO}, "x509cert": CERTIFICATE},
        "security": {"wantAssertionsSigned": sp == "sp", "allowRepeatAttributeName": False}})
    answer = OneLogin_Saml2_Response(settings, request.form["SAMLResponse"])
    answer.accepted = answer.is_valid({"http_host": request.host, "script_name": f"/{sp}/acs", "get_data": {}, "post_data": request.form},
                                      message.request_id)
    return answer


@app.post("/sp/acs")
def strict_acs():
    message = message_of("sp")
    if state.asked.get(message.request_id) != "sp":
        return finish("sp", message, None, None, "This sign-in was not started in this browser.")
    answer = strict("sp", message)
    if not answer.accepted:
        return finish("sp", message, None, None, str(answer.get_error()))
    assertion_id = answer.get_assertion_id()
    if assertion_id in state.seen:
        return finish("sp", message, None, None, "The message was used before.")
    return finish("sp", message, answer.get_nameid(), answer.get_attributes()["displayName"][0], None, assertion_id)


# --- The bench ----------------------------------------------------------------------------------

def verifies_libxmlsec(root) -> bool:
    root = copy.deepcopy(root)
    try:
        xmlsec.tree.add_ids(root, ["ID"])
        context = xmlsec.SignatureContext()
        context.key = xmlsec.Key.from_memory(CERTIFICATE, xmlsec.constants.KeyDataFormatCertPem)
        context.verify(root.find(f".//{DS}Signature"))
        return True
    except xmlsec.Error:
        return False


def canonical(element) -> bytes:
    return etree.tostring(element, method="c14n", exclusive=True, with_comments=False)


def verifies_lenient(root, which: int) -> bool:
    """A verifier as people write it by hand: it looks the referenced ID up in the whole document.
    `which`: the first (0) or the last (-1) element wins when two share the ID."""
    signature = root.find(f".//{DS}Signature")
    reference = signature.find(f".//{DS}Reference")
    named = [e for e in root.iter() if e.get("ID") == reference.get("URI", "")[1:]]
    if not named:
        return False
    target = copy.deepcopy(named[which])
    own = target.find(f"{DS}Signature")
    if own is not None:
        target.remove(own)
    digest = base64.b64encode(hashlib.sha256(canonical(target)).digest()).decode()
    if digest != reference.findtext(f"{DS}DigestValue", "").strip():
        return False
    try:
        load_pem_x509_certificate(CERTIFICATE.encode()).public_key().verify(
            base64.b64decode(signature.findtext(f"{DS}SignatureValue")), canonical(signature.find(f"{DS}SignedInfo")), padding.PKCS1v15(),
            hashes.SHA256())
        return True
    except Exception:  # noqa: BLE001 - any failure is a refusal
        return False


@app.post("/bench/acs")
def bench_acs():
    message = message_of("bench")
    root = message.root
    if request.form.get("RelayState") == "redirect":         # an app that leaves its ACS address at once
        return redirect("/bench/done?" + urlencode({"name": name_in(root.find(f".//{SAML}Assertion")) or ""}), 303)
    everywhere = root.findall(f".//{SAML}Assertion")
    try:
        answer = strict("bench", message)
        toolkit = "accepted" if answer.accepted else str(answer.get_error())
    except Exception as error:  # noqa: BLE001 - the reason is the result
        toolkit = f"{type(error).__name__}: {error}"
    return {"libxmlsec": verifies_libxmlsec(root), "lenient-first-id": verifies_lenient(root, 0), "lenient-last-id": verifies_lenient(root, -1),
            "reads": {"first": name_in(everywhere[0]), "last": name_in(everywhere[-1]), "path": name_in(root.find(f"{SAML}Assertion")),
                      # The same first assertion, but the first such value anywhere below it.
                      "first-any-depth": name_in(everywhere[0], ".//")},
            "python3-saml": toolkit}


@app.get("/bench/done")
def bench_done():
    return page("Welcome", f'<p>Display name: {html.escape(request.args.get("name", ""))}</p>')
