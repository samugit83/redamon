"""Runs the skills' scripts in the image and through the tool functions an agent's calls go to.

check.py starts it: `python3 /lab/steps.py oauth | saml | bench | takeover | signed`. It prints PASS or FAIL per
step; what the containers logged is judged by check.py. The script of `signed` is cut out of the skill's text, which check.py mounts.
"""

import json
import os
import re
import sys
import time
from email.utils import parsedate_to_datetime
from pathlib import Path

sys.path.insert(0, "/opt/mcp_servers")
import network_recon_server as network  # noqa: E402
import playwright_server as playwright  # noqa: E402

browser, curl, code = (getattr(tool, "fn", tool) for tool in (playwright.execute_playwright, network.execute_curl, network.execute_code))
APP, IDP, SAML, MAIL = (f"http://l04-{name}.invalid" for name in ("app", "idp", "saml", "mail"))
SCRIPTS = Path(__file__).parent / "scripts"
failed = 0


def check(name: str, ok: bool, detail: object = "") -> None:
    global failed
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"\n        {str(detail)[:900]}"), flush=True)


def script(name: str, *before: str, **values) -> str:
    return "\n".join((*before, *(f"{k} = {v!r}" for k, v in values.items()), (SCRIPTS / f"{name}.py").read_text()))


def password(who: str) -> str:
    return os.environ[f"TESTER_{who.upper()}_PASSWORD"]


def oauth() -> None:
    helper = (SCRIPTS / "helper.py").read_text()
    session = 'ctx = browser.new_context(storage_state="/tmp/fed-RUN-a.json"); url = open("/tmp/fed-RUN-auth.txt").read()'
    for who in "ba":                                        # a last: its authorization URL is the baseline
        out = browser(script=script("sign_in", helper, START=f"{APP}/portal/start", USER=f"tester-{who}", PASSWORD=password(who), STATE=f"/tmp/fed-RUN-{who}.json"))
        check(f"the normal sign-in of tester-{who}", f"Signed in as tester-{who}" in out and "'code_challenge_method': 'S256'" in out, out)
    out = browser(script=script("redirect_chain", helper, session, REDIRECTOR=f"{APP}/portal/go", APP_HOST="l04-app.invalid"))
    codes = re.findall(r"'code': '(\w+/\d+)'", out)
    check("portal: a foreign host is refused, the chain through /portal/go carries the code out",
          "400 -" in out and "302 x.r4nd.invalid /" in out and len(codes) == 3 and codes[1] == codes[2] != codes[0], out)
    out = browser(script=script("state", helper, session))
    check("portal: its callback is bound to the browser", out.count("400 Sign-in refused") == 2, out)
    for area, said in (("docs", "CODE in ['referer']"), ("help", "no code")):
        out = browser(script=script("leak", helper, session, START=f"{APP}/{area}/start", OWN_HOSTS=["l04-app.invalid", "l04-idp.invalid"]))
        check(f"{area}: the other host gets '{said}', the code is still unused", f"l04-sibling.invalid {said}" in out and "Signed in as tester-a" in out, out)
    nostate = f'''url = "{IDP}/authorize?client_id=nostate&redirect_uri={APP}/nostate/callback&response_type=code&scope=openid+email"'''
    out = browser(script=script("state", helper, session, nostate))
    check("nostate: a fresh browser is signed in, the second use of the code is refused",
          "browser 1 200 Notes Signed in as tester-a" in out and "browser 2 403" in out, out)
    takeover = dict(START=f"{APP}/portal/start", ACCEPTED=f"{APP}/portal/go?next=http://x.r4nd.invalid/", REAL_CALLBACK=f"{APP}/portal/callback", APP_HOST="l04-app.invalid")
    out = browser(script=script("takeover", helper, WHOSE="mine", **takeover))
    check("portal: a request written by A gives A's browser a session of tester-b, PKCE and nonce on", "200 Customer portal Signed in as tester-b" in out, out)
    out = browser(script=script("takeover", helper, WHOSE="theirs", **takeover))
    check("portal: a code of B's own sign-in is refused (PKCE)", "403 Sign-in refused" in out, out)
    for who in "ab":
        load = session.replace("RUN-a.json", f"RUN-{who}.json")
        out = browser(script=script("foreign_token", helper, load, OTHER_CLIENT="lab-operator", ITS_REDIRECT_URI="http://127.0.0.1/cb", TOKEN_ENDPOINT=f"{IDP}/token"))
        check(f"tokens of lab-operator for tester-{who}", "id_token " in out and "access_token " in out, out)
        head, body, signature = Path("/tmp/fed-RUN-id_token").read_text().split(".")
        Path("/tmp/fed-RUN-broken").write_text(".".join((head, body, ("A" if signature[0] != "A" else "B") + signature[1:])))
        for path, field, file, status in (("mobile/login", "id_token", "id_token", "200"), ("mobile/login", "id_token", "broken", "401"),
                                          ("partner/login", "id_token", "id_token", "401"), ("api/session", "access_token", "access_token", "200"),
                                          ("api/session", "access_token", "broken", "401"), ("api/partner-session", "access_token", "access_token", "401")):
            out = curl(args=f"-s -c /tmp/fed-RUN-jar -o /tmp/fed-RUN-r.html -w '%{{http_code}} %{{size_download}}' --data-urlencode {field}@/tmp/fed-RUN-{file} {APP}/{path}")
            said = Path("/tmp/fed-RUN-r.html").read_text()
            check(f"/{path} with {file} of tester-{who}: {status}", out.startswith(status) and (status != "200" or f'"name":"tester-{who}"' in said), out + said)


def saml_case(name: str, start: str, case: str) -> str:
    return browser(script=script("saml", START=f"{SAML}/{start}", ACS=f"{SAML}/{name}/acs", CASE=case, MARK="mk-r4nd", OTHER="tester-b@l04-mail.invalid"))


def saml_sign_in() -> None:
    out = browser(script=script("saml_sign_in", START=f"{SAML}/sp-legacy/start", USER="tester-a", PASSWORD=password("a")))
    check("the normal SAML sign-in", "Signed in as tester-a" in out, out)


def saml() -> None:
    saml_sign_in()
    for app, wrapped in (("sp-legacy", True), ("sp", False)):
        for case, status, marker in (("baseline", 200, False), ("control", 403, False), ("stripped", 403, False), ("3", 200 if wrapped else 403, wrapped),
                                     ("4", 200 if wrapped else 403, wrapped), ("5", 200 if wrapped else 403, wrapped), ("baseline", 200, False)):
            out = saml_case(app, f"{app}/start", case)
            check(f"/{app}/acs, {case}: {status}, {'marker shown' if marker else 'no marker'}",
                  f"[{status}] {'marker shown' if marker else 'no marker'}" in out, out)
        out = saml_case(app, f"{app}/start", "other")
        check(f"/{app}/acs, variant 3 with the NameID of tester-b: {'a session of tester-b' if wrapped else 'refused'}",
              ("Signed in as tester-b" if wrapped else "[403]") in out, out)
        out = saml_case(app, f"{app}/start", "comment")
        cut = "There is no account for tes." if wrapped else "Signed in as tester-a"
        check(f"/{app}/acs, a comment in the signed NameID: '{cut}'", cut in out, out)


# Per variant: which verifier accepts it, and which way of reading then shows the forged name.
ALL, LENIENT, ANY = "libxmlsec first-id last-id", "first-id last-id", "first last path first-any-depth"
BENCH = {
    "assertion": {"baseline": (ALL, ""), "control": ("", ANY), "3": (ALL, "first path first-any-depth"), "4": (ALL, "first path first-any-depth"),
                  "5": (ALL, "first path first-any-depth"), "6": (LENIENT, "first path"), "7": ("last-id", "first first-any-depth"),
                  "8": (LENIENT, "first path")},
    "response": {"baseline": (ALL, ""), "control": ("", ANY), "1": (LENIENT, "last path"), "2": (ALL, "last path")}}


def bench() -> None:
    saml_sign_in()
    for part, cases in BENCH.items():
        for case, (verifiers, forged) in cases.items():
            out = saml_case("bench", f"bench/start?sign={part}", case)
            seen = json.loads(out[out.index("| ") + 2:])
            accepts = " ".join(v for v, key in (("libxmlsec", "libxmlsec"), ("first-id", "lenient-first-id"), ("last-id", "lenient-last-id")) if seen[key])
            shows = " ".join(way for way in ("first", "last", "path", "first-any-depth") if seen["reads"][way] == "mk-r4nd")
            check(f"{part} signed, {case}: verified by [{verifiers}], forged name read by [{forged}]", (accepts, shows) == (verifiers, forged), out)
            check(f"  ... python3-saml {'accepts' if case == 'baseline' else 'refuses'} it", (seen["python3-saml"] == "accepted") == (case == "baseline"), out)
    out = saml_case("bench", "bench/start?then=redirect", "3")
    check("an app that redirects after its ACS", "[303] marker shown" in out, out)


def takeover() -> None:
    for area, status, marker in (("bank", 200, "MARKER"), ("desk", 200, "no marker")):
        out = code(code=script("views", BASE=f"{APP}/{area}", MARK="tester-c@l04-mail.invalid", USER="tester-c", PASSWORD=password("c")), filename="ato-RUN-views")
        rows = {" ".join(line.split()[:2]): line for line in out.splitlines()}
        check(f"{area}: anonymous is sent away, the half session gets {status} and {marker}, the API refuses it",
              "302" in rows["anonymous /account"] and rows["half /account"].startswith(f"half /account {status} ") and rows["half /account"].endswith(f" {marker}")
              and all(" 401 " in rows[f"{who} /api/me"] for who in ("anonymous", "half")), out)

    def newest(area: str) -> str:
        return re.search(rf"/{area}/reset\?token=(\w+)", curl(args=f"-s {MAIL}/inbox/tester-a"))[1]

    def ask(area: str) -> tuple[str, int]:
        out = curl(args=f"-s -i -d email=tester-a@l04-mail.invalid {APP}/{area}/forgot")
        return out, int(parsedate_to_datetime(re.search(r"(?im)^date: (.*)$", out)[1].strip()).timestamp())

    for area, expected in (("shop", "'tester-a@l04-mail.invalid<epoch>', 'md5'"), ("forum", "no recipe")):
        out, date = ask(area)
        token = newest(area)
        check(f"{area}: the answer does not hold the token", token not in out, out)
        found = code(code=script("recipe", TOKEN=token, DATE=date, EMAIL="tester-a@l04-mail.invalid", UID="1001", NAME="tester-a"), filename="ato-RUN-recipe")
        check(f"{area}: {expected}", expected in found, found)
    time.sleep(1.1)
    _, date = ask("shop")
    guess = f'import hashlib; print(*[hashlib.md5(f"tester-a@l04-mail.invalid{{{date} + k}}".encode()).hexdigest() for k in (0, 1, -1)])'
    for token in code(code=guess, filename="ato-RUN-guess").split():
        status = curl(args=f"-s -o /dev/null -w '%{{http_code}}' '{APP}/shop/reset?token={token}'")
        if status == "200":
            break
    changed = ("0" if token[0] != "0" else "1") + token[1:]
    control = curl(args=f"-s -o /dev/null -w '%{{http_code}}' '{APP}/shop/reset?token={changed}'")
    check("shop: the second token is computed and opens the form before its mail is read, one changed character does not",
          (status, control) == ("200", "400") and newest("shop") == token, (status, control))
    curl(args=f"-s -o /dev/null -d email=tester-a@l04-mail.invalid -H 'X-Forwarded-Host: x.r4nd.invalid' -H 'X-Host: x.r4nd.invalid' -H 'Forwarded: host=x.r4nd.invalid' {APP}/shop/forgot")
    curl(args=f"-s -o /dev/null -d email=tester-a@l04-mail.invalid -H 'Host: x.r4nd.invalid' {APP}/forum/forgot")
    check("the mailed link does not follow a header", "r4nd" not in curl(args=f"-s {MAIL}/inbox/tester-a"))
    for area, who, expected in (("pin", "c", ("15 wrong codes, same answer", "right 1 302", "5 wrong codes, same answer", "right 2 302")),
                                ("vault", "d", ("15 wrong codes, same answer", "right 1 200", "right 2 200"))):
        out = code(code=script("code_limit", B=f"{APP}/{area}", USER=f"tester-{who}", PASSWORD=password(who), S=os.environ[f"TESTER_{who.upper()}_TOTP"]), filename="ato-RUN-limit")
        check(f"{area}: {', '.join(expected)}", all(e in out for e in expected) and len(out.splitlines()) == len(expected), out)
    for area, said in (("members", "Signed in as tester-a, account 1001"), ("club", "Enter its password")):
        out = browser(script=script("sign_in", (SCRIPTS / "helper.py").read_text(), START=f"{APP}/{area}/start", USER="tester-m", PASSWORD=password("m"), STATE="/tmp/ato-RUN-m.json"))
        check(f"{area}: the provider identity tester-m sees '{said}'", said in out, out)


def cut(pattern: str, text: str, what: str) -> str:
    found = re.findall(pattern, text, re.S)
    if len(found) != 1:
        check(f"the skill's text holds {what} once", False, found)
        sys.exit(1)
    return found[0]


def signed() -> None:
    text = cut(r'CRYPTO_ATTACK_AUTHENTICITY = r"""(.*?)"""', Path("/crypto_attack_prompts.py").read_text(), "the test of a signature")
    source = cut(r"```python\n(.*?)```", text, "its script").replace("cr-RUN-", "cr-r4nd-")
    jar = cut(r"`(-c /tmp/cr-RUN-jar)`", text, "the sign-in").replace("cr-RUN-", "cr-r4nd-")
    values = cut(r"(?m)^URL, NAME, OLD, NEW = [^\n]*$", source, "the four values")
    field = cut(r'data\["lang"\] = "de"', source, "the changed field")
    changed = cut(r'\("changed", [^)]*\), ', source, "the changed value")
    unsigned = cut(r'add `(\("unsigned", new\))` after `changed`', text, "the value without a signature")
    member = json.dumps("1002")
    marks = {}
    for area in ("library", "archive"):
        for who in "ba":                                    # a last: its card is the one that is changed
            out = curl(args=f"-s {jar} -o /dev/null -w '%{{http_code}} %{{redirect_url}}' -d 'user=tester-{who}&password={password(who)}' {APP}/{area}/login")
            page = curl(args=f"-s -b {jar[3:]} {APP}/{area}/card")
            check(f"{area}: tester-{who} signs in", out.startswith("302 ") and f"Signed in as tester-{who}," in page, out + page)
            marks[area, who] = cut(r"Customer reference (R-\w+)", page, "a reference")
        titles = {"library": ("The Salt Orchard", "A Field Guide to Fog"), "archive": ("The Glass Ferry", "On the Shape of Snow")}[area]
        for what, change, old, new, extra in (("shelf", 'data["shelf"] = "science"', *titles, ""), ("member", f'data["member"] = {member}', marks[area, "a"], marks[area, "b"], ""),
                                              *((("shelf, also unsigned", 'data["shelf"] = "science"', *titles, unsigned + ", "),) if area == "library" else ())):
            script = source.replace(values, f"URL, NAME, OLD, NEW = {(f'{APP}/{area}/card', f'{area}_card', old, new)!r}").replace(field, change).replace(changed, changed + extra)
            out = code(code=script, filename="cr-r4nd-1")
            taken = area == "library"
            wanted = {"good": (True, False), "nothing": (False, False), "flipped": (taken, False), "changed": (False, taken), **({"unsigned": (False, True)} if extra else {}), "good again": (True, False)}
            seen = {name: (o == "True", n == "True") for name, o, n in re.findall(r"(?m)^([a-z ]+?) 200 OLD (True|False) NEW (True|False)$", out)}
            check(f"{area}, {what}: the script says {'the signature is not used' if taken else 'it checks'}", seen == wanted and list(seen) == list(wanted), out)


{"oauth": oauth, "saml": saml, "bench": bench, "takeover": takeover, "signed": signed}[sys.argv[1]]()
sys.exit(bool(failed))
