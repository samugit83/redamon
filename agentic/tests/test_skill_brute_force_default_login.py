"""brute_force_credential_guess: the documented default login of one product, and when no login is sent at all.

The command lines are cut out of the prompt and run with curl and bash against model logins on this machine: a wrong
edit of the text calls a honeypot vulnerable here, or locks an account of the model, and not a real one.
"""

import itertools
import json
import re
import secrets
import shlex
import subprocess
import sys
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl

import pytest

_AGENTIC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_AGENTIC))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

from prompts import classification, skill_parts  # noqa: E402
from prompts import brute_force_credential_guess_prompts as brute  # noqa: E402
from prompts.stealth_rules import STEALTH_MODE_RULES  # noqa: E402
from prompts import build_attack_path_behavior  # noqa: E402
from record_skill_golden import ALL_ON, ALL_TOOLS, SKILLS, render_workflow  # noqa: E402
from test_focus_rules import HOST_CHECK, deep_think, think  # noqa: E402

SKILL = "brute_force_credential_guess"
RULE, CHECK, OFF = (brute.BRUTE_FORCE_DEFAULT_CREDENTIALS, brute.BRUTE_FORCE_DEFAULT_CREDENTIALS_CHECK,
                    brute.BRUTE_FORCE_DEFAULT_CREDENTIALS_OFF)
TEXTS = {"default_credentials": RULE, "default_credentials_check": CHECK, "default_credentials_off": OFF}


#: Every number of the check outside its command lines: a longer series would bring a new one.
NUMBERS = ["1", "10", "1392", "2", "200", "3", "30", "4", "429", "5", "95"]


def flat(text):
    return " ".join(text.split())


def render(settings, tools=ALL_TOOLS):
    return render_workflow(SKILL, settings, tools, False, [], SKILLS)


def shown(settings, tools=ALL_TOOLS):
    parts = render(settings, tools)
    return [name for name, text in TEXTS.items() if text in parts]


# =============================================================================
# When each text shows
# =============================================================================
@pytest.mark.parametrize("stealth,forbidden,phase,curl", list(itertools.product(
    (True, False), ([], ["exploitation"], ["brute_force"], ["dos"]), ("post_exploitation", "exploitation", "informational"), (True, False))))
def test_the_rule_and_exactly_one_of_check_and_off(stealth, forbidden, phase, curl):
    may = curl and not stealth and not {"exploitation", "brute_force"} & set(forbidden) and phase != "informational"
    tools = [t for t in ALL_TOOLS if curl or t != "execute_curl"]
    assert shown({**ALL_ON, "STEALTH_MODE": stealth, "ROE_FORBIDDEN_CATEGORIES": forbidden, "ROE_MAX_SEVERITY_PHASE": phase}, tools) == [
        "default_credentials", "default_credentials_check" if may else "default_credentials_off"]


@pytest.mark.parametrize("enabled,lockout,hydra", list(itertools.product((True, False), repeat=3)))
def test_the_gate_of_the_branch_is_as_before(enabled, lockout, hydra):
    tools = [t for t in ALL_TOOLS if hydra or t != "execute_hydra"]
    want = hydra and (not enabled or lockout)
    assert bool(render({"ROE_ENABLED": enabled, "ROE_ALLOW_ACCOUNT_LOCKOUT": lockout}, tools)) == want
    assert (shown({"ROE_ENABLED": enabled, "ROE_ALLOW_ACCOUNT_LOCKOUT": lockout}, tools) != []) == want


def test_place_and_sizes():
    ids = [p.part_id for p in skill_parts.parts_of(SKILL)]
    assert ids == ["tools", "wordlist_guidance", *TEXTS, "account_takeover_pointer"]
    parts = render(ALL_ON)
    assert parts.index(RULE) == parts.index(brute.HYDRA_WORDLIST_GUIDANCE) + 1 == parts.index(CHECK) - 1
    assert len(RULE) + len(CHECK) <= 6_000 and len(RULE) + len(OFF) <= 1_850


# =============================================================================
# The command lines of the text, run with curl and bash against logins of many kinds on this machine
# =============================================================================
LINES = [shlex.split(line) for line in re.findall(r"`(-s -i [^`]+)`", CHECK)]
SEND, LOOK = LINES
MADE_UP = dict(parse_qsl(SEND[SEND.index("-d") + 1]))
PER_NAME = int(re.search(r"and (\d) per user name", CHECK)[1])
(CALL,) = re.findall(r"```bash\n(.*?)\n```", CHECK, re.S)
(JSON,) = re.findall(r"`(--json [^`]+)` in place of `-d`", CHECK)
DEFAULT, ANY, REFUSED, NOT_TESTED = "TAKES THE DEFAULT", "TAKES ANY PASSWORD: no default", "REFUSED", "NOT TESTED"


class Page(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def say(self, status, body="", **headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body.encode())

    def lost(self, where):
        site = self.server
        site.log.append(where)
        return (where.split()[0], len(site.tried)) == site.lose

    def do_GET(self):
        site, cookies = self.server, dict(re.findall(r"(\w+)=(\w+)", self.headers.get("Cookie", "")))
        if self.path.startswith("/slept/"):
            return site.log.append("sleep " + self.path.rsplit("/", 1)[1])
        if self.path == "/login":
            site.forms[visit := secrets.token_hex(8)] = word = secrets.token_hex(8)
            return self.say(200, f'<input type="hidden" name="csrf" value="{word}">', Set_Cookie=f"visit={visit}; Path=/")
        if self.path == "/logout":
            site.open.pop(cookies.get("sid"), None)
            return self.say(302, Location="/login")
        bearer = re.search(r"Bearer (\w+)", self.headers.get("Authorization", ""))
        user = site.free or site.open.get(bearer[1] if bearer else cookies.get("sid"))
        if self.lost(f"private {user}"):
            return self.connection.close()
        if site.banned:
            return self.say(403)
        if user:
            return self.say(302, Location="/new-password") if site.change else self.say(200, json.dumps({"login": user, "email": f"{user}@example.com"}))
        return self.say(site.closed, "<p>Sign in as admin or guest</p>" if site.closed == 200 else "", **({"Location": f"/login?t={secrets.token_hex(8)}"} if site.closed == 302 else {}))

    def do_POST(self):
        site, sent = self.server, self.rfile.read(int(self.headers["Content-Length"])).decode()
        form = json.loads(sent) if sent.startswith("{") else dict(parse_qsl(sent))
        name, password = form["user"], form["password"]
        site.tried.append((name, password))
        if self.lost(f"login {name}"):
            return self.connection.close()
        visit = re.search(r"visit=(\w+)", self.headers.get("Cookie", ""))
        if site.hidden and form.get("csrf") != site.forms.get(visit and visit[1], "none"):
            return self.say(400, "wrong token")
        if site.lock and site.wrong[name] >= site.lock:
            return self.say(*site.says)
        if site.takes(name, password):
            site.open[word := secrets.token_hex(16)] = name
            site.secrets.append(word)
            return self.say(200, json.dumps({"message": "Logged in", "token": word})) if site.token else self.say(302, Location="/", Set_Cookie=f"sid={word}; Path=/")
        site.wrong[name] += 1
        site.banned = site.ban and name == "admin"
        # an answer 200 with a cookie, for a wrong password
        return self.say(site.status, f"Wrong password for {name}", Set_Cookie=f"sid={secrets.token_hex(16)}; Path=/")


class Login(ThreadingHTTPServer):
    """A product with a sign-in page. `takes(name, password)` says who gets in, `closed` is the status of PRIVATE without a
    login, `status` the one of a wrong password, and `lose` the place and the number of tries at which it hangs up."""
    daemon_threads = True

    def __init__(self, takes, closed=401, status=401, lose=None, lock=0, says=(200, "This account is locked"), token=False,
                 hidden=False, change=False, ban=False, free=""):
        super().__init__(("127.0.0.1", 0), Page)
        self.takes, self.closed, self.status, self.lose, self.lock, self.says = takes, closed, status, lose, lock, says
        self.token, self.hidden, self.change, self.ban, self.free, self.banned = token, hidden, change, ban, free, False
        self.open, self.forms, self.tried, self.wrong, self.secrets, self.log = {}, {}, [], Counter(), [], []
        self.url = f"http://127.0.0.1:{self.server_port}"
        threading.Thread(target=self.serve_forever, daemon=True).start()


def filled(site, text, tmp):
    return text.replace("https://console.example.com", site.url).replace("/tmp/dc-RUN", f"{tmp}/dc-x")


def curl(site, args, tmp):
    return subprocess.run(["curl", *(filled(site, a, tmp) for a in args)], capture_output=True, text=True, timeout=30).stdout


def call(site, tmp, password="admin", *changes, name="admin"):
    """The call of the text with its first line filled in. A pause is not waited for: the site writes it down."""
    text = filled(site, CALL, tmp)
    for old, new in (("'NAME'", f"'{name}'"), ("'PASS'", f"'{password}'"), *changes):
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    done = subprocess.run(["bash", "-c", f'sleep() {{ curl -s {site.url}/slept/$1; }}\n{text}'], capture_output=True, text=True, timeout=60)
    assert (done.returncode, done.stderr) == (0, ""), "kali_shell puts an error output behind the last line"
    assert not [word for word in (*site.secrets, "@example", "pr0m") if word in done.stdout], "no session, no e-mail, no password"
    return done.stdout.splitlines()


def play(site, tmp, password="admin", *changes):
    """The steps of the text with its own lines: PRIVATE, CONTROL, the call, the end."""
    if '"login"' in curl(site, [a for a in LOOK if a != "-b" and not a.startswith("/tmp/")], tmp):
        return "NO LOGIN"
    curl(site, SEND, tmp)
    if '"login"' in curl(site, LOOK, tmp):
        return "EVERYBODY"
    last = call(site, tmp, password, *changes)[-1]
    for jar in sorted(tmp.glob("dc-x-*.jar")):
        subprocess.run(["curl", "-s", "-b", str(jar), f"{site.url}/logout"], capture_output=True, timeout=30)
        jar.unlink()
    assert not list(tmp.iterdir()), "the clean-up of the text finds every file of the call: dc-RUN-*.jar"
    return last


ONLY = lambda name, password: (name, password) == ("admin", "admin")  # noqa: E731
ALL = lambda name, password: name == "admin"  # noqa: E731
NOBODY = lambda name, password: False  # noqa: E731


@pytest.mark.parametrize("takes,want", [(ONLY, DEFAULT), (ALL, ANY), (NOBODY, REFUSED)], ids=["default", "any", "refused"])
@pytest.mark.parametrize("closed", [401, 302, 200])
@pytest.mark.parametrize("status", [401, 200])
def test_the_last_line_of_the_call_tells_the_logins_apart(takes, want, closed, status, tmp_path):
    """Also when a wrong password gets 200 and a cookie, and when PRIVATE answers everybody with 200."""
    site = Login(takes, closed, status)
    assert play(site, tmp_path) == want and not site.open
    names = Counter(name for name, _ in site.tried)
    assert names == {MADE_UP["user"]: 1, "admin": 1 if want == REFUSED else 2} and max(names.values()) <= PER_NAME


@pytest.mark.parametrize("site,want", [
    (dict(takes=lambda name, password: True), "EVERYBODY"),
    (dict(takes=NOBODY, free="guest"), "NO LOGIN"),
    (dict(takes=ONLY, closed=302, change=True), DEFAULT),
    (dict(takes=NOBODY, lock=3), REFUSED),
], ids=["everybody", "no login", "a new password is asked for", "locks after 3"])
def test_the_other_logins(site, want, tmp_path):
    site = Login(**site)
    assert play(site, tmp_path) == want and len(site.tried) <= 3


@pytest.mark.parametrize("site", [
    dict(lock=1), dict(lock=1, says=(429, "")), dict(lock=1, says=(200, "Too many attempts")), dict(lock=1, says=(200, "Solve the CAPTCHA")),
    dict(lock=1, says=(503, "")), dict(lose=("login", 2)), dict(lose=("private", 2)), dict(lose=("private", 1)),
    dict(lose=("private", 1), closed=302), dict(lose=("login", 3)), dict(lose=("private", 3)), dict(ban=True, takes=NOBODY)],
    ids=lambda site: " ".join(map(str, itertools.chain(*site.items())))[:40])
def test_what_is_no_refusal_and_no_success(site, tmp_path):
    """A locked name, a server that hangs up, a ban for some seconds: also after the pair worked, while its control is out."""
    site = Login(**{"takes": ONLY, **site})
    site.wrong["admin"] = site.lock
    assert play(site, tmp_path) == NOT_TESTED


def test_the_order_of_the_call(tmp_path):
    """The second control only after a success, 10 seconds later, and never two requests at once."""
    site = Login(ONLY)
    first = ["sleep 1", "private None", "login admin", "sleep 1"]
    call(site, tmp_path)
    assert site.log == [*first, "private admin", "sleep 10", "login admin", "sleep 1", "private None"]
    assert site.tried == [("admin", "admin"), ("admin", MADE_UP["password"])]
    refused = Login(NOBODY)
    call(refused, tmp_path)
    assert refused.log == [*first, "private None"]


def test_a_token_a_hidden_field_and_json(tmp_path):
    """The three changes the text names below the call. A token is no cookie: without it a right pair looks refused."""
    swap = ('-d "user=$N&password=$2"', JSON)
    for takes, want in ((ONLY, DEFAULT), (ALL, ANY), (NOBODY, REFUSED)):
        for token in (True, False):
            assert play(Login(takes, token=token), tmp_path, "admin", swap) == want
        reads = ("go() { R=$(curl", 'go() { T=$(curl -s -c $J-$1.jar $L | grep -oP \'name="csrf" value="\\K[^"]+\'); R=$(curl -b $J-$1.jar')
        assert play(Login(takes, 302, 200, hidden=True), tmp_path, "admin", reads, ("password=$2", "password=$2&csrf=$T")) == want
    assert play(Login(ONLY, hidden=True), tmp_path) == REFUSED, "the model asks for the token"
    text = flat(CHECK)
    assert "`go` gets the page with `-c JAR` first, sends the token with `-b JAR -c JAR`." in text
    assert "The call takes a token too; a token cannot be signed out: say so in the final answer." in text


def test_one_account_is_never_tried_more_than_twice(tmp_path):
    """The template of Grafana names two pairs for one name. The refused one is the control of the other."""
    assert "The next pair of a name REFUSED here: leave out the line with `sleep 10`, the refused pair was its control." in flat(CHECK)
    (line,) = [line for line in CALL.split("\n") if "sleep 10" in line]
    for right, want in (("admin", [DEFAULT]), ("pr0m-word", [REFUSED, DEFAULT]), ("x9", [REFUSED, REFUSED])):
        site, said = Login(lambda name, password, right=right: (name, password) == ("admin", right)), []
        for number, password in enumerate(("admin", "pr0m-word")):
            said.append(call(site, tmp_path, password, *([(line + "\n", "")] if number else []))[-1])
            if said[-1] == DEFAULT:
                break
        assert said == want and len(site.tried) == PER_NAME == 2, site.tried


def test_the_result_is_said_once_and_last():
    """A live run recorded the default in the response that read the pair, before the control had been sent."""
    assert re.findall(r"echo '?((?:TAKES|REFUSED|NOT)[^';&]*)", CALL) == [NOT_TESTED, "REFUSED ", ANY, DEFAULT]
    assert CALL.endswith(f"\necho '{DEFAULT}'") and CALL.count("go 2") == CALL.count("sleep 10") == 1
    assert CALL.count(r"-w '\n%{http_code}") == 2 and len(CALL.split("\n")) == 10, "a raw text: the call stands in the prompt as it is sent"
    text = flat(CHECK)
    for said in (
        "3. **THE PAIR, never alone**: this one `kali_shell` call sends it and, only after a success, the same name with a made-up password.",
        "Fill in the first line, `PASS` and the field names, change nothing else:",
        "The answer is the proof. Both: the same two controls, the second in ONE call with the pair.",
        "| Last line | It is the result: record nothing before it | | --- | --- | "
        f"| `{DEFAULT}` | the finding below, once, in this response. Never take it back |",
    ):
        assert said in text, said
    assert "same two calls" not in text and "one more control" not in text, "the pair has no line of its own"


def test_any_password_is_a_lead():
    """Nothing to record left the agent with a confirmed finding of its own about the login that takes everything."""
    (row,) = [line for line in CHECK.split("\n") if line.startswith("| `TAKES ANY PASSWORD`")]
    assert row == ('| `TAKES ANY PASSWORD`, or CONTROL opened PRIVATE | a lead, once: "takes any password for this name: a honeypot or no '
                   'check", `finding_type` "configuration_found", `severity` "info", `confidence` 30, also in the final answer |')
    assert CHECK.count("vulnerability_confirmed") == 1 and not re.search(r"credential_found|exploit_success|access_gained", CHECK)


def test_the_control_is_nobody():
    """No real product has this user, and the page of the check is one that only reads."""
    assert re.fullmatch(r"[a-z0-9]{6}", MADE_UP["user"]) and re.search(r"\d", MADE_UP["user"]) and MADE_UP["user"] != MADE_UP["password"]
    assert LOOK[-1].endswith("/api/user") and "-d" not in LOOK and "-X" not in LOOK
    assert SEND[SEND.index("-c") + 1] == LOOK[LOOK.index("-b") + 1] == "/tmp/dc-RUN-0.jar"
    assert " J=/tmp/dc-RUN\n" in CALL and "\nA=$(see 0); go 1 'PASS'\n" in CALL, "the call compares with what CONTROL got"
    assert MADE_UP["password"] in re.search(r"go 2 (\w+);", CALL)[1]


def test_the_numbers():
    text = flat(CHECK)
    assert "at most 3 pairs per login page and 2 per user name, one per call, 10 seconds apart" in text
    assert "at most 5 login pages in a run, unless the operator names more. **Two addresses of one product share their accounts**" in text
    assert "they are ONE login page, tried once. Stop a page at the first pair" in text
    assert sorted(set(re.findall(r"\b\d+\b", re.sub(r"`[^`]*`", "", CHECK)))) == NUMBERS
    assert 'Stop a page at the first pair that works, and at the first 429, "locked", "too many attempts" or captcha.' in text


def test_what_the_check_must_say():
    text = flat(CHECK)
    for said in (
        "in the exploitation phase", "`RUN` is a random word for each login page: other chats use `/tmp` too.",
        "an address that shows who is signed in and changes nothing (`/api/user`).",
        "It shows the user name, or is refused without a login: a page with 200 for everybody is not PRIVATE. Ask it without a login.",
        "Wrong passwords lock real accounts, often after 5. So: at most 3 pairs per login page",
        "It opens: the product asks for no login. Say so, try no pair. 2. **CONTROL**: a made-up name with a made-up password:",
        "PRIVATE opens: it takes everybody. Send no pair. 3. **THE PAIR, never alone**",
        "A page asks for a new password: never fill it in. 4. Record by the table, read nothing else, change nothing, do not use the "
        'access: write "what the account can do: not tried". After 5 only the next named login page. 5. **The end, always',
        '| `REFUSED` | "the documented default was not accepted, N pairs tried". Not "changed": a locked name answers the same |',
        '| `NOT TESTED` | "not tested" and why: that was no refusal |',
        '"vulnerability_confirmed", `weakness` "default_credentials", `cwe_ids` ["CWE-1392"]',
        '"high" for an administrator, else "medium"; "low" when the login page itself prints the pair.', "`confidence` 95, `url` of the login.",
        "`evidence`: product, version, user name, CONTROL, the lines of the call, nothing else of the page.",
        'The password only as "the documented default of <product>", with the address of the manual. The final answer says the same, and '
        "that you signed out.",
    ):
        assert said in text, said


def test_the_hydra_workflow_ends_with_the_last_named_service():
    assert 'Use `action="complete"` after every service the user named has its answer.' in brute.HYDRA_BRUTE_FORCE_TOOLS


def test_the_end_comes_also_when_a_step_failed():
    """The session of a real administrator must not stay in a file of the shared machine."""
    end = flat(CHECK.split("5. **", 1)[1].split("\n\n", 1)[0])
    assert end.startswith("The end, always, also when a step failed or you stop early**: sign out every jar that opened PRIVATE")
    for said in ("see PRIVATE refused, then delete your jars: `rm -f /tmp/dc-RUN-*.jar`", "Record no sign-out.",
                 "No password and no cookie goes into a file under `notes/`."):
        assert said in end, said


def test_a_service_that_is_no_website_is_asked_once():
    """hydra repeats a pair without end when the server hangs up: 482 tries in 15 seconds against such an SSH server."""
    text = flat(CHECK)
    assert "a client that tries once, never `execute_hydra`" in text and "-l NAME" not in CHECK
    assert "`-sS --max-time 10 -u NAME:PASS ftp://192.0.2.10/`" in text and "then `t.close()`, no command." in text
    assert "fallback=False)`, then `t.close()`, no command. The answer is the proof." in text, "one try, and nothing after it"


# =============================================================================
# The rule: the manual of one product, never a list
# =============================================================================
def test_what_the_rule_must_say():
    text = flat(RULE)
    for said in (
        "this section REPLACES Steps 1 to 4, the retry policy and the credential reuse: no wordlist, no second round, one refusal is an answer",
        "No `execute_hydra` on a web login", "no product identified, no pair tried", "Try no usual names.",
        "then the maker's own manual. A second book in `kali_shell`:", "READ it, do not run it: `nuclei -tags default-login,<product>` means OR and tries every product",
        "A list (`creds/combos`) is no manual", 'Then: "this version ships with no default login, no pair tried".',
    ):
        assert said in text, said


def test_no_list_no_leak_no_person():
    for text in TEXTS.values():
        assert not re.search(r"(?i)\bbreach|\bleaked|spray|rockyou|employee|colleague|combo list", text)
        assert not re.search(r"(?<![\w-])-[LPC] ", text)
        assert not [s for s in SKILLS if re.search(rf"\b{s}\b", text)] and "\u2014" not in text
        assert not re.search(r"10\.10\.|/east/|/west/|/north/|/south/|guinea", text)


def test_the_off_text_sends_nothing():
    text = flat(OFF)
    assert "Send no login, not one. Report: the login page of" in text and set(re.findall(r"`([^`]+)`", OFF)) == {"execute_curl", "vulnerability_confirmed"}
    assert '"not tested, please verify"' in text and "record no `vulnerability_confirmed`" in text
    assert "exploitation or password guessing, or `execute_curl` is off" in text
    assert "```" not in OFF and not re.search(r"(?i)one pair is fine|unless|ask_user|except", text)


# =============================================================================
# The old lines, stealth, the router
# =============================================================================
def test_the_old_workflow_points_to_the_section_before_it_starts():
    tools = render(ALL_ON)[0]
    line = ("**One exception: a question about the DEFAULT LOGIN of one named product goes by the section THE DEFAULT LOGIN OF ONE "
            "PRODUCT at the end of this skill, not by the steps here.**")
    assert line in flat(tools) and tools.index("**One exception") < tools.index("## RETRY POLICY")
    assert "### Step 4: Session Establishment" in tools and "## CREDENTIAL REUSE AFTER DISCOVERY" in tools, "the names in REPLACES"
    assert "## THE DEFAULT LOGIN OF ONE PRODUCT" in RULE


def test_a_general_list_is_no_list_of_the_product():
    tools = flat(render(ALL_ON)[0])
    assert "pass the first result with `-C` only when it is tagged for that service." in tools
    assert "general lists of thousands of pairs: leave them" in tools and "these are the pairs that product ships with" not in tools


def test_hydra_on_a_401_login_form():
    tools = flat(render(ALL_ON)[0])
    assert "- `1=` in front of `F=` or `S=` (`:1=:F=Invalid`): needed when the login answers 401 to a wrong password." in tools


def test_a_hydra_task_keeps_its_two_lines():
    hydra = build_attack_path_behavior(SKILL).split("\n**Does a login still take the DEFAULT", 1)[0]
    assert hydra == (
        "**Credential recon is a ONE-query check, not a phase.** Run a single query_graph for target-specific "
        "usernames/emails/credentials that recon already surfaced (OSINT, JS secrets, leaked creds, service banners) and seed any "
        "hits into the guess. If none are on record, fall back to DEFAULT WORDLISTS with common usernames \u2014 do NOT keep hunting "
        "for creds that recon did not find.\nThen verify the target service is reachable and IMMEDIATELY request transition to exploitation.")


def test_the_recon_of_a_default_login_is_one_request_per_named_page():
    """A live run guessed 17 addresses, crawled and ran three wordlists for the manual of an in-house program: 3,504 requests, no login."""
    text = build_attack_path_behavior(SKILL)
    for clause in (
            "still take the DEFAULT its product is delivered with?** For this question the lines above and the host surface check do not count.\n",
            "\nIn informational phase: open each login page the user named once with execute_curl (only a host: its start page; a redirect on "
            "the same host belongs to it; no website: its banner), note product and version, then request the transition AT ONCE. ",
            " That is the whole recon: no second look, no execute_httpx, execute_katana, execute_ffuf, execute_naabu or execute_nmap, "
            "no job, no wordlist, no guessed path. Send no login yet: ",
            "\nA program of the company's own, or a page that names no product: nobody documents its default. Look for no documentation, its "
            'answer is "no product identified, no pair tried". Only such pages: give this answer and complete, no transition.\n',
            "\nIn exploitation: only that section, page by page. One call sends the documented pair AND its control, and its last line is "
            "the result: record nothing about a page before it, nothing about a sign-out. ",
            " The skill shows no such section there, or says that no pair is tried, "
            'or the transition is refused: "not tested", send no login.'):
        assert text.count(clause) == 1, clause
    assert text.endswith("send no login.") and not re.search(r"\d|admin|password", text.split("**Does a login", 1)[1])
    assert "no product identified, no pair tried" in flat(RULE), "one answer, in both places"


def test_the_section_it_waits_for_shows_only_in_exploitation():
    heading = "THE DEFAULT LOGIN OF ONE PRODUCT"
    assert RULE.startswith(f"\n## {heading}\n")
    waits = f"stands in the skill's section {heading}, which your prompt shows only in exploitation.\n"
    for phase, there in (("informational", 0), ("exploitation", 1)):
        text = think(SKILL, phase)
        assert (text.count(waits), text.count(RULE.strip()), text.count(CHECK.strip())) == (1, there, there), phase
        assert text.count("## THE DEFAULT LOGIN") == there and deep_think(SKILL, phase).count(waits) == 1
    text = think(SKILL, "informational")
    assert text.index(HOST_CHECK) < text.index("the host surface check do not count"), "the later line has the last word"
    text = think(SKILL, "exploitation", ROE_ENABLED=True, ROE_ALLOW_ACCOUNT_LOCKOUT=False)
    assert "## THE DEFAULT LOGIN" not in text and "The skill shows no such section there, or" in text


def test_behaviour_stealth_and_router():
    assert STEALTH_MODE_RULES.count(f"### {SKILL} ") == 1
    block = flat(STEALTH_MODE_RULES.split(f"### {SKILL} -- RESTRICTED\n", 1)[1].split("\n###", 1)[0])
    assert block == ("- Send no login at all, also not a documented default pair and not as a control. - Allowed: name the product and "
                     'version, find what its manual says, report the reachable login page as "not tested".')
    assert "default password" in classification._BUILTIN_SKILL_MAP[SKILL][0]
    assert "wordlists, or a default login?" in classification._CLASSIFICATION_INSTRUCTIONS[SKILL]
    # The cap for all built-in skills together: 50% over the 29,051 characters the menu had before the
    # agent-only skills.
    assert len(classification.build_skill_menu(set(SKILLS), [])) <= 43_576, "the menu goes into every turn"
