"""brute_force_credential_guess: the documented default login of one product, and when no login is sent at all.

The command lines are cut out of the prompt and played against logins of many kinds, in memory: a wrong edit of the
text calls a honeypot vulnerable here, or locks an account of the model, and not a real one.
"""

import itertools
import re
import shlex
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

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
NUMBERS = ["1", "10", "1392", "2", "200", "3", "4", "429", "5", "6", "95"]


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
# The command lines of the text, against logins of many kinds
# =============================================================================
LINES = [shlex.split(line) for line in re.findall(r"`(-s -i [^`]+)`", CHECK)]
SEND, LOOK = LINES
MADE_UP = dict(parse_qsl(SEND[SEND.index("-d") + 1]))
PER_NAME = int(re.search(r"and (\d) per user name", CHECK)[1])


class Login:
    """A product with a sign-in page. `takes(name, password, wrong)` says who gets in."""

    def __init__(self, takes, private="private", always_cookie=False):
        self.takes, self.private, self.always_cookie = takes, private, always_cookie
        self.sessions, self.tried, self.wrong, self.changed = set(), [], Counter(), 0

    def request(self, args, jars):
        value = {f: args[i + 1] for i, f in enumerate(args[:-1]) if f in ("-c", "-b", "-d")}
        path = urlsplit(args[-1]).path
        cookie = jars.get(value.get("-b"))
        if path == "/logout":
            self.sessions.discard(cookie)
            return "signed out"
        if "-d" in value:
            form = dict(parse_qsl(value["-d"]))
            name, password = form["user"], form["password"]
            self.tried.append((name, password))
            opened = self.takes(name, password, self.wrong[name])
            if opened:
                self.sessions.add(f"s{len(self.tried)}")
            else:
                self.wrong[name] += 1
            if opened or self.always_cookie:
                jars[value["-c"]] = f"s{len(self.tried)}"
            return "welcome" if opened or self.always_cookie else "invalid"
        return self.private if self.private == "open" or cookie in self.sessions else "sign in"


DEFAULT = ("admin", "admin")
LOGINS = {
    "the default works": (Login(lambda u, p, w: (u, p) == DEFAULT), "default"),
    "it asks for a new password first": (Login(lambda u, p, w: (u, p) == DEFAULT, private="choose a new password"), "default"),
    "it was changed": (Login(lambda u, p, w: (u, p) == ("admin", "x9")), "refused"),
    "it was changed, and three wrong ones lock the name": (Login(lambda u, p, w: (u, p) == ("admin", "x9") and w < 3), "refused"),
    "everybody gets in": (Login(lambda u, p, w: True), "takes everybody"),
    "this name gets in with any password": (Login(lambda u, p, w: u == "admin"), "any password"),
    "every answer is a welcome and a cookie": (Login(lambda u, p, w: False, always_cookie=True), "refused"),
    "no login needed": (Login(lambda u, p, w: False, private="open"), "open"),
}


def with_pair(name, password, jar):
    swap = {MADE_UP["user"]: name, MADE_UP["password"]: password, "/tmp/dc-RUN-0.jar": jar}
    out = []
    for arg in SEND:
        for old, new in swap.items():
            arg = arg.replace(old, new)
        out.append(arg)
    assert jar in out, "the pair must go into a jar of its own"
    return out


def play(site):
    """The steps of the text with its own lines."""
    jars = {}
    look = lambda jar: site.request([jar if a == "/tmp/dc-RUN-0.jar" else a for a in LOOK], jars)  # noqa: E731
    before = look("none")
    if before != "sign in":
        return "open", jars
    site.request(SEND, jars)
    verdict = "takes everybody" if look("/tmp/dc-RUN-0.jar") != "sign in" else ""
    if not verdict:
        site.request(with_pair(*DEFAULT, "/tmp/dc-RUN-1.jar"), jars)
        verdict = "default" if look("/tmp/dc-RUN-1.jar") != "sign in" else "refused"
    if verdict == "default":
        site.request(with_pair(DEFAULT[0], "q8w2zt", "/tmp/dc-RUN-2.jar"), jars)
        if look("/tmp/dc-RUN-2.jar") != "sign in":
            verdict = "any password"
    for jar in list(jars):
        site.request(["-b", jar, "https://console.example.com/logout"], jars)
        assert look(jar) in ("sign in", "open")
        assert re.fullmatch(r"/tmp/dc-RUN-.*\.jar", jar), "the clean-up of the text must find every jar"
        del jars[jar]
    return verdict, jars


@pytest.mark.parametrize("kind", LOGINS)
def test_the_lines_of_the_text_tell_the_logins_apart(kind):
    site, want = LOGINS[kind]
    verdict, jars = play(site)
    assert verdict == want and not jars and not site.sessions
    names = Counter(name for name, _ in site.tried)
    assert all(n <= PER_NAME for name, n in names.items() if name != MADE_UP["user"])
    assert len(site.tried) <= 3 and names[MADE_UP["user"]] <= 1


def test_one_account_is_never_tried_more_than_twice():
    """The template of Grafana names two pairs for one name. The refused one is the control of the other."""
    rule = "A pair of this name was refused before: that was this control, send no third." in flat(CHECK)
    for right in (DEFAULT, ("admin", "prom-operator"), ("admin", "x9")):
        site, refused = Login(lambda u, p, w, right=right: (u, p) == right), 0
        for number, pair in enumerate((DEFAULT, ("admin", "prom-operator")), 1):
            jars = {}
            site.request(with_pair(*pair, f"/tmp/dc-RUN-{number}.jar"), jars)
            if jars:
                if not (refused and rule):
                    site.request(with_pair("admin", "q8w2zt", "/tmp/dc-RUN-3.jar"), jars)
                break
            refused += 1
        assert len(site.tried) == PER_NAME == 2, site.tried


def test_the_control_is_nobody():
    """No real product has this user, and the page of the check is one that only reads."""
    assert re.fullmatch(r"[a-z0-9]{6}", MADE_UP["user"]) and re.search(r"\d", MADE_UP["user"]) and MADE_UP["user"] != MADE_UP["password"]
    assert LOOK[-1].endswith("/api/user") and "-d" not in LOOK and "-X" not in LOOK
    assert SEND[SEND.index("-c") + 1] == LOOK[LOOK.index("-b") + 1]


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
        "in the exploitation phase", "A new cookie jar for each login; `RUN` is one short random word for this run",
        "an address that shows who is signed in and changes nothing (`/api/user`).",
        "A page that is the same for everybody is not PRIVATE, also with 200. Ask it without a login.",
        "Wrong passwords lock real accounts, often after 5. So: at most 3 pairs per login page",
        "It opens: the product asks for no login. Say so in the final answer, try no pair.",
        '"high" when the manual or PRIVATE calls it an administrator (look up nothing), else "medium"', "`confidence` 95, `url` of the login.",
        "user name, the two controls, PRIVATE without and with the login (status and user name, no e-mail, nothing else of the page).",
        "The answer is the proof there, with the same two controls. | Seen | Say |",
        "| \"the documented default was not accepted, N pairs tried\". Not \"changed\": a locked name answers the same |",
        '| 429, "locked", no answer (`000`), a token under another name | "not tested" and why: that was no refusal |',
        "PRIVATE opens: it takes everybody. Record nothing, go to 6. 3. **THE PAIR**",
        "Only PRIVATE decides: a 200, a cookie or a redirect of the login alone proves nothing.",
        "counts as PRIVATE when the controls do not get it. Never fill it in.",
        "4. **Only after a success, one more control**: the same user name with a made-up password",
        "send no third. PRIVATE opens too: record nothing, go to 6. 5. Record it, read nothing else,",
        '| a control opened PRIVATE too | no finding, a lead: "takes any password, a honeypot or no check" | | the pair was refused |',
        "5. Record it, read nothing else, change nothing, do not use the access, also not to show what it is worth: "
        'write "what the account can do: not tried". After 6 only the next named login page. 6. **The end, always',
        'Not "changed": a locked name answers the same',
        'The password only as "the documented default of <product>", with the address of the manual, also in the final answer.',
        "| the pair opened PRIVATE, both controls did not | record it, once, in the response that reads step 4 |",
        '"vulnerability_confirmed", `weakness` "default_credentials", `cwe_ids` ["CWE-1392"]',
    ):
        assert said in text, said


def test_the_hydra_workflow_ends_with_the_last_named_service():
    assert 'Use `action="complete"` after every service the user named has its answer.' in brute.HYDRA_BRUTE_FORCE_TOOLS


def test_the_end_comes_also_when_a_step_failed():
    """The session of a real administrator must not stay in a file of the shared machine."""
    end = flat(CHECK.split("6. **", 1)[1].split("\n\n", 1)[0])
    assert end.startswith("The end, always, also when a step failed or you stop early**: sign out every jar that opened PRIVATE")
    for said in ("see PRIVATE refused, then delete your jars: `rm -f /tmp/dc-RUN-*.jar`", "An administrator's session must not stay behind.",
                 "No password and no cookie goes into a file under `notes/`."):
        assert said in end, said


def test_a_service_that_is_no_website_is_asked_once():
    """hydra repeats a pair without end when the server hangs up: 482 tries in 15 seconds against such an SSH server."""
    text = flat(CHECK)
    assert "a client that tries once, never `execute_hydra`" in text and "-l NAME" not in CHECK
    assert "`-sS --max-time 10 -u NAME:PASS ftp://192.0.2.10/`" in text and "then `t.close()`, no command." in text
    assert 't.auth_password("NAME", "PASS", fallback=False)' in text
    assert "fallback=False)`, then `t.close()`, no command. The answer is the proof there" in text, "one try, and nothing after it"


def test_a_login_that_answers_with_a_token():
    """One login for each line, so no account is tried a third time. What the login said is shown (a 429, "locked", no answer
    are no refusal), its token is not."""
    (line,) = re.findall(r"`(R=\$\([^`]+)`", CHECK)
    login, shown_, header, look = line.split("; ")
    assert login == ("R=$(curl -sS -w ' %{http_code}' -c /tmp/dc-RUN-0.jar --json '{\"user\":\"NAME\",\"password\":\"PASS\"}' "
                     "https://console.example.com/login)")
    assert shown_ == """echo "$R" | sed -E 's/[^ "]{20,}/.../g'"""
    assert header == """H=$(echo "$R" | jq -r 'first(..|.token?,.access_token?|strings)|"Authorization: Bearer "+.')"""
    assert look == 'curl -s -i -b /tmp/dc-RUN-0.jar -H "$H" https://console.example.com/api/user'
    text = flat(CHECK)
    assert "So send each one, the controls too, as one `kali_shell` line that takes both kinds and hides the token:" in text
    assert "A token cannot be signed out: say so in the final answer." in text and CHECK.count("--json") == 1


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
            "\nIn exploitation: only that section, page by page. The skill shows no such section there, or says that no pair is tried, "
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
    assert len(classification.build_skill_menu(set(SKILLS), [])) <= 40_671, "the menu goes into every turn"
