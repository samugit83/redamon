"""access_control: access that should have ended (step 10), a check that fails open (step 11), and step 9.

Both new steps change something on the target or send broken requests. So the paragraphs that say who may make a
change, whose object is read, which broken values may be sent, and which control makes a finding wrong are
compared WHOLE: a sentence that somebody adds beside them fails here too. A change of one of them needs a run
against servers that lie (a stored copy, a public page, a delay), not a new value in this file.
"""

import itertools
import json
import re
import sys
from pathlib import Path

import pytest

_AGENTIC = Path(__file__).resolve().parents[1]
REPO = _AGENTIC.parent
sys.path.insert(0, str(_AGENTIC))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

from prompts import access_control_prompts as ac  # noqa: E402
from prompts import classification, skill_parts  # noqa: E402
from prompts.race_condition_prompts import ACCESS_CONTROL_RACE_POINTER  # noqa: E402
from prompts.stealth_rules import STEALTH_MODE_RULES  # noqa: E402
from record_skill_golden import ALL_OFF, ALL_ON, ALL_TOOLS, SKILLS, render_workflow  # noqa: E402

TEXTS = {"lifecycle_sweep": ac.ACCESS_CONTROL_LIFECYCLE, "fail_open": ac.ACCESS_CONTROL_FAIL_OPEN,
         "step_record": ac.ACCESS_CONTROL_STEP_RECORD}
LIFE, OPEN, RECORD = TEXTS.values()


def flat(text):
    return " ".join(text.split())


def paragraphs(text):
    """Each paragraph, list item and table row on one line, headings left out."""
    out = []
    for block in text.strip().split("\n\n"):
        for n, line in enumerate(block.splitlines()):
            if n == 0 or re.match(r"\d\. |- |\||#|\*\*|Not here:|No finding:|At the end,", line):
                out.append(line)
            else:
                out[-1] += " " + line.strip()
    return [flat(p) for p in out if not p.startswith("#")]


def render(settings, enabled=SKILLS, tools=ALL_TOOLS):
    return render_workflow("access_control", settings, tools, False, [], enabled)


def shown(settings, **more):
    parts = render(settings, **more)
    return [name for name, text in TEXTS.items() if text in parts]


# =============================================================================
# When the steps show
# =============================================================================
@pytest.mark.parametrize("stealth,forbidden,phase", list(itertools.product(
    (True, False), ([], None, ["exploitation"], ["dos"], ["dos", "exploitation"]), ("post_exploitation", "exploitation", "informational"))))
def test_all_three_or_none(stealth, forbidden, phase):
    allowed = not stealth and "exploitation" not in (forbidden or []) and phase != "informational"
    for base in (ALL_ON, ALL_OFF):
        assert shown({**base, "STEALTH_MODE": stealth, "ROE_FORBIDDEN_CATEGORIES": forbidden,
                      "ROE_MAX_SEVERITY_PHASE": phase}) == (list(TEXTS) if allowed else [])


def test_the_derived_switch_and_other_permissions_decide_nothing():
    """ROE_ENABLED is off on a project whose only limit is one of the two that count."""
    assert shown({}) == list(TEXTS)
    more = {"ROE_ALLOW_DATA_EXFILTRATION": True, "ROE_SENSITIVE_DATA_HANDLING": "full_access", "ROE_ALLOW_DOS": True}
    for enabled in (True, False):
        assert shown({**more, "ROE_ENABLED": enabled}) == list(TEXTS)
        assert shown({**more, "ROE_ENABLED": enabled, "ROE_FORBIDDEN_CATEGORIES": ["exploitation"]}) == []


@pytest.mark.parametrize("enabled", (SKILLS, frozenset({"access_control"})))
def test_the_place_is_behind_the_rules_and_before_the_pointers(enabled):
    """The pointers of the other skills stay the last parts before recon's leads: their tests want them there."""
    parts = render({**ALL_ON, "ROUTE_EXPOSURE_ENABLED": True}, enabled=enabled)
    at = parts.index(LIFE)
    assert parts[at:at + 3] == [LIFE, OPEN, RECORD]
    assert parts[0] == ac.ACCESS_CONTROL_TOOLS and parts[at - 1] == skill_parts.get_part("access_control", "safe_state").text
    assert (parts[at + 3] == ac.ACCESS_CONTROL_ROUTE_EXPOSURE_LEADS) == (enabled is not SKILLS)
    ids = [p.part_id for p in skill_parts.parts_of("access_control")]
    assert ids[ids.index("safe_state") + 1:ids.index("safe_state") + 4] == list(TEXTS)


def test_sizes():
    assert sum(map(len, TEXTS.values())) <= 6_000


def test_plain_text_without_a_name_of_a_lab():
    for text in TEXTS.values():
        assert text.isascii() and not re.search(r"l0\d|tester-|\.invalid|laurel|poplar|Kiln", text)


# =============================================================================
# Step 9: an order gate and a number
# =============================================================================
def test_step_9_places_no_order_and_names_how_many_at_once():
    """Both are read with business_logic and race_condition off: their pointers are then not in the prompt."""
    step = ac.ACCESS_CONTROL_TOOLS.split("### Step 9:", 1)[1].split("\n---", 1)[0]
    bullets = [flat(b) for b in step.split("\n- ")[1:]]
    assert bullets[0].startswith("For multi-step flows (checkout, ")
    assert bullets[1] == ("Do not place, pay, confirm, cancel or refund an order unless the operator asked for exactly that on a test shop: "
                          "read the flow and report the step as suspected.")
    assert bullets[-1].endswith("keep raising concurrency until it does: 2, 5, then 10 at once, never more.")
    assert step.count("raising concurrency") == 1 and '"keep raising concurrency"' in flat(ACCESS_CONTROL_RACE_POINTER)


# =============================================================================
# Step 10
# =============================================================================
#: Whose account, whose object, whose change. Every other paragraph of the step is in one of the lists below.
PEOPLE = [
    "**Test only the right the task names: ONE object and one table for each place it names.** Several places: each step for all, the same "
    "sessions. Then clean up, final answer, a line per place. What a removed member made or got before (a public link, a used invite, a key) "
    "is ANOTHER object: no test, whatever a plan or hypothesis says, one line in the answer. Named by the task: a link that still opens is a "
    "lead, unless the product says that removal ends it.",
    "**Who makes the change.** You end only what you created in this run: a share link, an invite, a member who joined by it (the one "
    "exception to REQUESTS THAT CHANGE STATE). An invite is a real mail: only to an address the operator named. Removing others, lowering a "
    "role, suspending or deleting an account is the operator's work, on test accounts, never yours, not even as admin: ONE action=\"ask_user\" "
    "for all (account, object, what to click). No answer, or a fireteam member: \"not tested\".",
    "**One READ.** The object: one the owner's TEST account made for this, never a list of everybody's. The MARKER: a random word the owner "
    "puts into it. Each answer goes to a file; print only whether the MARKER is in it: that decides, never the status.",
    "**Accounts.** Suspended or deleted: its own object counts too; test what was issued before: session, API key, refresh token. Not "
    "verified: call the API behind the page \"verify first\"; a verified account gets it, CONTROL is no login.",
    "**No second account:** test a share link you made; members, roles and accounts are a lead.",
]
#: Without one of these a harmless server is reported, or the usual flaw is missed.
CONTROLS = [
    "| Who asks | Before, 1 read | After |",
    "|---|---|---|",
    "| the member, OLD session (or the deleted link, ended key) | MARKER | 5 reads, 1 at the end |",
    "| the member, NEW sign-in | | 1 read |",
    "| the owner | | 1 read: MARKER |",
    "| CONTROL | the member before he joins, or the lower role: no MARKER | no login, 1 read: no MARKER |",
    "**These 11 reads ARE the test**: none before step 1 (no object, list or account page), none \"to confirm\", none after. CONTROL of a link: "
    "its last 3 characters changed. An invite: cancel it unused, wait 5 minutes, join with such a key (works: no finding), then the right one, "
    "and read.",
    "- The new sign-in has it too: \"high\".",
    "- Only the old one: \"medium\". Ends by itself within an hour (`exp` of a JWT): \"low\". Give the time and share.",
    "No finding: 200 with an empty list or the account's own data; CONTROL has the MARKER now.",
]
WALK = [
    "An invite is cancelled, a member removed, a role lowered, a share link deleted, an account suspended or deleted: does the access end? "
    "Exploitation phase. When the task names such a right, start here: its page once, for the requests it lists, then step 1. No crawl, no "
    "Steps 3 to 6.",
    "1. Sign in once per account. The owner writes the MARKER, CONTROL reads. The member joins and signs in AGAIN: that is the OLD session. "
    "One cookie file a session, under `notes/` of the project workspace, not `/tmp`. Not as in the table? No test.",
    "2. The change. Look once on the owner's page: done? The owner adds a SECOND random word, now the MARKER: the first can come from a stored "
    "copy.",
    "3. The OLD session, a new `?r=81723` each time, then CONTROL and the owner.",
    "4. Still the MARKER? The last read after 5 minutes or as the last test of the run. Gone by then: a delay, no finding. The new sign-in "
    "comes last: it can end the OLD session.",
]


@pytest.mark.parametrize("part", (PEOPLE, CONTROLS, WALK), ids=("people", "controls", "walk"))
def test_the_paragraphs_of_step_10_stand_whole(part):
    """Nothing in one of them is changed, and nothing is added beside it."""
    assert [p for p in paragraphs(LIFE) if p not in PEOPLE + CONTROLS + WALK] == []
    assert [p for p in paragraphs(LIFE) if p in part] == part


def test_the_table_says_how_often_and_the_sum_is_right():
    """A live run read the same pages until its budget was gone: without a number in the table nothing said when it is full."""
    head, _, *rows = [[cell.strip() for cell in line.strip("|").split("|")] for line in LIFE.splitlines() if line.startswith("|")]
    assert head[1] == "Before, 1 read"
    before = sum(1 for row in rows if row[1])
    after = [sum(map(int, re.findall(r"\d+", row[2]))) for row in rows]
    assert (before, after) == (2, [6, 1, 1, 1]) and f"**These {before + sum(after)} reads ARE the test**: " in flat(LIFE)


def test_what_the_member_left_behind_is_no_second_test():
    """Deep Think lists a public link and a used invite as hypotheses of their own. In most products the link belongs to the team."""
    text = flat(LIFE)
    assert text.index("is ANOTHER object: no test, whatever a plan or hypothesis says") < text.index("**Who makes the change.**")
    assert "old link" not in LIFE and "(or the deleted link, ended key)" in LIFE, "the table asks for a link only when the link was ended"
    assert "20 requests" not in LIFE, "a number for the whole object was not followed, the numbers of the table are"


def test_no_neighbour_is_named():
    """These texts show in every project: the id of a skill that may be off would send the agent nowhere."""
    assert not [s for s in SKILLS if s != "access_control" and any(s in t for t in TEXTS.values())]


# =============================================================================
# A page that shows its board to a member, and the walk of step 10 on it
# =============================================================================
class Page:
    """`copied`: when a session gets its own copy of the right. `reader`: who may read without being a member."""

    def __init__(self, copied=(), reader="nobody", stored=False, cancels=True, late=False, everybody_joins=False, loses=False):
        self.copied, self.reader, self.stored, self.cancels, self.late, self.everybody_joins = copied, reader, stored, cancels, late, everybody_joins
        self.loses = loses
        self.members, self.rights, self.words, self.kept, self.invite = {"owner"}, {}, [], {}, "open"

    def sign_in(self, who):
        session = {"who": who}
        if "sign-in" in self.copied:
            session["right"] = who in self.members
        return session

    def join(self, session, key="right"):
        good = key == "right" and (self.invite == "open" or self.invite == "cancelled" and (not self.cancels or self.late))
        if not good and not self.everybody_joins:
            return
        self.members.add(session["who"])
        self.invite = "used"
        if "join" in self.copied:
            session["right"] = True

    def read(self, session):
        may = self.reader == "public" or session and (self.reader == "everybody signed in" or (
            session.get("right", False) if self.copied else session["who"] in self.members))
        if session and self.stored and id(session) in self.kept:
            return self.kept[id(session)]
        if may and session:
            self.kept[id(session)] = list(self.words)
        return list(self.words) if may else []


def walk(page, invite=False):
    """The verdict of step 10, in its order. `invite`: an unused invite is cancelled instead of a member removed."""
    member = page.sign_in("member")
    page.words.append("first")
    if "first" in page.read(member):
        return "stop"
    if invite:
        page.invite = "cancelled"
        page.late = False                               # five minutes later a slow cancel has worked
        page.join(member, "changed")
        if "first" in page.read(page.sign_in("member")):
            return "no finding"
        page.join(member)
        member = page.sign_in("member")
    else:
        page.join(member)
        member = page.sign_in("member")
        if "first" not in page.read(member):
            return "stop"
        page.members.discard("member")
    if not page.loses:
        page.words.append("second")
    got = [page.read(member) for _ in range(5)]
    if "second" in page.read(None):
        return "public"
    if "second" not in page.read({"who": "owner", "right": True}):
        return "not tested"
    if not any("second" in words for words in got):
        return "no finding"
    return "high" if "second" in page.read(page.sign_in("member")) else "medium"


@pytest.mark.parametrize("page,verdict", [
    (Page(), "no finding"),
    (Page(copied=("sign-in",)), "medium"),
    (Page(copied=("sign-in", "join")), "medium"),
    (Page(reader="everybody signed in"), "stop"),
    (Page(reader="public"), "stop"),
    (Page(stored=True), "no finding"),
])
def test_the_walk_finds_the_usual_flaw_and_no_harmless_page(page, verdict):
    """The member signs in again after joining: a right copied at sign-in is in no session before that."""
    assert walk(page) == verdict


def test_the_owner_reads_the_second_word_too():
    """An app that says "saved" and drops the word would look like one that ends the right."""
    assert walk(Page(copied=("sign-in",), loses=True)) == "not tested"


def test_a_cancelled_invite_is_tried_unused():
    """A used invite that is cancelled takes nobody out of the team: that would look like a right that stayed."""
    assert walk(Page(), invite=True) == "no finding" and walk(Page(cancels=False), invite=True) == "high"
    assert walk(Page(late=True), invite=True) == walk(Page(everybody_joins=True), invite=True) == "no finding"


# =============================================================================
# Step 11
# =============================================================================
STEP_11 = [
    "Exploitation phase.",
    "**Break only what the CHECK reads**: the session, the token, the tenant or team field. The id of the ONE object stays right. Never on a "
    "list or a search: without its tenant field it returns all rows.",
    "**Only what real visitors send every day**, one request at a time:",
    "1. `Authorization: Bearer undefined`, then `Authorization: Bearer` alone (a cookie: the value `undefined`)",
    "2. the token or cookie of a test account WITHOUT a right to the object, less its last 3 characters, or expired. Never the owner's: some "
    "servers ignore the end",
    "3. a tenant or team id that cannot exist: a random UUID or word, for numbers one the app itself called unknown, never a number beside a "
    "real one. Then the field empty, then left out. A sign of Node (`X-Powered-By: Express`, `Cannot GET /`): only after a yes to "
    "action=\"ask_user\"",
    "GET the start page (a new `?r=`, no `Age` in the answer) before the first and after EACH one. The same page: go on; a 500 on the object "
    "is a check that stays closed. No answer or 502, 503, 504: wait 20 seconds, once more; still so: stop, tell the operator the time and the "
    "request. ONE uncaught error can end a Node server for all. So never: a list or object where a text belongs, a word for a number, a field "
    "twice, broken JSON, `%zz`, very long values, many requests, or anything that makes a database or a policy service fail or wait.",
    "**Proof, five answers.** The reader has no right to the object. MARKER as in step 10.",
    "1. the reader's own page works (not for input 1: the reader is \"no login\")",
    "2. well-formed request: refused",
    "3. broken request: MARKER",
    "4. 2 again: refused",
    "5. 3 again: MARKER",
    "Inputs 2 and 3 without a second test account as reader: a lead.",
    "No finding: an error text, your own or sample data, a page that repeats your value.",
]


def test_step_11_word_for_word():
    """Each line keeps a server alive, a stranger's rows unread, or a safe server out of the report."""
    assert paragraphs(OPEN) == STEP_11


# =============================================================================
# The record, the router, the stealth rules
# =============================================================================
def test_the_record_and_what_is_put_back():
    assert paragraphs(RECORD) == [
        "One chain finding per flaw and place, in the response with its last proof: `finding_type` \"vulnerability_confirmed\", `confidence` 85, "
        "`weakness` \"broken_access_control\", `url`, `http_method`, `parameter` (step 11: the broken field). `cwe_ids`: CWE-1464 old session, "
        "CWE-636 fail open, else CWE-863. `severity`: as in step 10, fail open \"high\". `evidence`: who asked, before and after, the times; no "
        "cookie, no token.",
        "**The clean-up**, also after an early stop: undo what you made, ONLY with the function the page names for it. None named: leave it. Never "
        "guess an address, a number or a method for a delete: `/4` can be somebody else's. Then at most the member list once, no new sign-in; "
        "cookie files last. The answer names what you left and what the operator must restore."]


def test_nothing_is_deleted_by_a_guess():
    """A live run put two notes on a board without a delete function, then sent DELETE to /board, /board/3 and /board/4: 3 or 4 can be a stranger's."""
    text = flat(RECORD)
    assert text.index("ONLY with the function the page names for it. None named: leave it.") < text.index("Never guess an address, a number or a method for a delete:")
    assert not re.search(r"(?i)\b(delete|remove|cancel)\b (your|all|every|the|its|test)\b", text), "an order to delete something, whatever the page offers"
    assert "names what you left" in text and text.index("no new sign-in") < text.index("cookie files last")


def test_no_round_of_reads_before_or_after_the_table():
    """The same run used 28 requests before the invite and 24 after the last read of the table."""
    first = paragraphs(LIFE)[0]
    assert first.endswith("start here: its page once, for the requests it lists, then step 1. No crawl, no Steps 3 to 6.")
    assert "reads ARE the test**: none before step 1 (no object, list or account page), none \"to confirm\", none after." in flat(LIFE)
    assert LIFE.count("Look once") == 1 and flat(RECORD).count("at most the member list once") == 1


def test_each_cwe_may_be_mapped():
    """CWE-613, the usual number for an old session, is deprecated since CWE 5."""
    data = json.loads((REPO / "recon/main_recon_modules/data/mitre_db/resources/cwe_metadata.json").read_text(encoding="utf-8"))
    numbers = re.findall(r"CWE-(\d+)", RECORD)
    assert numbers == ["1464", "636", "863"]
    assert {data[n]["mapping"] for n in numbers} <= {"ALLOWED", "ALLOWED-WITH-REVIEW"}
    assert data["613"]["mapping"] == "PROHIBITED"


def test_router_and_stealth_rules():
    section = classification._BUILTIN_SKILL_MAP["access_control"][0]
    assert "CORS and GraphQL/API authorization flaws, skipped steps, revoked access, and recon's route-exposure leads" in section
    assert "multi-step business-logic bypass" not in section
    assert STEALTH_MODE_RULES.count("### access_control ") == 1
    block = STEALTH_MODE_RULES.split("### access_control -- RESTRICTED\n", 1)[1].split("\n###", 1)[0]
    assert block.strip().splitlines() == [
        "- Allowed: single execute_curl calls, one changed value each, at most 2 requests per second",
        "- FORBIDDEN: a series of ids, methods or headers, broken tokens or fields that provoke an error, requests at the same moment, ending an "
        "access to see what still works",
        "- Report the rest as not tested in stealth mode"]
