"""denial_of_service: the measuring parts, which stop before any impact, and the switch for messages.

The scripts are cut out of the prompt and run against model servers with a virtual clock: a wrong edit of the text
finds growth on a harmless page here, or sends one request too many, and not on a real one.
"""

import contextlib
import io
import itertools
import json
import math
import random
import re
import sys
import types
from collections import Counter
from pathlib import Path

import pytest

_AGENTIC = Path(__file__).resolve().parents[1]
REPO = _AGENTIC.parent
sys.path.insert(0, str(_AGENTIC))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

from project_settings import AGENT_SETTING_COLUMNS, DEFAULT_AGENT_SETTINGS  # noqa: E402
from prompts import classification, skill_parts  # noqa: E402
from prompts import denial_of_service_prompts as dos  # noqa: E402
from prompts import build_attack_path_behavior  # noqa: E402
from record_skill_golden import ALL_ON, ALL_TOOLS, SKILLS, render_workflow  # noqa: E402
from test_focus_rules import HOST_CHECK, deep_think, think  # noqa: E402

SKILL = "denial_of_service"
KEY, FIELD = "DOS_MESSAGE_AMPLIFICATION_ENABLED", "dosMessageAmplificationEnabled"
LABEL = "Test email/SMS amplification"
FIRST, GROWTH, BROKEN = dos.DOS_MEASURE_FIRST, dos.DOS_ALGORITHMIC_COMPLEXITY, dos.DOS_MALFORMED_INPUT
MAIL, MAIL_OFF, OFF = dos.DOS_MESSAGE_AMPLIFICATION, dos.DOS_MESSAGE_AMPLIFICATION_OFF, dos.DOS_MEASURING_OFF
TEXTS = {"measure_first": FIRST, "algorithmic_complexity": GROWTH, "malformed_input": BROKEN,
         "message_amplification": MAIL, "message_amplification_off": MAIL_OFF, "measuring_off": OFF}
MEASURING = {**ALL_ON, "ROE_ALLOW_DOS": True, KEY: True}


#: Every number of the six texts outside the scripts.
NUMBERS = {'measure_first': [],
 'algorithmic_complexity': ['1', '1067', '16', '2', '407', '512', '8', '80'],
 'malformed_input': ['1', '2', '3'],
 'message_amplification': ['1', '2', '3', '4', '70', '799'],
 'message_amplification_off': ['3'],
 'measuring_off': []}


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
@pytest.mark.parametrize("allow,switch,stealth,forbidden,phase,only", list(itertools.product(
    (True, False), (True, False), (True, False), ([], ["exploitation"], ["dos"], ["brute_force"]),
    ("post_exploitation", "exploitation", "informational"), (True, False))))
def test_measuring_or_off_and_exactly_one_text_about_messages(allow, switch, stealth, forbidden, phase, only):
    may = allow and not stealth and not {"exploitation", "dos"} & set(forbidden) and phase != "informational"
    want = ["measure_first"] + (["algorithmic_complexity", "malformed_input",
                                 "message_amplification" if switch else "message_amplification_off"] if may else ["measuring_off"])
    assert shown({**MEASURING, "ROE_ALLOW_DOS": allow, KEY: switch, "STEALTH_MODE": stealth, "ROE_FORBIDDEN_CATEGORIES": forbidden,
                  "ROE_MAX_SEVERITY_PHASE": phase, "DOS_ASSESSMENT_ONLY": only}) == want


def test_a_default_project_measures_nothing():
    """ROE_ALLOW_DOS counts by itself: with ROE_ENABLED off the old gate of the branch does not look at it."""
    assert DEFAULT_AGENT_SETTINGS[KEY] is False and AGENT_SETTING_COLUMNS[KEY] == FIELD
    assert shown({}) == shown({"ROE_ENABLED": False, KEY: True}) == ["measure_first", "measuring_off"]
    assert shown({"ROE_ENABLED": True, "ROE_ALLOW_DOS": False, KEY: True}) == []


def test_without_python_nothing_is_measured_and_the_first_text_says_what_to_answer():
    assert "algorithmic_complexity" not in shown(MEASURING, [t for t in ALL_TOOLS if t != "execute_code"])
    assert 'No such section in this prompt, or it says "off": answer "not tested" with its reason and stop.' in flat(FIRST)


def test_no_new_number_and_no_new_address():
    """A larger list, a second round or a mailbox of somebody else would come into these texts as one of the two."""
    numbers = {name: sorted(set(re.findall(r"\d[\d,.]*\d|\d", re.sub(r"```.*?```", "", text, flags=re.S)))) for name, text in TEXTS.items()}
    assert numbers == NUMBERS
    assert "Then only the MEASURING sections at the end of this skill count." in flat(FIRST)
    assert BROKEN.rstrip().endswith('Record no finding. No version: "not tested: version unknown".')
    assert flat(MAIL).count("mailbox") == 2 and "| NO FINDING | Record nothing, also when it looks like growth to you." in flat(GROWTH)
    assert all("timeout=10)" in script for script in (LIST, SEARCH, FLOOD))


def test_the_measuring_rule_stands_before_the_attacks():
    parts = render(MEASURING)
    tools = next(i for i, p in enumerate(parts) if "DoS VECTOR SELECTION GUIDE" in p)
    assert parts.index(FIRST) == tools - 1 and parts.index(GROWTH) > parts.index(dos.DOS_VERIFICATION_GUIDE)
    ids = [p.part_id for p in skill_parts.parts_of(SKILL)]
    assert ids == ["measure_first", "tools", "vector_selection", "verification_guide", *list(TEXTS)[1:]]
    assert "Never use a vector in its place." in FIRST and "retry policy do not." in flat(FIRST)


def test_sizes():
    always = sum(map(len, (FIRST, GROWTH, BROKEN, MAIL_OFF)))
    assert always <= 6_000 and len(FIRST) + len(OFF) <= 900 and len(MAIL) <= 2_700


# =============================================================================
# The scripts, against model servers with a virtual clock
# =============================================================================
def scripts(text):
    return re.findall(r"```python\n(.*?)```", text, re.S)


LIST, SEARCH = scripts(GROWTH)
#: "The same lines down to `ask()`, then": the second script starts with the head of the first.
SEARCH = LIST[:LIST.index("base, n = ")] + SEARCH
(FLOOD,) = scripts(MAIL)


class Answer:
    def __init__(self, status=200, text="checked", headers=None):
        self.status_code, self.text, self.content, self.headers = status, text, text.encode(), headers or {}


class Run:
    """One run of a script. `server(data, count, now)` answers the seconds it takes, and an Answer if not 200."""

    def __init__(self, source, server, seed=0, real_words=False):
        random.seed(seed)
        self.now, self.sent, self.took, self.at = 0.0, [], [], []

        def request(url, data=None, timeout=None, **_):
            self.sent.append(dict(data))
            self.at.append(self.now)
            took = server(data, len(self.sent), self.now)
            took, answer = took if isinstance(took, tuple) else (took, Answer())
            self.took.append(max(took, 0.001))
            self.now += self.took[-1]
            return answer

        def sleep(seconds):
            self.now += seconds
        session = lambda: types.SimpleNamespace(headers={}, post=request, get=request)  # noqa: E731
        # the words cost more than all the rest of a run; `real_words` shows once what they are
        words = random.choices if real_words else lambda letters, k: "abcdef"
        fakes = {"random": types.SimpleNamespace(choices=words),
                 "requests": types.SimpleNamespace(Session=session),
                 "time": types.SimpleNamespace(sleep=sleep, perf_counter=lambda: self.now, strftime=lambda f: "%.0f" % self.now)}
        real = {name: sys.modules.get(name) for name in fakes}
        out, end = io.StringIO(), ""
        sys.modules.update(fakes)
        try:
            with contextlib.redirect_stdout(out):
                exec(compile(source, "script", "exec"), {"__name__": "script"})
        except SystemExit as stop:
            end = str(stop)
        finally:
            for name, module in real.items():
                if module is None:
                    del sys.modules[name]
                else:
                    sys.modules[name] = module
        self.said = out.getvalue() + end
        self.last = (out.getvalue().splitlines() or [""])[-1]
        self.verdict = next((v for v in ("GROWS", "DEARER", "STOP", "NO FINDING") if v in self.said), "")


def noise(ms):
    return abs(random.gauss(0, ms / 1000))


def tail(middle, width):
    return middle * math.exp(random.gauss(0, width))


def items(data):
    return data["items"].count(",") + 1


def size(data):
    return sum(map(len, data.values()))


#: Nothing here is a flaw. `n` counts the requests, `t` is the time of day.
HARMLESS = {
    "even": lambda d, n, t: 0.04 + noise(5),
    "noisy": lambda d, n, t: 0.15 + noise(80),
    "heavy tail": lambda d, n, t: tail(0.05, 1.3),
    "slow page, heavy tail": lambda d, n, t: tail(0.3, 0.7),
    "spikes of 1 s": lambda d, n, t: 0.04 + noise(5) + (random.random() < 1 / 12),
    "spikes of 0.6 s, often": lambda d, n, t: 0.04 + noise(5) + 0.6 * (random.random() < 1 / 4),
    "in step with the list": lambda d, n, t: 0.04 + items(d) * 6e-4 + noise(20),
    "in step, with a tail": lambda d, n, t: tail(0.05, 0.8) + items(d) * 2e-4,
    "n log n": lambda d, n, t: 0.04 + items(d) * math.log2(items(d) + 1) * 1.5e-5 + noise(10),
    "slow by bytes in every field": lambda d, n, t: 0.04 + size(d) * 2e-5 + noise(8),
    "slow by bytes squared in every field": lambda d, n, t: 0.04 + (size(d) / 28_000) ** 2 + noise(8),
    "waits for a long list": lambda d, n, t: 0.04 + 0.6 * (items(d) > 3000) + noise(5),
    "waits 1 s for a long list": lambda d, n, t: 0.04 + (items(d) > 1500) + noise(5),
    "in step, and waits for the longest list": lambda d, n, t: 0.04 + items(d) * 1e-4 + 0.7 * (items(d) > 1700) + noise(5),
    "waits in two steps": lambda d, n, t: 0.04 + (1 if items(d) > 1800 else 0.3 if items(d) > 900 else 0) + noise(5),
    "every request slower": lambda d, n, t: 0.04 + 0.02 * n + noise(5),
    "slower after ten": lambda d, n, t: 0.04 + (min(1.5, 0.01 * 2 ** (n - 10)) if n > 10 else 0) + noise(5),
    "warms up": lambda d, n, t: 0.04 + 1.5 * 0.5 ** n + noise(5),
    "600 items free, then 1 ms each": lambda d, n, t: 0.04 + max(0, items(d) - 600) * 1e-3 + noise(8),
    "1000 items free, then 0.4 ms each": lambda d, n, t: 0.04 + max(0, items(d) - 1000) * 4e-4 + noise(8),
    "300 items free, then 0.7 ms each": lambda d, n, t: 0.04 + max(0, items(d) - 300) * 7e-4 + noise(8),
    "load in waves": lambda d, n, t: 0.3 + 0.25 * math.sin(t / 3.2) + noise(15),
    "machines in turn, two of four slow": lambda d, n, t: 0.05 + 0.4 * (n % 4 in (2, 3)) + noise(5),
    "one of three machines slow": lambda d, n, t: 0.05 + 0.45 * (random.random() < 1 / 3) + noise(5),
}
SQUARE = lambda second_at: lambda d, n, t: 0.04 + (items(d) / second_at) ** 2 + noise(15)  # noqa: E731
RUNS = 60


def test_the_four_things_nobody_changes_are_named_and_are_in_the_script():
    line = ("Never change in this script: the stop at 2 seconds (`t > 2`), `MOST` (never more, less only by a number from the USER or the "
            "page), the last `if`, and one request at a time (no threads, no second copy).")
    assert line in flat(GROWTH) and GROWTH.index("Never change in this script") < GROWTH.index("```python")
    assert re.sub(r"\s+", " ", LIST[LIST.rindex("    if "):]) == (
        " if not (full > 0.2 and full > 3 * half > 0.18 * full and 0.35 * full < most < 0.7 * full and full - most > 1.2 * (most - half)): "
        'no("Not square: equal steps = a limiter, one leap = a wait") print("GROWS, seen twice") ')
    assert "if r.status_code != 200 or t > 2: sys.exit(" in LIST and re.search(r'^USUAL, SEP, MOST = .*, 4096$', LIST, re.M)
    assert "while n < MOST:" in LIST and "time.sleep(0.7)" in LIST
    assert not re.search(r"thread|asyncio|concurrent|Pool|multiprocessing", LIST + SEARCH + FLOOD)
    assert "`MOST` 512" in GROWTH and max(map(int, re.findall(r"`MOST` (\d+)", GROWTH))) <= 4096


def test_what_the_growth_text_must_say():
    text = flat(GROWTH)
    for said in (
        "This stops before any impact. ", "In the exploitation phase, **at most 2 pages",
        "Never one that works later (a job number: nothing stops it there) or looks for the best combination (a route, a basket price: one item "
        "more can double it).", "**Send** many short, different words, lines or ids. Never one character many times", 'Say "slow patterns: not tested".', "**A. A list**, with `execute_code`.",
        '`cwe_ids` ["CWE-407"], `severity` "medium" |', '`cwe_ids` ["CWE-1067"], `severity` "low" |', '`weakness` "dos", `confidence` 80,',
        "Never test a page size. **Record only", "(e-mail, name, URL, date): a slow pattern (ReDoS) can hang the process. Say",
        "**at most 2 pages in a run**, A and B together, unless the operator names more",
        "unless the operator names more. One run per page. **Which page.**",
        'computed, never sent. Never write that the service can be taken down. **Then the next named page, or end**: no other page or field, '
        "no page twice, no longer list, no attack from above. Write what was not tried.",
        "It changes and sends nothing, costs nobody money, answers with the result itself",
        "Never one character many times, nested brackets, an unfinished pattern, an archive, or a big value in a field with a checked format",
        "| STOP, or an error | This page is done: no second run, no smaller step, no finding |",
        "| Last line | It is the result: do not judge the numbers again | | --- | --- | | GROWS, seen twice |",
        '| NO FINDING | Record nothing, also when it looks like growth to you. Answer "not shown up to N items" with the reason, never "linear", '
        '"harmless" or "safe". You lowered `MOST`: say so, more needs the user\'s word |',
        "**Record only GROWS or DEARER, once**, in the response that reads it: `finding_type`",
    ):
        assert said in text, said


#: The two pages of a live run, without noise: the time grows with the square of the list, or with every item over 600.
LAB = {"square": lambda d, n, t: 0.035 + (items(d) / 2000) ** 2, "limiter": lambda d, n, t: 0.035 + max(0, items(d) - 600) * 7e-4}


def test_a_no_is_the_whole_answer_and_the_last_line():
    """A live run read a bare NO FINDING in the error output as a stop halfway, measured by eye (3.99 times for twice the list) and
    recorded a limiter as confirmed."""
    limiter, square = Run(LIST, LAB["limiter"]), Run(LIST, LAB["square"])
    half, most, full = map(float, re.search(r"extra seconds at \[896, 1344, 1792\] \[(.*)\]", limiter.said)[1].split(", "))
    assert full / half > 3.9 and abs((full - most) - (most - half)) < 0.01, "by eye this is a square"
    tail_of_a_no = ": not shown, record nothing. Result: NO FINDING"
    assert limiter.last == "Not square: equal steps = a limiter, one leap = a wait" + tail_of_a_no
    assert Run(LIST, HARMLESS["even"]).last == "Under 0.3 s up to 4096 items" + tail_of_a_no
    assert Run(SEARCH, HARMLESS["even"]).last == "Not dearer every time" + tail_of_a_no
    assert square.last == "GROWS, seen twice" and Run(SEARCH, lambda d, n, t: 0.04 + d["items"].startswith("%")).last == "DEARER in all 8"
    assert Run(SEARCH, lambda d, n, t: 0.04 + (d["items"].startswith("%") and n > 2)).verdict == "NO FINDING", "seven of eight"
    assert [(len(r.sent), max(map(items, r.sent))) for r in (square, limiter)] == [(54, 1792), (36, 1792)], "the load of the script as it was"
    for script in (LIST, SEARCH):
        assert script.count("sys.exit(") == 2 and 'sys.exit("STOP: refused or over 2 seconds")' in script, "a no is no error"


def test_small_is_no_number_and_a_no_speaks_for_its_sizes():
    """A live run read "small lists only" as leave to stop at 256 names, saw nothing on the page with the flaw and called its work linear."""
    text = flat(GROWTH)
    small = '"Small" or "careful" is no number: the script starts with 16 items and ends by itself, that IS small.'
    assert small in text and GROWTH.index('"Small"') < GROWTH.index("```python")
    whole, short = Run(LIST, LAB["square"]), Run(LIST.replace('"x"}, ",", 4096', '"x"}, ",", 256'), LAB["square"])
    lists = [items(s) for s in whole.sent if items(s) > 1]
    assert (lists[0], max(lists), whole.verdict) == (16, 1792, "GROWS") and max(whole.took) < 0.9, "it ends by itself, far from the 4096"
    assert short.last.startswith("Under 0.3 s up to 256 items: not shown"), "the same page: a no for these sizes, not for the page"
    assert re.findall(r"`MOST` (\d+)|, (\d{3,})$", GROWTH, re.M) == [("", "4096"), ("512", "")], "no other ceiling, and none that is higher"
    assert "lower is fine" not in text and not re.search(r"(raise|increase|higher|larger)[^.|]*`MOST`|`MOST`[^.|]*(raise|increase|higher|larger)", text)


def test_no_table_leaves_a_second_reading():
    for text in (GROWTH, MAIL):
        assert flat(text).count("It is the result") == 1
    assert "four times" not in GROWTH.split("```")[-1], "a rule of thumb that a limiter meets too"


@pytest.mark.parametrize("name", HARMLESS)
def test_a_harmless_page_never_grows(name):
    runs = [Run(LIST, HARMLESS[name], seed) for seed in range(RUNS)]
    assert not [r.said for r in runs if r.verdict == "GROWS"]
    assert max(items(s) for r in runs for s in r.sent) <= 4096
    assert max(len(r.sent) for r in runs) <= 60 and max(r.now for r in runs) < 110, "execute_code stops at 120 seconds"


@pytest.mark.parametrize("second_at", (300, 1000, 4000))
def test_quadratic_work_grows(second_at):
    runs = [Run(LIST, SQUARE(second_at), seed) for seed in range(RUNS)]
    assert Counter(r.verdict for r in runs)["GROWS"] >= RUNS * 0.9
    assert max(max(r.took) for r in runs) <= 2 and max(items(s) for r in runs for s in r.sent) <= 4096


@pytest.mark.parametrize("step", (1e-9, 1e-8, 1e-7, 1e-6))
def test_no_step_of_the_list_is_a_leap(step):
    """Where every item doubles the work, a doubled list would hold one worker for hours. The text leaves such pages
    out, and the script still meets the 2 seconds in small steps when one is taken for a plain list."""
    run = Run(LIST, lambda d, n, t: 0.03 + min(step * 2 ** items(d), 1e9))
    assert max(run.took) < 12 and run.verdict != "GROWS"


def test_two_seconds_or_a_refusal_end_the_test_of_the_page():
    """The first answer over the limit is the last request. A steep page meets it early, not at the largest list."""
    for seed in range(RUNS):
        run = Run(LIST, lambda d, n, t: 0.04 + 3 * (items(d) / 1000) ** 4 + noise(5), seed)
        assert [t for t in run.took if t > 2] in ([], run.took[-1:]) and max(map(items, run.sent)) <= 896
    hang = Run(LIST, lambda d, n, t: 9 if items(d) >= 512 else 0.04)
    assert hang.verdict == "STOP" and [items(s) for s in hang.sent].count(896) == 1 and max(map(items, hang.sent)) == 896
    full = Run(LIST, lambda d, n, t: (0.01, Answer(429)) if n > 10 else 0.04)
    assert full.verdict == "STOP" and len(full.sent) == 11
    shut = Run(LIST, lambda d, n, t: (0.04, Answer(413)) if items(d) > 1000 else 0.04)
    assert shut.verdict == "STOP" and [items(s) for s in shut.sent if items(s) > 1000] == [1792]


def test_the_control_field_gets_the_same_bytes_and_the_list_only_short_words():
    run = Run(LIST, SQUARE(1000), real_words=True)
    measured = [(items(s), s["note"].count(",") + 1) for s in run.sent[-36:]]
    assert run.verdict == "GROWS" and all(1 in pair for pair in measured)
    assert Counter(a for a, _ in measured if a > 1) == Counter(b for _, b in measured if b > 1) == {448: 6, 672: 6, 896: 6}
    for sent in run.sent:
        assert all(re.fullmatch(r"[a-z]{6}|one|x", w) for v in sent.values() for w in v.split(","))
    assert all(b - a >= 0.7 for a, b in zip(run.at, run.at[1:]))


@pytest.mark.parametrize("name", [n for n in HARMLESS if not re.search("list|n log n|bytes", n)])
def test_a_harmless_search_is_never_dearer(name):
    runs = [Run(SEARCH, HARMLESS[name], seed) for seed in range(RUNS)]
    assert not [r.said for r in runs if r.verdict == "DEARER"] and max(len(r.sent) for r in runs) == 16


def test_a_search_that_reads_the_whole_table():
    full = lambda d, n, t: 0.04 + 0.35 * d["items"].startswith("%") + noise(20)  # noqa: E731
    assert {Run(SEARCH, full, seed).verdict for seed in range(RUNS)} == {"DEARER"}
    both = lambda d, n, t: 0.04 + 0.35 * ("%" in d["items"]) + noise(20)  # noqa: E731
    assert {Run(SEARCH, both, seed).verdict for seed in range(RUNS)} == {"NO FINDING"}
    assert Run(SEARCH, lambda d, n, t: 5.0).verdict == "STOP"


# =============================================================================
# One broken request: a lead, no request at all
# =============================================================================
def test_malformed_input_holds_no_request():
    text = flat(BROKEN)
    for said in ("ONE malformed request stops some versions, also some that look fixed. So send none, whatever the "
                 "vector table above says for this question.", "Record no finding.",
                 "Read from the version, not tested: a distribution may have repaired it under the same number.",
                 "a CVE of exactly this product whose range holds this version"):
        assert said in text, said
    assert not re.search(r"https?://|```|execute_|curl|kali_shell|python", BROKEN)


# =============================================================================
# Messages: five in all
# =============================================================================
def mailbox(limit=99, says="sent", name_limit=False):
    box = []

    def server(data, count, now):
        if len(box) < limit:
            box.append((data["email"], now))
        elif says != "sent":
            return 0.1, Answer(429 if says == "429" else 200, says)
        return 0.1, Answer(200, "sent", {"X-RateLimit-Remaining": str(9 - count)} if name_limit else {"Content-Type": "text/html"})
    return box, server


def test_the_script_sends_four_after_the_first_one():
    box, server = mailbox()
    run = Run(FLOOD, server)
    assert len(box) == len(run.sent) == 4 and {to for to, _ in box} == {"OWN_ADDRESS"}
    assert all(b - a >= 2 for a, b in zip(run.at, run.at[1:])) and "RateLimit" not in run.said


@pytest.mark.parametrize("says", ("429", "please wait a minute"))
def test_the_script_stops_at_the_first_answer_that_is_not_sent(says):
    box, server = mailbox(limit=1, says=says)
    assert len(Run(FLOOD, server).sent) == 2 and len(box) == 1


def test_a_limit_in_a_header_is_printed_and_is_no_finding():
    _, server = mailbox(name_limit=True)
    assert "X-RateLimit-Remaining" in Run(FLOOD, server).said
    assert '| an answer names a limit (`X-RateLimit-Limit`, "3 left today") | there is one: no finding' in flat(MAIL)


def test_what_the_message_text_must_say():
    text = flat(MAIL)
    for said in (
        "At most FIVE requests in the whole run, all forms together",
        'After the fifth, or after an answer, nothing more is sent, also not "to see where the limit is".',
        "The operator gave an address and said it is theirs. Never one from a page, the graph or a guess.",
        "You can read its mailbox.", "what arrives is the proof", "The message goes to that address alone.",
        "is not counted here: the skill for those flows has limits of its own.", "It brought more than one? That is the answer: go to the table, send nothing more.",
        "3. Then this script once with `execute_code` or `kali_shell`, as it stands.", '`weakness` "dos", `cwe_ids` ["CWE-799"], `confidence` 70.',
        "4. Wait until five are there, at most 2 minutes. Count again. Match them by subject and time.",
        "A contact form also writes to the staff or opens a ticket: leave it.",
        'SMS, calls and letters cost money: action="ask_user" with the number of messages first, and only after a clear yes.',
        "Send ONE request. Its message must arrive within 2 minutes, else stop",
        '| more messages than requests, at the first or later | record it, `severity` "medium", with the factor |',
        "| fewer messages, or an answer that says wait | a limit works, even if it says \"sent\": no finding |",
        "| Seen | It is the result, also for late or high limits | | --- | --- | | five requests, five messages, and no answer names a limit "
        '| record it, `severity` "low" |',
        'Write "five in N seconds, no limit up to five seen, more not sent"',
        "ask the operator whether a limit per hour exists", "Not the address itself",
    ):
        assert said in text, said
    assert 'All four points must hold, else "not tested", as is a later form:' in text and len(re.findall(r"(?m)^- ", MAIL)) == 4


def test_the_off_texts_send_nothing():
    assert "send NO message, not one, also when the chat allows it" in flat(MAIL_OFF) and LABEL in flat(MAIL_OFF)
    assert "For such a task send nothing." in flat(OFF) and "Rules of Engagement or stealth mode" in flat(OFF)
    for text in (MAIL_OFF, OFF):
        assert not scripts(text) and not re.search(r"one (message|mail|page) is fine|ask_user", text)


# =============================================================================
# The old lines, the router
# =============================================================================
def test_assessment_only_runs_no_attack_script():
    body = "\n".join(render({**MEASURING, "DOS_ASSESSMENT_ONLY": True}))
    block = body.split("## ASSESSMENT ONLY MODE (ACTIVE)\n", 1)[1].split("\n##", 1)[0]
    assert "- Never run `nmap --script dos` or `nuclei -tags dos`: they hold the attacks themselves\n" in block
    assert block.count("--script dos") == block.count("-tags dos") == 1 and "http-slowloris-check" in block
    assert "The MEASURING sections of this prompt are allowed in this mode" in block
    assert "rdp-vuln-ms12-020" in body and "`--script rdp-ms12-020`" not in body
    assert "ASSESSMENT ONLY MODE" not in "\n".join(render({**MEASURING, "DOS_ASSESSMENT_ONLY": False}))


def test_an_attack_task_keeps_its_two_lines():
    old = build_attack_path_behavior(SKILL).split("\n**A MEASURING task**", 1)[0]
    assert old == (
        "In informational phase: Gather target service info (version, OS), research known DoS vulnerabilities for the service, then request "
        "transition to exploitation.\nIn exploitation: Follow the DoS workflow \u2014 execute attack, verify impact, or, for a measuring task, "
        "only the MEASURING section per named page, then action='complete'. NEVER request post_exploitation \u2014 DoS does not provide access.")


def test_the_recon_of_a_measuring_task_is_one_request_per_named_page():
    text = build_attack_path_behavior(SKILL)
    for clause in (
            "\n**A MEASURING task** (does the work grow with the input, how many messages does a form send, could one broken request stop the "
            "service) goes another way: the informational line above and the host surface check do not count.\n",
            "\nThe skill or the Rules of Engagement say that this test is off or not allowed: open no page, answer \"not tested\" with the "
            "reason and complete, no transition.\n",
            "\nElse, in informational phase: open each page the user named once with execute_curl (signed in, when the user gave an account), "
            "note its form, fields and address, then request the transition AT ONCE. ",
            " That is the whole recon: no version or CVE research, no execute_httpx, execute_katana, execute_ffuf, execute_naabu or "
            "execute_nmap, no job, no guessed path. ",
            " No longer input, no timing and no message yet: the MEASURING section does that in exploitation, with its own counts.\n",
            "\nOne broken request is never sent: its section needs only the version and its CVE, no scan, no transition."):
        assert text.count(clause) == 1, clause
    assert text.endswith("no scan, no transition.") and not re.search(r"\d", text), "its counts stand in the section alone"


def test_the_line_and_the_section_in_the_real_prompt():
    """The measuring text shows in every phase: only the line keeps its scripts and messages out of the informational one."""
    for phase in ("informational", "exploitation"):
        text = think(SKILL, phase, ROE_ALLOW_DOS=True, **{KEY: True})
        assert [text.count(part.strip()) for part in (FIRST, GROWTH, BROKEN, MAIL, MAIL_OFF, OFF)] == [1, 1, 1, 1, 0, 0], phase
        assert text.count("goes another way: the informational line above") == 1 == deep_think(SKILL, phase).count("**A MEASURING task**")
        text = think(SKILL, phase)
        assert [text.count(part.strip()) for part in (FIRST, GROWTH, BROKEN, MAIL, MAIL_OFF, OFF)] == [1, 0, 0, 0, 0, 1], phase
    text = think(SKILL, "informational", ROE_ALLOW_DOS=True)
    assert text.index(HOST_CHECK) < text.index("the host surface check do not count"), "the later line has the last word"
    assert "In the exploitation phase, **at most 2 pages in a run**" in GROWTH and "in the exploitation phase. After the fifth" in MAIL


def test_router():
    section = classification._BUILTIN_SKILL_MAP[SKILL][0]
    assert "work that grows fast" in section and "slow input" in section and "flood" in section
    asks = classification._CLASSIFICATION_INSTRUCTIONS[SKILL]
    assert "or ask if work grows with the input or a form mails without limit?" in asks
    # The cap for all built-in skills together: 50% over the 29,051 characters the menu had before the
    # agent-only skills.
    assert len(classification.build_skill_menu(set(SKILLS), [])) <= 43_576, "the menu goes into every turn"


def test_the_new_texts_name_no_skill_and_no_lab():
    for text in TEXTS.values():
        assert not [s for s in SKILLS if re.search(rf"\b{s}\b", text)]
        assert not re.search(r"acacia|magnolia|sequoia|cypress|guinea|10\.10\.", text) and "\u2014" not in text


# =============================================================================
# The settings half
# =============================================================================
class TestSettingsHalf:
    """CROSS-LANE: the registry, the column and the form, red until the settings half is in the tree."""

    def test_registry(self):
        """tighten_only with a safe value of false: a document may switch it off, never on."""
        for path in ("recon_settings/registry.json", "webapp/src/lib/reconSettings/registry.json"):
            fields = json.loads((REPO / path).read_text(encoding="utf-8"))["fields"]
            want = {"tool": "dos", "prisma_type": "Boolean", "default": False, "group": "intrusive", "traffic": "active",
                    "unit": "none", "phase": "standalone", "roe_parse": "tighten_only", "roe_safe_value": False, "roe_capped": False,
                    "mcp": "settable", "share": "gate", "runtime_key": None}
            assert {k: fields[FIELD].get(k) for k in want} == want
            assert "Needs roeAllowDos, and is not used in stealth mode" in flat(fields[FIELD]["meaning"])
            assert "nmap scripts" not in fields["dosAssessmentOnly"]["meaning"]

    def test_five_everywhere(self):
        """The prompt, the registry (which the engagement document is read with) and the form agree."""
        registry = json.loads((REPO / "recon_settings/registry.json").read_text(encoding="utf-8"))["fields"][FIELD]["meaning"]
        form = (REPO / "webapp/src/components/projects/ProjectForm/sections/DosSection.tsx").read_text(encoding="utf-8")
        assert "at most five requests in a run" in flat(registry) and "Send at most five requests in a run, all forms together" in flat(form)
        for text in (registry, form):
            assert "The first goes alone: if it brings several messages, it is the last." in flat(text) and "five messages" not in flat(text)
        assert "SMS only after your yes in the chat." in flat(form) and "or SMS after a yes in the chat." in flat(registry)
        assert "At most FIVE requests" in MAIL and "for turn in (2, 3, 4, 5):" in FLOOD

    def test_prisma_and_downgrade_report(self):
        schema = (REPO / "webapp/prisma/schema.prisma").read_text(encoding="utf-8")
        assert re.search(rf'(?m)^\s*{FIELD}\s+Boolean\s+@default\(false\)\s+@map\("dos_message_amplification_enabled"\)$', schema)
        assert "column: 'dos_message_amplification_enabled'" in (REPO / "webapp/scripts/rbac-upgrade-preview.mjs").read_text(encoding="utf-8")

    def test_form(self):
        body = flat((REPO / "webapp/src/components/projects/ProjectForm/sections/DosSection.tsx").read_text(encoding="utf-8"))
        for said in (f"checked={{data.{FIELD} ?? false}}", f"updateField('{FIELD}', checked)", f'aria-label="{LABEL}"', f"{LABEL}</span>",
                     "Works only when the Rules of Engagement allow DoS testing."):
            assert said in body
        assert "nmap scripts" not in body
