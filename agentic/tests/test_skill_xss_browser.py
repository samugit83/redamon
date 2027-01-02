"""xss, the parts whose proof is a browser: the product in the console, sanitizers, templates, policies, delivery.

The scripts are cut out of the prompt and run through the browser tool's own wrapper. The agent image has no Chromium, so a
small stand-in plays the page: one that runs the code and those that only look as if they did. Every payload was also run in
the sandbox's real Chromium before it was written here: a changed shape needs that run again.
"""

import ast
import contextlib
import fnmatch
import importlib.util
import io
import re
import sys
import types
from pathlib import Path
from urllib.parse import unquote, unquote_plus, urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "mcp" / "servers"))

if importlib.util.find_spec("fastmcp") is None:
    class _NoServer:
        def __init__(self, *args, **kwargs):
            pass

        def tool(self, *args, **kwargs):
            return lambda function: function
    sys.modules["fastmcp"] = types.ModuleType("fastmcp")
    sys.modules["fastmcp"].FastMCP = _NoServer

import playwright_server  # noqa: E402
from prompts import client_side_dom_prompts as client_side, skill_parts, xss_prompts as xss  # noqa: E402
from prompts.stealth_rules import STEALTH_MODE_RULES  # noqa: E402
from record_skill_golden import ALL_OFF, ALL_TOOLS, render_workflow  # noqa: E402

PROOF, POLICY, SANITIZER, TEMPLATES, DELIVERY = (
    xss.XSS_BROWSER_PROOF, xss.XSS_CSP_BYPASS_EXTRA, xss.XSS_MXSS_SANITIZER, xss.XSS_CSTI, xss.XSS_DELIVERY_CHAINS)
PARTS = {"browser_proof": PROOF, "csp_bypass_extra": POLICY, "mxss_sanitizer": SANITIZER, "csti": TEMPLATES, "delivery_chains": DELIVERY}
NEW = "\n".join(PARTS.values())
SITE, OWN = "https://app.example.com", "https://plum.invalid"


def flat(text: str) -> str:
    return " ".join(text.split())


def render(settings=None, tools=ALL_TOOLS) -> list:
    return render_workflow("xss", settings or {}, tools, False, [])


def shown(parts: list) -> list:
    return [part_id for text in parts for part_id, constant in PARTS.items() if text == constant]


def block(text: str) -> str:
    return re.search(r"```python\n(.*?)```", text, re.S)[1]


# -- Where the parts show -------------------------------------------------------------

@pytest.mark.parametrize("settings, wanted", [
    ({}, list(PARTS)),
    ({"XSS_CSP_BYPASS_ENABLED": False}, [p for p in PARTS if p != "csp_bypass_extra"]),
    ({"XSS_BLIND_CALLBACK_ENABLED": True}, list(PARTS)),
    ({"XSS_DALFOX_ENABLED": False}, list(PARTS)),
    ({"ROE_FORBIDDEN_CATEGORIES": ["exploitation"]}, []),
    ({"ROE_ENABLED": False, "ROE_FORBIDDEN_CATEGORIES": ["exploitation"]}, []),
    ({"ROE_FORBIDDEN_CATEGORIES": ["dos"]}, list(PARTS)),
    ({"ROE_MAX_SEVERITY_PHASE": "informational"}, []),
    ({"ROE_MAX_SEVERITY_PHASE": "exploitation"}, list(PARTS)),
    ({"STEALTH_MODE": True}, []),
], ids=str)
def test_what_the_engagement_leaves(settings, wanted):
    assert shown(render(settings)) == wanted


def test_without_the_browser_tool_the_old_text_stands_alone():
    parts = render(tools=tuple(t for t in ALL_TOOLS if t != "execute_playwright"))
    assert shown(parts) == [] and parts[-1] == xss.XSS_PAYLOAD_REFERENCE


def test_no_switch_of_another_skill_reaches_them():
    assert shown(render(ALL_OFF)) == [p for p in PARTS if p != "csp_bypass_extra"]


def test_the_order_of_the_prompt_is_the_order_of_the_registry():
    parts = render({"XSS_BLIND_CALLBACK_ENABLED": True})
    assert parts[1:] == [xss.XSS_BLIND_WORKFLOW, PROOF, xss.XSS_PAYLOAD_REFERENCE, POLICY, SANITIZER, TEMPLATES, DELIVERY,
                         client_side.XSS_CLIENT_SIDE_POINTER]
    assert [part.part_id for part in skill_parts.parts_of("xss")] == [
        "tools", "blind_workflow", "browser_proof", "payload_reference",
        "csp_bypass_extra", "mxss_sanitizer", "csti", "delivery_chains", "client_side_pointer"]


def test_the_part_on_policies_stands_right_behind_the_table_it_corrects():
    parts = render()
    before = parts[parts.index(POLICY) - 1]
    assert "| `default-src 'none'` and no script-src |" in before and before.rindex("\n## ") < before.index("| `default-src 'none'`")
    assert "Where the table above says something else, this is right:" in POLICY


def test_size():
    always = [text.strip() for part, text in PARTS.items() if part != "csp_bypass_extra"]
    assert sum(map(len, always)) <= 6_000
    assert len(POLICY.strip()) <= 1_450


# -- A stand-in for the browser --------------------------------------------------------

RUNS = re.compile(r"console\.log\((\d+)\*(\d+)\+origin\)")
SAYS = re.compile(r"alert\('([^']*)'\)")


class Answer:
    def __init__(self, text="", status=200, headers=None, breaks=False):
        self._text, self.status, self.headers, self._breaks = text, status, headers or {}, breaks

    def text(self):
        if self._breaks:
            raise RuntimeError("Response body is unavailable for redirect responses")
        return self._text


class Stream(Answer):
    """An answer that never ends: reading it costs the call its 60 seconds and everything it would have printed."""

    def text(self):
        raise AssertionError("the call waits for ever")


class Browser:
    """One page of SITE that takes the input of its address. `kind` says what the page does with it."""

    def __init__(self, kind="runs", kept=None):
        self.kind, self.kept, self.routes, self.handlers, self.visited, self.cookies = kind, kept, [], {}, [], []
        self.url, self.contexts_closed, self.leaves_for = "about:blank", 0, None

    # what the wrapper uses
    def launch(self, **kwargs):
        return self

    def new_context(self, **kwargs):
        return self

    def new_page(self):
        return self

    def close(self):
        self.contexts_closed += 1

    # what a script uses
    def on(self, event, handler):
        assert isinstance(handler, types.FunctionType), "the real one refuses a built-in method as handler"
        self.handlers.setdefault(event, []).append(handler)

    def wait_for_timeout(self, milliseconds):
        target, self.leaves_for = self.leaves_for, None
        if target and milliseconds >= 1000:
            self.goto(target, "commit")

    def add_cookies(self, cookies):
        self.cookies += cookies

    def route(self, pattern, handler):
        self.routes.append((pattern, handler))

    def tell(self, event, value):
        for handler in self.handlers.get(event, []):
            handler(value)

    def say(self, text):
        self.tell("console", types.SimpleNamespace(text=text))

    def finished(self, answer):
        self.tell("response", answer)
        self.tell("requestfinished", types.SimpleNamespace(response=lambda: answer))

    def ask(self, text):
        self.tell("dialog", types.SimpleNamespace(type="alert", message=text, dismiss=lambda: None))

    def goto(self, url, wait_until="load"):
        self.visited.append(url)
        self.waited, self.leaves_for = wait_until, None
        for pattern, handler in self.routes:
            if fnmatch.fnmatchcase(url, pattern):
                given = {}
                handler(types.SimpleNamespace(fulfill=lambda **kwargs: given.update(kwargs)))
                self.url = url
                answer = self.opened(given)
                if wait_until == "load" and self.leaves_for:
                    self.goto(self.leaves_for)
                return answer
        assert url.startswith((SITE, "http://TARGET")), f"a request to a stranger: {url}"
        self.url = url
        answer = self.page(unquote(urlsplit(url).query))
        if self.kind == "hangs" and wait_until == "load":
            raise TimeoutError("Page.goto: Timeout 30000ms exceeded.")
        return answer

    def opened(self, given):
        """The tester's own page: what it holds is what it was given, a `location=` in it is followed later."""
        self.own = given
        target = re.search(r'location="([^"]+)"', given["body"])
        self.leaves_for = target and target[1]
        return Answer(given["body"])

    def page(self, sent):
        kind, code, alert = self.kind, RUNS.search(sent), SAYS.search(sent)
        product = str(int(code[1]) * int(code[2])) if code else ""
        headers = {"policy": {"content-security-policy": "script-src 'nonce-a'"}, "cached": {"x-cache": "HIT"}}.get(kind, {})
        headers = {"set-cookie": "sid=1", **headers}
        if kind in ("own dialog", "own dialog and runs"):
            self.say("Welcome")
            self.ask("Welcome")
        if kind == "echo":
            self.say(sent)
            self.ask(sent)
        if kind == "policy":
            self.say(f"Refused to run '{sent}'")
        if kind == "cached":
            self.say(self.kept + SITE)
        if kind == "calculator":
            self.say(product)
            self.say(f"{product} at {self.url}")
        if kind == "repeats in a dialog":
            self.ask(f"No results for {sent}")
        if kind == "echo that the server answers":
            self.say(product + SITE)
        if kind in ("server computed", "echo that the server answers"):
            self.finished(Answer(f"<p>{product}</p>"))
        self.finished(Answer(sent, breaks=kind == "redirects"))
        if kind == "stream":
            self.tell("response", Stream())
        if kind == "only after the own page":
            kind = "runs" if any("signin=1" in url for url in self.visited[:-1]) else "escapes"
        if kind in ("runs", "redirects", "stream", "hangs", "own dialog and runs", "null", "log line in front"):
            if kind == "log line in front":
                self.say("ready")
            if code:
                self.say(product + ("null" if kind == "null" else SITE))
            if alert:
                self.ask(alert[1])
        return Answer(sent, headers=headers)


def play(script: str, browser: Browser, monkeypatch) -> str:
    """Run a script as execute_playwright does: its own wrapper, with the browser exchanged."""
    api = types.ModuleType("playwright.sync_api")
    api.sync_playwright = lambda: contextlib.nullcontext(types.SimpleNamespace(chromium=browser))
    monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", api)

    def run(wrapped, timeout):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            exec(compile(wrapped, "<script>", "exec"), {"__name__": "__main__"})
        return out.getvalue()
    monkeypatch.setattr(playwright_server, "_run_playwright_script", run)
    said = playwright_server.execute_playwright(script=script)
    assert not said.startswith("[ERROR]"), said
    assert browser.contexts_closed == 2
    return said


# -- The proof ----------------------------------------------------------------------------

@pytest.mark.parametrize("kind, ran, server", [
    ("runs", True, False),
    ("redirects", True, False),
    ("stream", True, False),
    ("hangs", True, False),
    ("log line in front", True, False),
    ("own dialog and runs", True, False),
    ("escapes", False, False),
    ("own dialog", False, False),
    ("echo", False, False),
    ("policy", False, False),
    ("cached", False, False),
    ("calculator", False, False),
    ("null", False, False),
    ("server computed", False, True),
    ("echo that the server answers", True, True),
])
def test_the_product_shows_only_where_the_code_ran(kind, ran, server, monkeypatch):
    said = play(block(PROOF), Browser(kind, kept="11111111"), monkeypatch).splitlines()
    assert re.match(rf"\d{{4}} \d{{4}} RAN {ran} SERVER {server} \[", said[0]), said[0]


def test_a_page_that_never_ends_still_gives_its_answer(monkeypatch):
    browser = Browser()
    play(block(PROOF), browser, monkeypatch)
    assert browser.waited == "commit" and "page.wait_for_timeout(4000)" in block(PROOF)


def test_a_frame_without_the_sites_cookies_is_told_apart(monkeypatch):
    said = play(block(PROOF), Browser("null"), monkeypatch)
    assert re.search(r"RAN False SERVER False \['\d+null'\]", said)
    assert "\n- Product with `null` (a `data:` frame) or a host out of scope, RAN True or not: a lead.\n" in PROOF


def test_the_second_line_shows_policy_age_and_log(monkeypatch):
    policy = play(block(PROOF), Browser("policy"), monkeypatch)
    assert "200 [('content-security-policy', \"script-src 'nonce-a'\")]" in policy and "Refused to run" in policy
    assert "200 [('x-cache', 'HIT')]" in play(block(PROOF), Browser("cached", kept="1"), monkeypatch)


def test_the_product_is_in_no_request_and_new_in_every_call(monkeypatch):
    calls = []
    for _ in range(20):
        browser = Browser()
        product = re.search(r"'(\d+)https", play(block(PROOF), browser, monkeypatch))[1]
        assert len(product) >= 7 and product not in unquote(browser.visited[0]) and len(browser.visited) == 1
        calls.append(product)
    assert len(set(calls)) > 15


def test_the_code_fits_into_every_place_the_text_puts_it(monkeypatch):
    browser = Browser()
    play(block(PROOF), browser, monkeypatch)
    code = re.search(r"onerror=(.*)>", unquote(browser.visited[0]))[1]
    assert not re.search(r"""[\s'"`<>;]""", code) and RUNS.fullmatch(code)
    assert not re.search(r"""[\s'"`<>;]""", re.search(r"CODE = `(document\.title=.*?)`", PROOF)[1])


def test_what_counts_and_what_does_not():
    text = flat(PROOF)
    for said in (
            "In place of Step 6, unless a grader wants its `alert`.",
            "One call per try, new numbers each time (`RUN`: a random lowercase word):",
            "**Proven**: RAN True in two calls, False for the section's control.",
            "RAN False, SERVER True: `template_injection`. RAN False, your element there: CODE = "
            "`document.title={a}*{b}+origin`, read `page.title()`.",
            "`evaluate`, `set_content`, `add_script_tag`, `bypass_csp` prove nothing.",
            "**Signed in**: once per account (`-a`, `-b`), then `context.storage_state("):
        assert said in text, said


def test_a_place_ends_with_an_answer_also_when_nothing_ran():
    """A live run proved the first place, then sent about 25 values into the safe one: the table had no end."""
    assert ("no Step 2, 3, 3b, 3c, 7, 8. **A place** (page or area the task names, no other): its control, then each fitting row, step or way "
            "ONCE, up to the proof. Nothing ran: \"not shown\". That IS the answer: no shape, encoding, link or sink of your own, a line on what "
            "you left out. Then the next place from its control on; after the last the final answer, a line per place. A streak or budget "
            "message: these tries ARE its validation step. One call per try,") in flat(PROOF)
    assert not re.search(r"\d+ requests|, end\b|\bend\.", NEW), "a number nobody counts, or an end of the whole task"


@pytest.mark.parametrize("part, last", [
    (SANITIZER, "0: the next one. After the last: \"not shown\". 4. Then"),
    (TEMPLATES, "Vue needs `'unsafe-eval'`. No product: \"not shown\". Product, no code: a lead."),
    (POLICY, "Proof: RAN and the policy in one call. No row of either table ran: \"not shown\"."),
    (DELIVERY, "never a real user. None ran: a lead. Your page, in this browser only:"),
], ids=["sanitizer", "templates", "policy", "delivery"])
def test_every_section_says_what_ends_it(part, last):
    assert last in flat(part)
    if part in (TEMPLATES, POLICY):
        assert flat(part).endswith(last)


def test_a_stored_value_is_gone_when_its_call_ends():
    text = flat(PROOF)
    assert ("One browser call per value, alone: save, open, read, in `finally` delete it or put the old back. At most 10 values a place, "
            "then ONE look at the list: open no deleted one, save no more. **Record**") in text
    # The harmless word, the control, a row each, the code twice: the limit must leave room for the whole way.
    assert 1 + 1 + len(SHAPES) + 2 <= int(re.search(r"At most (\d+) values a place", text)[1])


def guidance() -> str:
    from prompts.base import build_attack_path_behavior
    return build_attack_path_behavior("xss")


def test_formatted_text_goes_straight_to_its_section():
    """Deep Think and LATS read this line and no workflow: a live run planned the canary sweep and shapes of its own from it, and
    came to the row of the sanitizer that the page had named after 12 values."""
    before, formatted, other = guidance().split("\n")
    assert before.endswith("A field that keeps formatted text: its form and what cleans it are enough, no canary, store nothing yet. "
                           "Once vectors are mapped, request transition to exploitation.")
    assert formatted.startswith(
        "In exploitation, a field that keeps formatted text goes straight to the workflow's section FORMATTED TEXT (mXSS), if it is there: "
        "no canary, kxss or dalfox, no other sink of the page. Its control, then the row for the sanitizer the page names, letter for letter, "
        "ARE the disambiguating probe; no shape of your own, before or after. ")
    assert formatted.endswith("A template, a policy or a self-XSS: its own section, the same way.")
    assert other.startswith("Any other input: Follow the XSS workflow — canary sweep, kxss per-char filter probe, ")
    assert SANITIZER.strip().startswith("## FORMATTED TEXT (mXSS)\n")
    assert ("- NEVER spray payloads on every parameter blindly. Run the canary sweep (Step 3) and the per-char filter probe (Step 3b) FIRST "
            "(formatted text: straight to its section) -- blind spraying is noisy and gets WAFed.\n") in xss.XSS_TOOLS


def test_the_same_line_says_how_a_value_is_tried_and_what_comes_last():
    assert (" Sign in once per account. ONE browser call with the workflow's proof script (a product in the console, no alert), alone in its "
            "wave, saves one value, opens it (code: as your second account), reads and deletes it. Each row once, at most 10 values a page. "
            "Nothing ran: 'not shown', that is the answer. Then one look at the list: open no deleted value, save nothing new. A template,") in guidance()
    assert re.search(r"at most (\d+) values a page", guidance())[1] == re.search(r"At most (\d+) values a place", PROOF)[1]


def test_deep_think_and_the_tree_search_get_this_line():
    from orchestrator_helpers import lats
    from prompts.base import DEEP_THINK_PROMPT, REACT_SYSTEM_PROMPT
    assert "{attack_path_behavior}" in DEEP_THINK_PROMPT and "{attack_path_behavior}" in REACT_SYSTEM_PROMPT
    assert (Path(lats.__file__).parent / "nodes" / "think_node.py").read_text(encoding="utf-8").count("attack_path_behavior=build_attack_path_behavior(") == 2
    assert lats._skill_methodology({"attack_path_type": "xss"}) == guidance()


def test_the_guidance_of_every_turn_asks_for_every_place():
    assert guidance().endswith("then action='complete' once every page the task names has its PoC or its 'not shown'.")
    assert "\nOnce impact is proven on every page the task names, set `action='complete'` with" in render()[0]


def test_the_record_and_nothing_behind_it():
    assert flat(PROOF).endswith(
        "**Record** once a place, `chain_findings` in the same response: `vulnerability_confirmed`, `weakness` \"xss\", "
        "confidence 90 (a lead: 60), recon's lead in `related_finding_ids`; field, shape, version, policy, RAN; "
        "no cookie, token or password.")


def test_the_way_in_names_steps_that_exist():
    steps = re.search(r"a self-XSS: (Step 1), the phase change, then its section, no Step ([\w, ]+)\. ", flat(PROOF))
    for step in [steps[1].split()[1], *steps[2].split(", ")]:
        assert f"### Step {step}: " in xss.XSS_TOOLS, step
    assert "ABANDONMENT GATE" in xss.XSS_TOOLS


def test_stored_text_stays_the_testers_own():
    text = flat(PROOF)
    for said in (
            "**Stored text**: a preview, else your own draft. First a harmless word: it shows without cookies or as your second account: "
            "no code, \"not tested\". After a saving click `page.wait_for_timeout(2000)`. Never a review, ticket, comment or public name. "
            "Share only with your SECOND test account. One browser call per value, alone:",):
        assert said in text, said
    assert "Reflected or in your own draft only." in POLICY


def test_no_live_session_is_left_behind():
    written = set(re.findall(r"/tmp/[\w.-]+", NEW))
    removed = re.search(r"Last step: `rm -f (/tmp/\S+)`", PROOF)[1]
    assert written - {removed.rstrip("*")} == {"/tmp/xss-RUN-a.json"}
    assert all(fnmatch.fnmatchcase(path, removed) for path in written)


# -- The old Step 6 -------------------------------------------------------------------------

@pytest.mark.parametrize("kind, confirmed", [
    ("runs", True), ("own dialog and runs", True), ("own dialog", False), ("escapes", False), ("echo", False), ("repeats in a dialog", False)])
def test_a_pages_own_dialog_confirms_nothing_in_the_old_step_either(kind, confirmed, monkeypatch):
    text = render()[0]
    step = text[text.index("### Step 6: Verify execution"):]
    said = []
    exec(block(step), {"execute_playwright": lambda call: said.append(play(call["script"], Browser(kind), monkeypatch))})
    assert said[0].startswith("XSS CONFIRMED:" if confirmed else
                              "NOT CONFIRMED: no dialog said exactly XSS-PROOF, the text your alert must have. Seen: [")


def test_another_text_in_the_alert_is_told_to_the_agent(monkeypatch):
    """The payloads of the reference table say 1 or the host: the step must not call them not executed."""
    step = render()[0].partition("### Step 6: Verify execution")[2]
    said = []
    exec(re.sub(r"alert\((\W*)XSS-PROOF", r"alert(\g<1>1", block(step)),
         {"execute_playwright": lambda call: said.append(play(call["script"], Browser("runs"), monkeypatch))})
    assert said[0].startswith("NOT CONFIRMED: no dialog said exactly XSS-PROOF") and "'message': '1'" in said[0]


# -- Sanitizers --------------------------------------------------------------------------------

#: Shape as printed -> what stands behind it. Each one was run in Chromium: the marker became an element, then the code ran.
SHAPES = {
    '`<b title="</textarea>HIDDEN">x</b>`, or `noscript`, `xmp`':
        "only inside that element: DOMPurify on a SERVER (jsdom) before 3.3.2",
    "`<math></p><style><!--</style>HIDDEN--></style></math>`": "bleach before 3.3.0",
    "`<noscript><style></noscript>HIDDEN</style></noscript>`, or `<!--` and `-->` for the style tags":
        "OWASP Java before 20260101.1, lxml_html_clean before 0.4.7",
    "`<xmp>HIDDEN</xmp>`": "sanitize-html 2.17.3",
    "`<textarea></textarea/>HIDDEN`": "sanitize-html before 2.17.6",
    '`[img]x" onerror="CODE[/img]`, a link, a mention': "the site changes the text AFTER cleaning",
}


def test_the_shapes_are_the_ones_that_were_run():
    rows = [[cell.strip() for cell in row.strip("|").split(" | ")] for row in SANITIZER.splitlines() if row.startswith("| `")]
    assert [row[0] for row in rows] == list(SHAPES)
    assert all(where in row[1] for row, where in zip(rows, SHAPES.values(), strict=True))


def test_the_harmless_marker_comes_before_the_code():
    text = flat(SANITIZER)
    order = ["1. **Who cleans?**", "2. **Control**: `<b>x</b><i onRUN=1>m</i><img src onerror=CODE>`. Bold stays, no ELEMENT keeps an `on...`. RAN: plain XSS.",
             "3. **Harmless first**, the sanitizer's row as printed, then the last; no name: each once. `<i onRUN=1>m</i>` for HIDDEN. "
             "`page.locator(\"[onRUN]\").count()` 1: step 4. 0: the next one. After the last: \"not shown\". 4. Then "
             "`<img src onerror=CODE>` for HIDDEN. | Shape |"]
    places = [text.index(said) for said in order]
    assert places == sorted(places)
    assert "The server: its pages say it. A version is only a lead. 2." in text


# -- Templates, policies --------------------------------------------------------------------------

def test_a_template_computes_before_it_runs_code():
    text = flat(TEMPLATES)
    order = ["No name: step 1 decides. React, Angular 2+ (`ng-version`): none, \"not shown\".",
             "1. `{{A*B}}`, your two numbers, as plain text, HTML escaped or not; no product: once `[[A*B]]`, then those marks in 2. ",
             "SERVER False: evaluated.", "Control: `{A*B}` stays text.",
             "2. Code: `{{$emit.constructor('CODE')()}}` in Vue 2, 3 and AngularJS from 1.6.",
             "In 1.5.8 `{{x={'y':''.constructor.prototype};x['y'].charAt=[].join;$eval('x=1} } };CODE//');}}`; older: ONE for that version.",
             "3. AngularJS with HTML allowed, also without `'unsafe-eval'`: "
             "`<input id=RUN ng-focus=\"$event.composedPath()|orderBy:'CODE'\">` and `#RUN` behind the address. Vue needs `'unsafe-eval'`.",
             "Product, no code: a lead."]
    places = [text.index(said) for said in order]
    assert places == sorted(places)


def test_every_gap_in_a_policy_has_its_control():
    rows = [[cell.strip() for cell in row.strip("|").split(" | ")] for row in POLICY.splitlines() if row.startswith("| ")][1:]
    assert [row[1:] for row in rows] == [
        ["`<script nonce=N>CODE</script>`", "`nonce=x`. A nonce that changes is no use"],
        ["that element with `data:text/javascript,CODE`", "that address in a plain `<script src>`: blocked"],
        ['`<base href="https://RUN.invalid/">`', "without it the site's own script loads"]]
    text = flat(POLICY)
    for said in ("Read EVERY policy header and `<meta>` (it binds only what stands behind it): each one must allow the script; "
                 "`Report-Only` blocks nothing.",
                 "A nonce, a hash or `'strict-dynamic'` cancels `'unsafe-inline'`.",
                 "`default-src 'none'` WITHOUT a `script-src` stops every script, `<base>` or not.",
                 "Its template rows need `'unsafe-eval'`; without it only step 3 of the section on templates.",
                 "`base-uri`, `form-action`, `frame-ancestors` do not fall back to `default-src`. One that is missing is no finding alone.",
                 "without it the site's own script loads | For the last one, before `goto`:",
                 "the SAME nonce in three calls, not from a cache", "The name belongs to nobody, the answer never leaves this browser. Reflected or in your own draft only. "
                 "Proof: RAN and the policy in one call."):
        assert said in text, said


def test_the_script_behind_a_moved_base_never_leaves_the_browser():
    line = re.search(r"before `goto`: `(context\.route\(.*?)`\. The name", POLICY)[1]
    routes = []
    exec(line, {"context": types.SimpleNamespace(route=lambda *args: routes.append(args)), "CODE": "the code"})
    (pattern, handler), given = routes[0], {}
    handler(types.SimpleNamespace(fulfill=lambda **kwargs: given.update(kwargs)))
    assert pattern == "https://RUN.invalid/**" and given == {"content_type": "text/javascript", "body": "the code"}


# -- Who else would run it ---------------------------------------------------------------------------

def delivered(browser: Browser, page: str, ref: str, monkeypatch, then: str = "") -> str:
    head, tail = block(PROOF).split("r = page.goto(")
    script = (f"{head}PAGE = {page}\nREF = {ref}\n{block(DELIVERY).replace('https://RUN.invalid', OWN)}{then}"
              f"{tail[tail.index('page.wait_for'):]}")
    return play(script, browser, monkeypatch)


def test_the_own_page_is_answered_in_this_browser_only(monkeypatch):
    browser = Browser()
    delivered(browser, "'<form method=post></form>'", "''", monkeypatch)
    assert browser.visited == [OWN + "/?"]
    assert browser.own == {"content_type": "text/html", "headers": {"Referrer-Policy": "unsafe-url"}, "body": "<form method=post></form>"}


@pytest.mark.parametrize("kind", ["runs", "hangs"])
def test_a_slow_page_behind_the_own_page_still_gives_its_answer(kind, monkeypatch):
    page = f"'<script>location=\"{SITE}/page?q=' + CODE + '\"</script>'"
    assert "RAN True" in delivered(Browser(kind), page, "''", monkeypatch)


def test_the_own_page_gets_its_time_before_the_next_address(monkeypatch):
    browser = Browser("only after the own page")
    said = delivered(browser, f"'<script>location=\"{SITE}/login?signin=1\"</script>'", "''", monkeypatch,
                     then=f'r = page.goto("{SITE}/profile?q=" + CODE, wait_until="commit")\n')
    assert "RAN True" in said and len(browser.visited) == 3


def test_the_referer_carries_the_code_through_both_ways_to_decode(monkeypatch):
    line = re.search(r"REF = `(.*?)`, PAGE = `(<script>.*?</script>)`", DELIVERY)
    ref = line[1].replace('"<img src onerror=CODE>"', 'f"<img src onerror={CODE}>"')
    browser = Browser()
    delivered(browser, repr(line[2].replace("RUN", "plum")), ref, monkeypatch)
    own, page = browser.visited
    sent = own.partition("?")[2]
    assert "<" not in sent and unquote(sent) == unquote_plus(sent) and RUNS.search(unquote(sent))
    assert page == SITE + "/page?plum"
    assert "onload" not in NEW, "an onload waits for the last picture of the page, and a page that hangs never gets there"


def test_a_second_person_is_never_a_real_one():
    text = flat(DELIVERY)
    for said in (
            "A value only you can place is a lead until a second person gets it: a call without your cookies or your second "
            "test account, never a real user. None ran: a lead. Your page, in this browser only:",
            "PAGE is a form that signs YOUR test account in by itself; then `r = page.goto` to the page with the value. "
            "One try, last of all: it may end your older session: clean up in this browser. RAN: proven, no takeover. Refused: a lead. "
            "- **Only by POST**: PAGE posts the field. - **Cookie**:",
            "**Cookie**: a URL of the site sets it, then the page, one call. `add_cookies`: no proof. A sibling host: `account_takeover`.",
            "**Referer**: REF",
            "**A cached page** (plain load first: `age`, a HIT): no code in a header or cookie, `web_cache_poisoning`.",
            "- `javascript:` that runs on `page.click`: XSS."):
        assert said in text, said


# -- Closed lists --------------------------------------------------------------------------------------

def test_the_scripts_do_only_what_is_listed():
    called = set()
    for source in [block(PROOF), block(DELIVERY), *re.findall(r"`((?:context|page)\.[a-z_]+\([^`]*\))`", NEW)]:
        called |= {ast.unparse(node.func).split(".")[-1] for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)}
    assert called == {
        "sample", "range", "str", "on", "append", "goto", "quote", "wait_for_timeout", "response", "text", "join", "split", "print",
        "startswith", "any", "map", "items", "search", "route", "fulfill", "evaluate", "locator", "count", "inner_text", "title", "storage_state"}
    asked = set(re.findall(r'page\.evaluate\((.*?)\)`', NEW))
    assert asked == {'"window.DOMPurify?.version"'}


def test_no_payload_takes_shows_or_sends_anything():
    for word in ("fetch(", "document.cookie", "alert(", "confirm(", "prompt(", "localStorage", "sendBeacon", "XMLHttpRequest",
                 "src=x", "dalfox", "kxss", "interactsh", "password="):
        assert word not in NEW, word
    assert set(re.findall(r"https?://([\w.-]+)", NEW)) == {"app.example.com", "RUN.invalid"}


def test_the_product_and_the_seam_are_the_only_way_in():
    """The prompt asks the seam for each part, and the registry names the switch that hides it."""
    from prompts import skill_part_seam as _seam
    asked = []
    keep = _seam.resolve_skill_part
    _seam.resolve_skill_part = lambda skill, part, *rest: asked.append(part) or keep(skill, part, *rest)
    try:
        render()
    finally:
        _seam.resolve_skill_part = keep
    assert set(PARTS) <= set(asked)
    gates = {part.part_id: part.gate for part in skill_parts.parts_of("xss") if part.part_id in PARTS}
    assert all("execute_playwright" in gate or "browser_proof" in gate for gate in gates.values()), gates
    assert "XSS_CSP_BYPASS_ENABLED" in gates["csp_bypass_extra"]


def test_plain_text_without_dashes_or_lab_names():
    assert NEW.isascii()
    assert not re.search(r"\bl0\d|linden|larch|shop_lab|\.lab\b", NEW + STEALTH_MODE_RULES.split("### xss -- RESTRICTED")[1].split("\n###")[0], re.I)


def test_the_neighbours_it_names_exist():
    from state import KNOWN_ATTACK_PATHS
    named = {"template_injection", "account_takeover", "web_cache_poisoning"}
    assert named <= set(re.findall(r"`(\w+)`", NEW)) and named <= set(KNOWN_ATTACK_PATHS)


# -- Router and stealth ---------------------------------------------------------------------------------

def test_stealth_has_its_own_rule():
    rule = STEALTH_MODE_RULES.split("### xss -- RESTRICTED\n")[1].split("\n###")[0]
    assert rule.strip().splitlines() == [
        "- At most 5 requests per run, one execute_curl call each, with the harmless canary only, on a page the operator named. "
        "More needs action=\"ask_user\" first",
        "- FORBIDDEN: dalfox, kxss, tag, attribute or character sweeps, stored or blind payloads, sign-in or cookie chains, "
        "any payload with a handler or script",
        "- Report a canary that comes back unescaped as \"suspected, not tested\". Record nothing as confirmed"]


def test_the_router_knows_the_new_classes_and_did_not_grow():
    from prompts import classification as c
    from state import KNOWN_ATTACK_PATHS
    line = next(row for row in c._XSS_SECTION.splitlines() if row.startswith("- Keywords: "))
    words = line.removeprefix("- Keywords: ").split(", ")
    assert {"mXSS", "DOMPurify", "sanitizer", "CSTI", "AngularJS", "script injection", "DOM XSS", "dalfox"} <= set(words)
    assert len(words) == len(set(words))
    # The cap for all built-in skills together: 50% over the 29,051 characters the menu had before the
    # agent-only skills.
    assert len(c.build_skill_menu(set(KNOWN_ATTACK_PATHS), [])) <= 43_576
