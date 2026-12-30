"""rce: argument injection, one command through it, and the SOAP client proxy.

The proofs are measured on programs and stub pages, some of which lie. What makes them safe and true is in the wording:
the order of the probes, their controls, the options that may be sent, the form of the file address. These tests hold it.
"""

import itertools
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

import prompts  # noqa: E402
from graph_db.agent_vulnerability import WEAKNESS_VOCABULARY  # noqa: E402
from prompts import classification, rce_prompts as rce, skill_parts  # noqa: E402
from record_skill_golden import ALL_TOOLS, RCE_ALONE, SKILLS, render_workflow  # noqa: E402

ARGUMENTS, COMMAND, SOAP = rce.RCE_ARGUMENT_INJECTION, rce.RCE_ARGUMENT_INJECTION_COMMAND, rce.RCE_SOAP_CLIENT_PROXY
NEW = {"argument_injection": ARGUMENTS, "argument_injection_command": COMMAND, "soap_client_proxy": SOAP}


def flat(text: str) -> str:
    return " ".join(text.split())


def render(settings=None, alone=False) -> list:
    return render_workflow("rce", settings or {}, ALL_TOOLS, False, [], RCE_ALONE if alone else SKILLS)


def paragraph(text: str, start: str) -> str:
    """The paragraph that begins with `start`, one line."""
    found = [p for p in text.split("\n\n") if p.strip().startswith(start)]
    assert len(found) == 1, (start, len(found))
    return flat(found[0])


def table(text: str, first_cell: str) -> list:
    """The rows of the table whose header begins with `first_cell`, as lists of cells."""
    lines = text.splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith(f"| {first_cell} |"))
    rows = itertools.takewhile(lambda line: line.startswith("|"), lines[at + 2:])
    return [[cell.strip() for cell in row.strip().strip("|").split(" | ")] for row in rows]


# -- Where the parts show ------------------------------------------------------------

LIMITS = {
    "none": {},
    "category": {"ROE_FORBIDDEN_CATEGORIES": ["exploitation"]},
    "category, engagement flag off": {"ROE_ENABLED": False, "ROE_FORBIDDEN_CATEGORIES": ["exploitation"]},
    "phase": {"ROE_MAX_SEVERITY_PHASE": "informational"},
    "another category": {"ROE_FORBIDDEN_CATEGORIES": ["dos"]},
    "exploitation is the ceiling": {"ROE_MAX_SEVERITY_PHASE": "exploitation"},
}


@pytest.mark.parametrize("limit", LIMITS)
def test_no_new_part_where_exploitation_is_forbidden_or_in_stealth_mode(limit):
    forbidden = limit.startswith("category") or limit == "phase"
    for stealth, aggressive, alone in itertools.product((False, True), repeat=3):
        parts = render({**LIMITS[limit], "STEALTH_MODE": stealth, "RCE_AGGRESSIVE_PAYLOADS": aggressive}, alone)
        shown = [part_id for part_id, text in NEW.items() if text in parts]
        on = not forbidden and not stealth
        want = ["argument_injection"] + ["argument_injection_command"] * aggressive + ["soap_client_proxy"] if on else []
        assert shown == want, (limit, stealth, aggressive, alone)
        # The rest of the prompt names the section in both cases, and says what holds without it.
        reference = flat(next(p for p in parts if "## RCE Payload Reference" in p))
        assert "the section ARGUMENT INJECTION of this prompt. When it is not there, these rules allow no probe: record the field as a lead" in reference


def test_the_parts_stand_together_in_front_of_recons_leads():
    parts = render({"RCE_AGGRESSIVE_PAYLOADS": True, "INJECTION_POINT_SCAN_ENABLED": True, "ROUTE_EXPOSURE_ENABLED": True})
    at = [parts.index(text) for text in NEW.values()]
    assert at == list(range(at[0], at[0] + 3))
    assert "## RCE Payload Reference" in parts[at[0] - 1] and "## DEBUG CONSOLES" in parts[at[-1] + 1]
    assert parts[-1] is rce.RCE_INJECTION_POINT_LEADS or "## INJECTION LEADS" in parts[-1]


def test_the_registry_says_when_they_show():
    for part_id, text in NEW.items():
        part = skill_parts.get_part("rce", part_id)
        assert part.text == text
    for name in ("RCE_ARGUMENT_INJECTION", "RCE_ARGUMENT_INJECTION_COMMAND", "RCE_SOAP_CLIENT_PROXY"):
        assert name in prompts.__all__ and getattr(prompts, name) is getattr(rce, name)


# -- Argument injection: the oracle ----------------------------------------------------

#: The options that were run on the real programs and only print text.
HARMLESS = {"--version", "--versiox", "-V", "-Z", "-version", "-versiox", "-h", "-q", '--ver""sion', '-""V', "-", "--"}


def test_the_pairs_are_the_measured_ones():
    assert table(ARGUMENTS, "Program") == [
        ["curl, wget, tar, rsync, php, traceroute, wkhtmltopdf, yt-dlp", "`--version`", "`--versiox`"],
        ["ssh, ping, host", "`-V`", "`-Z`"],
        ["ImageMagick, ffmpeg, java", "`-version`", "`-versiox`"],
        ["git", "`-h`", "`-Z`"],
        ["ping and wget of BusyBox (Alpine)", "`-q`", "`-Z`"]]
    for _, accepted, refused in table(ARGUMENTS, "Program"):
        # One kind of dash and nearly one length: a page with its own rule for short or `--` values treats both alike.
        assert re.match(r"`-+", accepted)[0] == re.match(r"`-+", refused)[0] and abs(len(accepted) - len(refused)) <= 1
    text = flat(ARGUMENTS)
    assert "Program not known: use the first line." in text
    assert "Both refused, and the answer names a program (`usage: git` or `fatal:`: git; `BusyBox`): once more with its line." in text
    assert "git and BusyBox end both with one exit code: only SHOWN output proves them." in text


def test_only_harmless_options_are_sent():
    never = next(p for p in ARGUMENTS.split("\n\n") if p.startswith("**Never send**"))
    sent = set(re.findall(r"`(-[^`]*)`", ARGUMENTS.replace(never, "")))
    assert sent == HARMLESS
    assert "an option that writes, sends, reads a file or starts a program, and never its bare name: it takes the next argument as its value" in flat(never)
    assert 'as "possible, not tested"' in flat(never)
    for option in ("--upload-pack", "--output", "--post-file", "--use-askpass", "--checkpoint-action", "--use-compress-program",
                   "-oProxyCommand", "--enable-local-file-access", "-write", "-K", "-X"):
        assert f"`{option}`" in never, option


def test_the_order_and_the_two_controls():
    text = flat(ARGUMENTS)
    for rule in ("1. Send refused, accepted, accepted, refused, in this order",
                 "2. Then the same two without their dashes: `version`, `versiox` (or `V`, `Z`).",
                 "Compare the answers without the word itself",
                 "the accepted answers are alike, the refused answers are alike, the two differ, and step 2 shows no such difference",
                 "the accepted answer holds text you did not send",
                 # The other way round: three servers of which one is broken have the rhythm of the first four.
                 "When only status or length differ, send four more: accepted, refused, refused, accepted. All eight must fit.",
                 '4. "Not shown", never "not possible": all dashed values get one answer', "every dash is refused, also with the line of the named program",
                 "the word without dashes gets the accepted answer too", "the page explains options (a manual)"):
        assert text.count(rule) == 1, rule


def test_the_four_answers_about_a_shell():
    assert table(ARGUMENTS, "Q") == [
        ["yes", "yes", "a shell reads it: go to 4A. 4A's signs do nothing (escaped): it stays argument injection, several arguments"],
        ["no", "yes", "no shell, several arguments"],
        ["yes", "no", "a shell, or quotes are removed: try 4A once, else one argument"],
        ["no", "no", "no shell, one argument"]]
    text = flat(ARGUMENTS)
    # The accepted value stands last: "-V host" as ONE argument is still read as -V by getopt.
    assert "S is the usual value, a space, the accepted value." in text
    assert 'Q is the accepted value with `""` inside (`--ver""sion`, `-""V`)' in text
    assert "#### 4A. " in rce.RCE_TOOLS


def test_a_named_field_comes_first_and_alone():
    assert paragraph(ARGUMENTS, "**First.**") == (
        "**First.** The task asks about options or arguments and names one field: test that field only, and begin with steps 1 and 2 (6 requests). No other field, "
        "no crawl and no commix before them.")
    assert ARGUMENTS.index("**First.**") < ARGUMENTS.index("**Where else.**") < ARGUMENTS.index("**The pair.**")
    assert "**Limits.** 14 requests a field, 6 fields, one request a second. Stop when the question is answered." in flat(ARGUMENTS)


def test_fields_where_the_value_itself_does_something_get_no_probe():
    text = paragraph(ARGUMENTS, "**Do not probe, record a lead:**")
    for case in ("a field whose value itself makes, changes, deletes or installs something", "a new branch", "a package",
                 "a form that sends mail or makes a new entry each time", "a value that is saved and used later"):
        assert case in text, case


def test_the_record_has_its_own_standard():
    for text, weakness, cwe in ((ARGUMENTS, "cmdi", "CWE-88"), (SOAP, "path_traversal", "CWE-73")):
        record = paragraph(text, "**Record once**")
        assert re.findall(r"weakness `(\w+)`", record) == [weakness] and weakness in WEAKNESS_VOCABULARY
        assert "`vulnerability_confirmed`" in record and cwe in record
        assert all(int(n) >= 70 for n in re.findall(r"\b(\d\d)\b(?! |$)", record.replace(cwe, "")))
    assert "by this section's own standard" in flat(ARGUMENTS)
    assert "Without the pair and its controls it is a lead." in flat(ARGUMENTS)
    assert "by this section's own standard" in flat(SOAP)
    assert '"write not done, code execution not tested; code that itself reads `file:` answers alike"' in flat(SOAP)


# -- One command, only behind the switch -------------------------------------------------

def test_the_command_is_a_product_and_leaves_the_application_whole():
    text = flat(COMMAND)
    for rule in ("Only for a field that the section above confirmed and that NO shell reads, and only when the task asks whether a command can run.",
                 "the product must not stand in your request",
                 "- git clone, fetch, ls-remote: `--upload-pack=$((A*B))`, when the next argument is a repository in a folder of the server.",
                 "- tar, when it packs without `-z` or `-j`: `--use-compress-program=$((A*B))||cat`.",
                 # Split at a space, tar takes `sh` alone and pipes the packed files into it: their lines run.
                 "Put NO space in it: cut or split at a space, tar gives the files it packs to a shell, which runs them.",
                 "A tar that unpacks answers `Cannot exec`: not shown.",
                 "Keep the `cat`: without it tar leaves the application a broken archive.",
                 # git hands the option to ssh: the command would run on the git server the application uses.
                 "git with an ssh address (`git@`, `ssh://`) runs the value on that OTHER machine: never.",
                 "when you do not know where the repository is: do not send it",
                 'No product: "not shown", never "not possible"',
                 "2. Control: the option misspelled (`--upload-pakc=`, `--use-compress-progrom=`) must be refused, without the product.",
                 "No second command, no file, no shell, no option that sends data away."):
        assert text.count(rule) == 1, rule


def test_no_value_of_the_command_part_can_make_a_file_when_it_is_cut():
    """`>&2` was in it once: sent raw, a form cuts the value at the `&`, and the shell writes a file named like the repository."""
    values = re.findall(r"`(--[\w-]+=[^`]+)`", COMMAND)
    assert values == ["--upload-pack=$((A*B))", "--use-compress-program=$((A*B))||cat"]
    assert not any(re.search(r"[>&;#\s]", value) for value in values)
    assert "Add no space, `>`, `&` or `;` to it" in flat(COMMAND)


def test_no_command_stands_outside_the_switch():
    for text in (ARGUMENTS, SOAP):
        assert not re.search(r"\$\(|&&|\|\||>&|\bsh -c\b|/etc/|\bwhoami\b", text)
        assert [span for span in re.findall(r"`([^`]+)`", flat(text)) if ";" in span] == [";id"] * (text is ARGUMENTS)


# -- The SOAP client proxy -------------------------------------------------------------------

def test_every_file_address_has_three_slashes_and_no_drive_letter():
    addresses = re.findall(r"\b(?:file|zzz):/+[^\s`/][^\s`]*", SOAP)
    assert addresses == ["file:///RANDOM/x", "zzz:///RANDOM/x"]
    text = flat(SOAP)
    for rule in ("**Exactly three slashes and no drive letter.** Two or four slashes name another machine, and the server would log in to it",
                 "with `C:` a Linux server creates a file", "**Never** a folder that exists, not even once",
                 "RANDOM is 10 new random letters, so the folder does not exist"):
        assert text.count(rule) == 1, rule


def test_the_three_answers_prove_it_together():
    text = flat(SOAP)
    for rule in ("1. A style sheet of the target that your own GET gets with 200. The class sends a POST: `The request failed with HTTP status 405`, or",
                 "`Client found response content type of '...', but expected 'text/xml'`. A status that your GET gets too is no sign",
                 # One stored test address breaks the connector.
                 "Use only a button that TESTS the address and does not save it. A form that saves it breaks the connector: send nothing, record a lead.",
                 "Then reload the page: if the old address is gone, put it back and stop.",
                 r"2. `file:///RANDOM/x`: `Could not find a part of the path 'C:\RANDOM\x'`",
                 "3. Control, an unknown scheme: `zzz:///RANDOM/x` must get another error",
                 "- 1 and 2, and 3 differs: confirmed.",
                 "- 2 without 1: the application only READS the address: `path_traversal` or `ssrf`, not this.",
                 "- 1 without 2 (`only http`, an error about a cast): the application checks the address.",
                 "- One general error for all, or only a WSDL address is taken: a lead."):
        assert text.count(rule) == 1, rule


# -- The old lines ------------------------------------------------------------------------------

def test_every_commix_call_names_its_techniques_and_none_writes_a_file():
    calls = [line for text in (rce.RCE_TOOLS, rce.RCE_PAYLOAD_REFERENCE, rce.RCE_OOB_WORKFLOW, rce.RCE_INJECTION_POINT_LEADS)
             for line in text.splitlines() if re.search(r"\bcommix -", line)]
    assert len(calls) >= 4
    for line in calls:
        assert re.findall(r"--technique[= ](\w+)", line) == ["ct"], line
    tools = flat(rce.RCE_TOOLS)
    assert "`f`, which a call without `--technique` also uses, writes files on the target" in tools
    # --headers='User-Agent: ...*' ends with "No parameter(s) found for testing".
    assert "--headers='User-Agent" not in rce.RCE_TOOLS and "--user-agent='Mozilla/5.0*' --batch --technique=ct" in rce.RCE_TOOLS
    assert "commix cannot test a parameter named `host`: test that one by hand" in tools
    assert "it may be read as an option: the section ARGUMENT INJECTION, when it is in this prompt" in tools


def test_the_old_argument_lines_and_the_missing_chain_are_gone():
    everything = "\n".join(render({"RCE_AGGRESSIVE_PAYLOADS": True}, alone=True))
    for gone in ("--output=/tmp/x", '" --version "; id', "-oProxyCommand=`id`", "JRE8u20", "/usr/bin/ysoserial"):
        assert gone not in everything, gone
    assert "`ysoserial` is preinstalled in kali_shell (`/usr/local/bin/ysoserial`)" in everything


def test_the_router_knows_the_word():
    words = next(line for line in classification._RCE_SECTION.splitlines() if line.startswith("- Keywords:"))
    assert ", argument injection," in words and "picture upload" not in words


# -- Form ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("part_id", NEW)
def test_plain_short_text_without_names_of_a_test_target(part_id):
    text = NEW[part_id]
    assert text.isascii() and text.startswith("\n#") and "{" not in text
    assert max(map(len, text.splitlines())) <= 130
    assert not re.search(r"(?i)\.invalid|guinea|\blab\b|localhost|127\.0\.0\.1|\bacme\b", text)


def test_the_two_always_on_parts_keep_their_size():
    assert len(ARGUMENTS) + len(SOAP) <= 6_000
    assert len(COMMAND) <= 1_640
