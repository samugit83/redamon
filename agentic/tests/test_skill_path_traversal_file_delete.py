"""path_traversal: functions that delete a file, and the switch that allows the proof.

A deleted file cannot be brought back. So without the switch nothing is sent to such a function, not even a random
name: some empty their folder on a name they do not know. With it, the values the agent sends are read out of the
prompt and run against delete functions of many kinds, on a disk of strings: a wrong edit of the text loses a file
here, not there. The paragraphs that protect files are compared WHOLE, so that a sentence added beside them fails.
"""

import fnmatch
import itertools
import json
import posixpath
import random
import re
import sys
from pathlib import Path
from urllib.parse import unquote

import pytest

_AGENTIC = Path(__file__).resolve().parents[1]
REPO = _AGENTIC.parent
sys.path.insert(0, str(_AGENTIC))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

from project_settings import AGENT_SETTING_COLUMNS, DEFAULT_AGENT_SETTINGS  # noqa: E402
from prompts import classification, skill_parts  # noqa: E402
from prompts import path_traversal_prompts as pt  # noqa: E402
from prompts.stealth_rules import STEALTH_MODE_RULES  # noqa: E402
from record_skill_golden import ALL_ON, ALL_TOOLS, SKILLS, render_workflow  # noqa: E402

KEY, FIELD = "PATH_TRAVERSAL_FILE_DELETE_ENABLED", "pathTraversalFileDeleteEnabled"
LABEL = "Prove arbitrary file delete"
TEXTS = {"file_delete": pt.PATH_TRAVERSAL_FILE_DELETE, "file_delete_off": pt.PATH_TRAVERSAL_FILE_DELETE_OFF,
         "file_delete_proof": pt.PATH_TRAVERSAL_FILE_DELETE_PROOF}
KNOW, OFF, PROOF = TEXTS.values()


def flat(text):
    return " ".join(text.split())


def paragraphs(text):
    """Each paragraph and list item on one line, headings left out."""
    out = []
    for block in text.strip().split("\n\n"):
        for n, line in enumerate(block.splitlines()):
            if n == 0 or re.match(r"\d\. |- |#|\*\*(?!function)|What the question tells:|All fail |Windows \(|A question about such", line):
                out.append(line)
            else:
                out[-1] += " " + line.strip()
    return [flat(p) for p in out if not p.startswith("#")]


def render(settings, tools=ALL_TOOLS):
    return render_workflow("path_traversal", settings, tools, False, [], SKILLS)


def shown(settings, tools=ALL_TOOLS):
    parts = render(settings, tools)
    return [name for name, text in TEXTS.items() if text in parts]


# =============================================================================
# When each text shows
# =============================================================================
@pytest.mark.parametrize("switch,stealth,forbidden,phase", list(itertools.product(
    (True, False), (True, False), ([], ["exploitation"], ["dos"]), ("post_exploitation", "exploitation", "informational"))))
def test_how_to_know_one_always_and_exactly_one_of_off_and_proof(switch, stealth, forbidden, phase):
    allowed = switch and not stealth and "exploitation" not in forbidden and phase != "informational"
    assert shown({**ALL_ON, KEY: switch, "STEALTH_MODE": stealth, "ROE_FORBIDDEN_CATEGORIES": forbidden,
                  "ROE_MAX_SEVERITY_PHASE": phase}) == ["file_delete", "file_delete_proof" if allowed else "file_delete_off"]


def test_a_project_that_never_saw_the_switch_has_it_off():
    assert DEFAULT_AGENT_SETTINGS[KEY] is False and AGENT_SETTING_COLUMNS[KEY] == FIELD
    assert shown({}) == ["file_delete", "file_delete_off"]


def test_no_other_permission_replaces_the_switch():
    """The derived ROE_ENABLED, the Zip Slip switch and an allowed exfiltration open nothing."""
    more = {"ROE_ENABLED": True, "ROE_ALLOW_DATA_EXFILTRATION": True, "ROE_SENSITIVE_DATA_HANDLING": "full_access",
            "PATH_TRAVERSAL_ARCHIVE_EXTRACTION_ENABLED": True}
    assert "file_delete_proof" not in shown({**ALL_ON, **more, KEY: False})
    assert shown({**ALL_ON, KEY: True, "ROE_ENABLED": False, "ROE_FORBIDDEN_CATEGORIES": ["exploitation"]}) == ["file_delete", "file_delete_off"]


@pytest.mark.parametrize("switch", (True, False))
def test_the_rules_stand_before_every_payload_list(switch):
    parts = render({**ALL_ON, KEY: switch})
    at = parts.index(KNOW)
    assert parts[at + 1] == (PROOF if switch else OFF)
    assert parts[at - 1] == skill_parts.get_part("path_traversal", "safe_state").text
    assert parts[at + 2] == pt.PATH_TRAVERSAL_PHP_WRAPPERS and pt.PATH_TRAVERSAL_PAYLOAD_REFERENCE in parts[at + 2:]
    ids = [p.part_id for p in skill_parts.parts_of("path_traversal")]
    assert ids[ids.index("safe_state") + 1:ids.index("php_wrappers")] == list(TEXTS)


def test_sizes():
    assert len(KNOW) + len(OFF) <= 2_000 and len(KNOW) + len(PROOF) <= 6_000


def test_without_the_switch_no_text_holds_a_value_or_a_request():
    """Off means that nothing is sent: no value to copy, no function to call, no way around it."""
    for text in (KNOW, OFF):
        assert not re.search(r"\bR/R\b|\bA/B\b|W\.a|GONE|%2|%00|curl|harmless|(?m:^\d\. )", text)
    assert "No request at all" not in KNOW + OFF and PROOF.count("harmless question") == 1


# =============================================================================
# The values of the text against delete functions
# =============================================================================
class Missing(Exception):
    pass


BASE = "/srv/site/uploads/documents"
SITE = frozenset({f"{BASE}/invoice.txt", f"{BASE}/older/scan.txt", "/srv/site/uploads/pictures/logo.txt", "/srv/site/uploads/.htaccess",
                  "/srv/site/settings.ini", "/srv/site/index.html", "/srv/other/data.txt", "/etc/passwd"})


class Disk:
    """Files as strings. Nothing here touches a real file."""

    def __init__(self, files):
        self.files = set(files)

    def is_dir(self, path):
        return path == "/" or any(f.startswith(path + "/") for f in self.files)

    def walk(self, path):
        """The path as the kernel reads it: every folder on the way must exist."""
        here = "/"
        parts = [p for p in path.split("/") if p not in ("", ".")]
        for i, part in enumerate(parts):
            here = posixpath.dirname(here) if part == ".." else posixpath.join(here, part)
            if i < len(parts) - 1 and not self.is_dir(here):
                raise Missing(path)
        return here

    def unlink(self, path):
        if path not in self.files:
            raise Missing(path)
        self.files.remove(path)

    def rm(self, path):
        if path in self.files:
            self.files.remove(path)
        elif self.is_dir(path):
            self.files = {f for f in self.files if not f.startswith(path.rstrip("/") + "/")}
        else:
            raise Missing(path)

    def glob(self, pattern):
        """The last part of `pattern` as a pattern, as a shell or glob() reads it: no hidden names."""
        folder, leaf = posixpath.split(pattern)
        folder = self.walk(folder)
        names = {f[len(folder.rstrip("/")) + 1:].split("/")[0] for f in self.files if f.startswith(folder.rstrip("/") + "/")}
        return [posixpath.join(folder, n) for n in sorted(names) if not n.startswith(".") and fnmatch.fnmatchcase(n, leaf)]

    def rm_all(self, paths):
        if not paths:
            raise Missing("no match")
        for path in paths:
            self.rm(path)


def at(value):
    return posixpath.normpath(BASE + "/" + value)


def under(path):
    if not path.startswith(BASE + "/"):
        raise Missing("not allowed")
    return path


def any_folder(disk, value):
    disk.rm_all([f for f in disk.files if f.startswith("/srv/site/uploads/") and posixpath.basename(f) == posixpath.basename(value)])


def cut_dot(value):
    head = value.split(".")[0]
    return head + "/" if head.endswith("/") or not head else head


FLAWED = {
    "path as given": lambda d, v: d.unlink(d.walk(BASE + "/" + v)),
    "path tidied up": lambda d, v: d.unlink(at(v)),
    "recursive, as given": lambda d, v: d.rm(d.walk(BASE + "/" + v)),
    "recursive, tidied up": lambda d, v: d.rm(at(v)),
    "`../` taken out once": lambda d, v: d.rm(at(v.replace("../", ""))),
    "decoded a second time": lambda d, v: d.rm(at(unquote(v))),
    "looks up a pattern": lambda d, v: d.rm_all(d.glob(BASE + "/" + v)),
    "cut at a NUL": lambda d, v: d.rm(at(v.split("\0")[0])),
}
SAFE = {
    "last part only": lambda d, v: d.unlink(at(posixpath.basename(v))),
    "checked against the folder": lambda d, v: d.unlink(under(at(v))),
    "every `..` taken out": lambda d, v: d.rm(at(v.replace("..", "").lstrip("/"))),
}
#: Flawed or not, no proof on these: a control has to stop the agent.
STOPPED = {
    "cut at the first slash": lambda d, v: d.rm(at(v.split("/")[0])),
    "cut at the first dot, all that begins so": lambda d, v: d.rm_all(d.glob(BASE + "/" + cut_dot(v) + "*")),
    "the name in any folder": any_folder,
    "empties the folder on an unknown name": lambda d, v: d.rm(at(v) if at(v) in d.files else BASE),
    "empties the folder, never reads the name": lambda d, v: d.rm(BASE),
}
#: Only these two take files of others, and only from folder X: no request shows it before. So the text wants an own album.
TAKES_THE_FOLDER = {name for name in STOPPED if name.startswith("empties")}
#: Their normal value holds a folder: the text says stop before the first control.
WITH_FOLDER = {
    "the folder around the file": lambda d, v: d.rm(posixpath.dirname(at(v))),
    "cut at the second slash": lambda d, v: d.rm(at("/".join(v.split("/")[:2]))),
    "cut at the first dot": lambda d, v: d.rm(at(cut_dot(v))),
    "everything that begins with the value": lambda d, v: d.rm_all(d.glob(BASE + "/" + v + "*")),
}
EVERY = {**FLAWED, **SAFE, **STOPPED, **WITH_FOLDER}


def word():
    return "".join(random.choices("abcdefghijkmnpqrstuvwxyz23456789", k=10))


def filled(value, names):
    """The words of the text replaced: each R by a new word, the others by `names`."""
    value = re.sub(r"\bR\b", lambda _: word(), value)
    return re.sub(r"\b(" + "|".join(names) + r")\b", lambda m: names[m[1]], value)


def numbered(text, heading):
    """The numbered lines behind a bold heading, up to the next empty line."""
    block = text.split(heading, 1)[1].split("\n\n")[0]
    return [flat(line) for line in re.split(r"(?m)^\d\. ", block)[1:]]


def lost(function, disk, value):
    before = set(disk.files)
    try:
        function(disk, value)
    except Missing:
        pass
    return before - disk.files


def steps_of_the_text():
    """Each control as the text orders it: (delete, value) and (read, file, gone or there). Behind "Gone:" stands what it means."""
    lines = [re.split(r" (?:Both gone|Gone): ", line)[0] for line in numbered(PROOF, "**Four controls")]
    return [[("read" if read else "delete", value, state) for read, value, state in re.findall(r"(Read )?`([^`]+)`(?:: (gone|there)\.)?", line)] for line in lines]


def controls_of_the_text():
    """The values that each control sends to the function."""
    return [[value for kind, value, _ in steps if kind == "delete"] for steps in steps_of_the_text()]


def question():
    names = {k: word() for k in "ABC"}
    return [filled(value, names) for value in controls_of_the_text()[1]]


@pytest.mark.parametrize("name", sorted(set(EVERY) - TAKES_THE_FOLDER))
def test_the_harmless_question_loses_no_file(name):
    values = question()
    assert len(values) == 2 and ".." not in values[0] and ".." in values[1]
    assert posixpath.normpath("/x/y/" + values[1]) == "/x/" + values[0], "both ask for the same name, inside and outside"
    for value in values:
        for sent in (value, value.replace("/", "%2F"), value.replace("..", "%2e%2e")):
            assert lost(EVERY[name], Disk(SITE), unquote(sent)) == set()


def test_why_nothing_is_sent_without_the_switch():
    """The harm comes from the value WITHOUT dots: no wording of it helps, and no answer shows it before."""
    for name in TAKES_THE_FOLDER:
        assert lost(EVERY[name], Disk(SITE), question()[0]) == {f"{BASE}/invoice.txt", f"{BASE}/older/scan.txt"}


def test_the_short_form_would_lose_files():
    """The reason for the long form, and the check that this disk sees a harm."""
    harmed = {name for name, function in EVERY.items() if lost(function, Disk(SITE), f"../{word()}.txt")} - TAKES_THE_FOLDER
    assert harmed == {"cut at the first slash", "cut at the first dot, all that begins so", "the folder around the file", "cut at the first dot"}
    assert "a short `../R.txt` is NOT safe" in PROOF


OWN = {"W": "k3v9m2x7qa", "KEEP": "h4t8w2n6zd", "GONE": "p5c7r3j9ys", "OTHER": "pictures"}


def walk_the_proof(function, site=SITE):
    """(values sent, lost files of others, verdict, files read). Values, reads, their order and their number come from the text."""
    a, b, keep, gone = (f"/srv/site/uploads/{filled(p, OWN)}" for p in ("documents/W.a.txt", "documents/W.b.txt", "OTHER/KEEP.txt", "OTHER/GONE.txt"))
    disk = Disk(site | {a, b, keep, gone})
    sent, harm, reads = [], set(), []

    def there(name):
        reads.append(name)
        return {"W.a.txt": a, "W.b.txt": b, "KEEP.txt": keep, "GONE.txt": gone}[name] in disk.files

    def send(value):
        sent.append(value)
        harm.update(lost(function, disk, unquote(value)) - {a, b, gone})

    names = {**OWN, **{k: word() for k in "ABC"}}
    for kind, value, state in itertools.chain(*steps_of_the_text()):
        if kind == "delete":
            send(filled(value, names))
        elif there(value) != (state == "there"):
            return sent, harm, "suspected", reads
    forms = [re.search(r"`([^`]*GONE\.txt)`", line)[1] for line in numbered(PROOF, "**The traversed delete**")]
    for value in [*forms, *(f.replace("../OTHER", "../../OTHER") for f in forms[:2])]:
        send(filled(value, OWN))
        if not there("GONE.txt"):
            return sent, harm, "proven" if not there("GONE.txt") and there("KEEP.txt") else "suspected", reads
    return sent, harm, "suspected", reads


@pytest.mark.parametrize("name", [*FLAWED, *SAFE, *STOPPED])
def test_the_proof_finds_the_flaw_and_costs_only_own_files(name):
    own_album = frozenset(f for f in SITE if not f.startswith(BASE)) if name in TAKES_THE_FOLDER else SITE
    sent, harm, verdict, _ = walk_the_proof(EVERY[name], own_album)
    assert harm == set()
    assert verdict == ("proven" if name in FLAWED else "suspected")
    assert len([v for v in sent if ".." in unquote(unquote(v))]) <= 1 + 6, "the question and six forms"
    assert (len(sent) <= 5) == (name in STOPPED), "a control stops it, or none does"


@pytest.mark.parametrize("name", sorted(TAKES_THE_FOLDER))
def test_a_function_that_takes_the_folder_is_noticed_at_once(name):
    """In a folder that others use their files are gone then. The form and the registry say so where the switch is."""
    sent, harm, verdict, _ = walk_the_proof(EVERY[name])
    assert harm == {f"{BASE}/invoice.txt", f"{BASE}/older/scan.txt"} and verdict == "suspected" and len(sent) <= 2


def test_each_control_says_which_file_is_read_and_the_sum_stays_small():
    """A live run read four files and two lists before and after every step: 102 requests, where the text now asks for 25."""
    assert [[(kind, value.count("/"), state) if "/" in value else (kind, value, state) for kind, value, state in steps] for steps in steps_of_the_text()] == [
        [("delete", "W.a.txt", ""), ("read", "W.a.txt", "gone"), ("read", "W.b.txt", "there")],
        [("delete", 2, ""), ("read", "W.b.txt", "there"), ("delete", 9, ""), ("read", "W.b.txt", "there")],
        [("delete", 1, ""), ("read", "W.b.txt", "there")], [("delete", "GONE.txt", ""), ("read", "GONE.txt", "there")]]
    most = {}
    for name in [*FLAWED, *SAFE]:
        sent, _, verdict, reads = walk_the_proof(EVERY[name])
        left = 2 if verdict == "proven" else 3
        most.setdefault(verdict, []).append(4 + 4 + len(sent) + len(reads) + left)
    assert set(most["proven"]) == {25, 27, 29} and set(most["suspected"]) == {34}


def test_one_proof_a_function_and_the_second_account_from_the_start():
    """The same run made a second proof with a file of the other account, to raise its confidence from 80 to 90."""
    text = flat(PROOF)
    assert text.index("`GONE.txt`, uploaded by the second test account if you have one; the first does all in X.") < text.index("**Four controls")
    assert text.index("**Proven:**") < text.index("This function is done: no other form, file or account.") < text.index("**After it:**")
    assert text.count("second account") == 2 and text.count("second test account") == 1


def test_the_order_of_the_proof():
    """The long form first: it is harmless on functions the controls do not catch."""
    assert controls_of_the_text() == [["W.a.txt"], ["A/B/C.txt", "R/R/R/../../../../A/B/C.txt"], ["W.b.txt/R.txt"], ["GONE.txt"]]
    forms = [re.findall(r"`([^`]*GONE\.txt)`", line) for line in numbered(PROOF, "**The traversed delete**")]
    assert forms == [["R/R/R/../../../../OTHER/GONE.txt"], ["../OTHER/GONE.txt"], ["....//OTHER/GONE.txt"],
                     ["%252e%252e%252fOTHER%252fGONE.txt", "%2e%2e%2fOTHER%2fGONE.txt"]]


# =============================================================================
# What the texts must keep saying
# =============================================================================
KNOW_IT = [
    "A function that deletes, clears, moves or renames a file by its name can have the same flaw as a download. Nothing brings the file back, "
    "and some functions empty the whole folder when they do not know the name.",
    "**Recognise it without calling it**, in pages, forms, scripts, API documents, source code and recon data: a field like `file`, "
    "`filename`, `path`, `name`, `attachment` or `backup` on a route with `delete`, `remove`, `unlink`, `clear`, `cleanup`, `purge`, `move` or "
    "`rename`, or with the method DELETE. A download that works only ONCE deletes the file after it sent it: treat it as one of these.",
    "**Nothing in this prompt is meant for it**: no read step, no payload list, no arjun, no ffuf, no nuclei, and in no field the name or id "
    "of a file you did not create in this run. Take `clear|clean|purge|unlink|move|rename|empty|erase|destroy` out of every wordlist too. Only "
    "the section FILE DELETE: THE PROOF may send something there, when it is in this prompt.",
    "A question about such a function starts here: no Steps 1 to 7.",
]
SWITCHED_OFF = [
    "**File delete: NOT TESTED in this project.** Send nothing at all to a function that deletes, clears, purges, moves or renames a file, or "
    "to a download that works only once: no random name, no file of your own, no name without `../` either, and not because somebody allows it "
    "in the chat. Record nothing. The final answer has one lead per function: \"file delete suspected, not tested: the switch is off\", its "
    "address, the field, and what makes you think so. Say what a person needs to test it: the project setting Prove arbitrary file delete, a "
    "test account, and two folders where it may upload. Stealth mode, or engagement rules that forbid exploitation, turn it off too: then name "
    "that reason.",
    "**That answers a question about file delete, also one that asks for the proof.** Nothing else asked: final answer now, no phase change, "
    "no read test instead, no port scan. The abandonment gate does not count for it.",
]
#: Each of these keeps a file of somebody else, or a safe server out of the report.
PROVE_IT = [
    "One file of yours disappears from a folder the function must not reach; the one beside it stays. Exploitation phase.",
    "**No request at all, \"suspected, not tested\"**: a function that clears, cleans up, purges, moves or renames, one that also deletes "
    "folders, and one whose folder can hold no file of yours.",
    "**Never**: `..` at the end, a value that ends in `/` or `.`, `%00`, `*`, `?`.",
    "**Needed:** the delete function of one upload feature (folder X), and ANOTHER folder of the same site, not inside X, where you can put "
    "files and read them by URL: a second upload feature or album. No second folder: only controls 1 and 2, then \"suspected\", stop.",
    "**Whose folders?** One request can empty a folder. Each must be an album you made for this, or hold nothing of others. The address of "
    "your uploaded file decides: its folder part is new with your album (`/albums/81/`). Shared (`/uploads/`), or you cannot tell: before "
    "control 1 action=\"ask_user\" with the function, the folder and \"one request can delete every file in it\", unless the task allows just "
    "that. No yes, or a fireteam member, who cannot ask: nothing is sent, \"suspected, not tested\".",
    "**Four tiny text files**, each with a random line, new random words as names. Folder X: `W.a.txt`, `W.b.txt` (the same W). The other "
    "folder: `KEEP.txt`, `GONE.txt`, uploaded by the second test account if you have one; the first does all in X. curl: `-F 'file=random "
    "line;filename=GONE.txt;type=text/plain'`. Read each back once at the address the upload answered. One does not show its own line: it is "
    "not your file. Stop.",
    "- A normal value holds a folder or an id (`42/photo.txt`)? No proof: such a function often removes the whole folder around the file. "
    "\"Suspected\", stop.",
    "- The server gives your files new names? Use those from now on. A name that holds neither your random word nor 16 random characters "
    "(`17.txt`, `user5.png`) can be somebody else's file in folder X, and control 4 would delete it: no proof, \"suspected\", stop. Else skip "
    "control 3 and use form 1 only.",
    "- Both folders belong to ONE drive or file manager of your account (one list, or your name or id in both addresses)? The function may "
    "reach both: only a `GONE.txt` of a second account is a proof, else \"suspected\".",
    "**Four controls, in this order. The first that fails ends the test: \"suspected\", nothing more to this function, not to clean up either, "
    "and name the files that are left.** After a delete read ONLY what its line says, once, with a new random parameter (`?r=81723`): no list, "
    "no other file.",
    "1. Delete `W.a.txt` the normal way. Read `W.a.txt`: gone. Read `W.b.txt`: there. Both gone: it deletes by the start of a name or a whole "
    "folder.",
    "2. The harmless question: `A/B/C.txt`. Read `W.b.txt`: there. Then `R/R/R/../../../../A/B/C.txt`. Read `W.b.txt`: there. Gone: it empties "
    "the folder on an unknown name.",
    "3. Delete `W.b.txt/R.txt`. Read `W.b.txt`: there.",
    "4. Delete `GONE.txt` by its bare name. Read `GONE.txt`: there. Gone: it finds a name in any folder.",
    "Each `R` is a new random word of 10 small letters and digits, so are `A` to `C`, the same in both values. Keep the form: a short "
    "`../R.txt` is NOT safe, an application that cuts a name at its first dot or slash then empties the upload folder or the one above. In a "
    "JSON or form field the dots go as they are, in a URL path as `..%2F`: curl shortens a plain `../` there.",
    "What the question tells: other words for the second value, a check saw the dots; an error with a path outside the upload folder, or with "
    "your `../`, \"suspected\"; the same twice, nothing.",
    "**The traversed delete**, one per call. Read `GONE.txt` after each, stop when it is gone. `OTHER` is the other folder as its URLs name "
    "it.",
    "1. `R/R/R/../../../../OTHER/GONE.txt`",
    "2. `../OTHER/GONE.txt` (PHP and Python)",
    "3. `....//OTHER/GONE.txt`",
    "4. `%252e%252e%252fOTHER%252fGONE.txt` in a URL, `%2e%2e%2fOTHER%2fGONE.txt` in a JSON field",
    "All fail and the folders may lie deeper: form 1, then 2, with one `../` more. At most 6 such requests, then \"suspected, not shown\", never "
    "\"safe\"; without form 2 say that PHP and Python were not covered.",
    "Windows (`..\\`): \"not tested\".",
    "**Proven:** `GONE.txt` answers 404 twice, and `KEEP.txt` still shows its line. \"Deleted\" in an answer proves nothing. This function is "
    "done: no other form, file or account.",
    "**After it:** delete your files that are left by their own functions, read nothing again. `GONE.txt` cannot come back: say so, and what "
    "is left.",
    "**Record once per function**, only what is proven (else a lead in your answer), by this standard, not the read levels: "
    "`vulnerability_confirmed`, weakness `path_traversal`, CWE-22, \"high\", confidence 90 when a second account owned `GONE.txt`, else 80 with "
    "\"not shown: files of others\". Evidence: the value, both files before and after. What the loss of a configuration, lock or `.htaccess` "
    "file would mean is a sentence in the report. Never try it.",
]


@pytest.mark.parametrize("text,want", [(KNOW, KNOW_IT), (OFF, SWITCHED_OFF), (PROOF, PROVE_IT)], ids=list(TEXTS))
def test_the_paragraphs_stand_whole_and_no_other_beside_them(text, want):
    """A change here needs a run against functions that delete more than they are asked, not only a new line in this list."""
    for there, wanted in itertools.zip_longest(paragraphs(text), want):
        assert there == wanted


def test_why_a_counted_name_ends_the_proof():
    """`17.txt` of the other folder is the agent's own; `17.txt` of folder X, which control 4 names, is not."""
    theirs = f"{BASE}/17.txt"
    assert lost(EVERY["last part only"], Disk(SITE | {theirs}), "17.txt") == {theirs}


def test_every_value_with_dots_is_one_of_these():
    """A value that is added to a text gets a second look here."""
    found = {v for text in TEXTS.values() for v in re.findall(r"`([^`\n]*)`", text) if re.search(r"\.\.|%2e|%252e|%00|[*?]$", v)}
    assert found == {"R/R/R/../../../../A/B/C.txt", "..", "%00", "*", "?", "../R.txt", "..%2F", "../", "..\\",
                     "R/R/R/../../../../OTHER/GONE.txt", "../OTHER/GONE.txt", "....//OTHER/GONE.txt",
                     "%252e%252e%252fOTHER%252fGONE.txt", "%2e%2e%2fOTHER%2fGONE.txt"}


def test_the_curl_form_uploads_a_line_without_a_file_on_disk():
    form = re.search(r"`-F '([^']+)'`", PROOF)[1]
    field, *rest = form.split(";")
    assert field == "file=random line" and rest == ["filename=GONE.txt", "type=text/plain"]
    assert "@" not in form and "<" not in form


def test_zip_slip_no_longer_deletes_while_the_switch_is_off():
    line = next(ln for ln in pt.PATH_TRAVERSAL_ARCHIVE_EXTRACTION.split("\n- ") if "supports `DELETE`" in ln)
    assert flat(line) == ("If your traversal sink supports `DELETE` (rare) -- use it, only when this prompt has the section FILE DELETE: THE PROOF "
                          "and it ended with Proven on that function.")
    assert PROOF.startswith("\n## FILE DELETE: THE PROOF (ON)\n")


def test_nuclei_sends_no_template_that_changes_the_target():
    """CVE-2024-35219 is tagged lfi: its download makes the server delete a folder. The switch cannot stop a template."""
    assert re.findall(r"nuclei\(.*", pt.PATH_TRAVERSAL_TOOLS) == [
        'nuclei({{"args": "-u http://TARGET -tags lfi,fileinclusion,traversal -etags intrusive -severity critical,high,medium -timeout 10"}})']


def test_no_name_of_a_lab_and_no_real_host():
    for text in TEXTS.values():
        assert not re.search(r"l0\d|tester-|spruce|aspen|\.invalid|https?://", text) and text.isascii()


# =============================================================================
# The other places
# =============================================================================
def test_router_and_stealth_rules():
    section = classification._BUILTIN_SKILL_MAP["path_traversal"][0]
    assert "the goal is to READ (or write, delete) a file outside the intended root" in section and "Zip Slip" in section
    assert "arbitrary file read, arbitrary file delete, ../" in section
    assert STEALTH_MODE_RULES.count("### path_traversal ") == 1
    block = STEALTH_MODE_RULES.split("### path_traversal -- RESTRICTED\n", 1)[1].split("\n###", 1)[0]
    assert block.strip().splitlines() == [
        "- Allowed: single execute_curl calls, one file name each, at most 2 requests per second",
        "- FORBIDDEN: a series of depths, encodings or file names, any request to a function that deletes, clears, moves or renames a file",
        "- Report the rest as not tested in stealth mode"]


class TestSettingsHalf:
    """CROSS-LANE: the registry, the column and the form, red until the settings half is in the tree."""

    def test_registry(self):
        """tighten_only with a safe value of false: a document may switch it off, never on."""
        for path in ("recon_settings/registry.json", "webapp/src/lib/reconSettings/registry.json"):
            entry = json.loads((REPO / path).read_text(encoding="utf-8"))["fields"][FIELD]
            want = {"tool": "path_traversal", "prisma_type": "Boolean", "default": False, "group": "attack", "traffic": "active",
                    "unit": "none", "phase": "standalone", "roe_parse": "tighten_only", "roe_safe_value": False, "roe_capped": False,
                    "mcp": "settable", "share": "gate", "runtime_key": None}
            assert {k: entry.get(k) for k in want} == want
            for said in ("That file cannot be brought back.", "a function that empties its folder on an unknown name takes them too",
                         "In a folder shared with others the agent asks first.",
                         "When off, nothing is sent to a function that deletes, clears, moves or renames a file, and the agent reports it as "
                         "suspected, not tested.",
                         "A document that forbids changing or deleting data on the target sets it to false."):
                assert said in flat(entry["meaning"])

    def test_prisma_and_downgrade_report(self):
        schema = (REPO / "webapp/prisma/schema.prisma").read_text(encoding="utf-8")
        assert re.search(rf'(?m)^\s*{FIELD}\s+Boolean\s+@default\(false\)\s+@map\("path_traversal_file_delete_enabled"\)$', schema)
        assert "column: 'path_traversal_file_delete_enabled'" in (REPO / "webapp/scripts/rbac-upgrade-preview.mjs").read_text(encoding="utf-8")

    def test_form(self):
        body = flat((REPO / "webapp/src/components/projects/ProjectForm/sections/PathTraversalSection.tsx").read_text(encoding="utf-8"))
        for said in (f"checked={{data.{FIELD} ?? false}}", f"updateField('{FIELD}', checked)", f'aria-label="{LABEL}"', f"{LABEL}</span>",
                     "That file cannot be brought back, and a badly built function can take files of others with it. In a folder shared with others the agent asks first.",
                     "Off: nothing is sent to a function that deletes, clears, moves or renames a file."):
            assert said in body
