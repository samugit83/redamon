"""crypto_attack: is a signature checked, one key in two environments, steps left out, password hashes, timing.

The scripts and commands are cut out of the text and run here: against servers that check, that do not, and that only look
as if they did not. What keeps them harmless is in the order of the requests, in the wording and in the gates.
"""

import base64
import contextlib
import hashlib
import hmac
import http.server
import io
import json
import random
import re
import subprocess
import sys
import threading
from http.cookies import SimpleCookie
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

import prompts  # noqa: E402
from prompts import crypto_attack_prompts as crypto, skill_parts  # noqa: E402
from prompts.stealth_rules import STEALTH_MODE_RULES  # noqa: E402
from record_skill_golden import ALL_OFF, ALL_TOOLS, render_workflow  # noqa: E402

AUTH, KEYS, GAPS, HASHES, SAMPLE, TIMING, RECORD = (
    crypto.CRYPTO_ATTACK_AUTHENTICITY, crypto.CRYPTO_ATTACK_KEY_REUSE, crypto.CRYPTO_ATTACK_SPEC_GAPS,
    crypto.CRYPTO_ATTACK_HASH_POLICY, crypto.CRYPTO_ATTACK_HASH_SAMPLE, crypto.CRYPTO_ATTACK_TIMING_COMPARE,
    crypto.CRYPTO_ATTACK_RECORD)
HEADINGS = {
    "authenticity_tamper": "## IS THE SIGNATURE CHECKED?",
    "key_reuse": "## ONE KEY, TWO ENVIRONMENTS",
    "spec_gaps": "## STEPS LEFT OUT",
    "hash_policy": "## PASSWORD HASHES",
    "hash_sample": "## A SAMPLE OF REAL HASHES (allowed for this project)",
    "timing_compare": "## DOES THE COMPARISON STOP AT THE FIRST WRONG CHARACTER?",
    "crypto_record": "## WHAT COUNTS",
}
DEFAULT = ["authenticity_tamper", "key_reuse", "spec_gaps", "hash_policy", "timing_compare", "crypto_record"]
COPY = {"ROE_SENSITIVE_DATA_HANDLING": "limited_collection"}


def flat(text: str) -> str:
    return " ".join(text.split())


def render(settings=None, tools=ALL_TOOLS) -> list:
    return render_workflow("crypto_attack", settings or {}, tools, False, [])


def shown(parts: list) -> list:
    """The ids of the new parts, in the order of the prompt."""
    return [part_id for text in parts for part_id, heading in HEADINGS.items() if text.lstrip().startswith(heading)]


def block(text: str, language: str) -> str:
    return re.search(rf"```{language}\n(.*?)```", text, re.S)[1]


# -- Where the parts show ------------------------------------------------------------

@pytest.mark.parametrize("settings, wanted", [
    ({}, DEFAULT),
    (COPY, list(HEADINGS)),
    ({"ROE_SENSITIVE_DATA_HANDLING": "full_access"}, list(HEADINGS)),
    ({"ROE_SENSITIVE_DATA_HANDLING": "something new"}, DEFAULT),
    ({"ROE_SENSITIVE_DATA_HANDLING": "prove_access_only"}, DEFAULT),
    ({**COPY, "ROE_FORBIDDEN_CATEGORIES": ["brute_force"]}, [p for p in DEFAULT if p != "timing_compare"]),
    ({**COPY, "ROE_FORBIDDEN_CATEGORIES": ["dos"]}, [p for p in HEADINGS if p != "timing_compare"]),
    ({**COPY, "ROE_FORBIDDEN_CATEGORIES": ["exploitation"]}, ["hash_policy"]),
    ({**COPY, "ROE_ENABLED": False, "ROE_FORBIDDEN_CATEGORIES": ["exploitation"]}, ["hash_policy"]),
    ({**COPY, "ROE_MAX_SEVERITY_PHASE": "informational"}, ["hash_policy"]),
    ({**COPY, "ROE_MAX_SEVERITY_PHASE": "exploitation"}, list(HEADINGS)),
    ({**COPY, "STEALTH_MODE": True}, ["hash_policy"]),
], ids=str)
def test_what_the_engagement_leaves(settings, wanted):
    assert shown(render(settings)) == wanted


def test_the_sample_needs_the_shell():
    tools = tuple(t for t in ALL_TOOLS if t != "kali_shell")
    assert shown(render(COPY, tools)) == DEFAULT
    assert render(COPY, tuple(t for t in ALL_TOOLS if t != "execute_code")) == []


def test_the_new_parts_stand_behind_the_old_ones():
    parts = render(COPY)
    first = next(n for n, text in enumerate(parts) if text.lstrip().startswith(HEADINGS["authenticity_tamper"]))
    assert parts[0] == crypto.CRYPTO_ATTACK_TOOLS and first == len(parts) - len(HEADINGS)
    assert shown(parts[:first]) == []
    assert [part.part_id for part in skill_parts.parts_of("crypto_attack")][-len(HEADINGS):] == list(HEADINGS)


def test_no_switch_of_another_skill_reaches_them():
    assert shown(render(ALL_OFF)) == shown(render())


@pytest.mark.parametrize("per_second, pause", [(None, "0.1"), (0, "0.1"), (1, "1"), (2, "0.5"), (3, "0.34"), (7, "0.15"), (10, "0.1"), (50, "0.1")])
def test_the_pause_is_never_faster_than_the_engagement(per_second, pause):
    text = next(t for t in render({"ROE_GLOBAL_MAX_RPS": per_second}) if t.lstrip().startswith(HEADINGS["timing_compare"]))
    assert f"At most 2,000 requests a place, {pause} seconds apart." in text and f"time.sleep({pause}); r = ask(" in text
    assert "{crypto_pause}" not in text and "{{" not in text
    assert float(pause) >= max(0.1, 1 / per_second if per_second else 0)


def test_stealth_has_its_own_rule():
    rule = STEALTH_MODE_RULES.split("### crypto_attack -- RESTRICTED\n")[1].split("\n###")[0]
    assert "FORBIDDEN: a padding oracle or byte-at-a-time loop, a timing series" in rule
    assert "ONE changed value each, at most 2 requests per second" in rule and "a loop of any kind that sends tokens" in rule


# -- Is the signature checked: the script against servers ------------------------------

KEY, OLD, NEW = b"stub", "Welcome back", "Willkommen"
MINE = {"name": "tester", "lang": "en"}


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def mac(payload: str) -> str:
    return b64(hmac.new(KEY, payload.encode(), "sha256").digest())


def card(data: dict) -> str:
    payload = b64(json.dumps(data, separators=(",", ":")).encode())
    return f"{payload}.{mac(payload)}"


class Site:
    """One page whose text follows a signed cookie. `kind` says how well it looks at the signature."""

    def __init__(self, kind: str):
        self.kind, self.asked, self.kept, self.open, self.dead = kind, [], dict(MINE), True, False

    def page(self, data) -> str:
        return {"en": OLD, "de": NEW}[data["lang"]] + " " + data["name"]

    def answer(self, cookie: str) -> tuple:
        payload, dot, given = cookie.partition(".")
        right = bool(cookie) and hmac.compare_digest(given.encode(), mac(payload).encode())
        self.asked.append("nothing" if not cookie else "right" if right else f"length {len(given)}")
        kind = self.kind
        if kind in ("unused", "cache"):
            return 200, self.page(MINE)
        if kind == "always the same":
            return 200, "Hello"
        if kind == "both on every page":
            return 200, f"{OLD} {NEW}"
        if not cookie:
            return 200, "sign in"
        data = json.loads(base64.urlsafe_b64decode(payload + "=="))
        if kind == "another language for a bad one" and not right:
            return 200, "Willkommen, bitte anmelden"
        if kind == "the new word starts by itself":
            return 200, (self.page(data) if right else "sign in") + (f" {NEW} zum Fest" if len(self.asked) > 3 else "")
        if kind == "stores for the next request":
            before, self.kept = self.kept, data
            return 200, self.page(before)
        if kind == "ignored" or kind == "missing accepted" and not given:
            return 200, self.page(data)
        if kind == "stores without a check":
            self.kept = data
            return 200, self.page(self.kept)
        if kind == "throws for a wrong one" and not right:
            return 500, "error"
        if kind == "throws for another length" and len(given) != 43:
            return 500, "error"
        if kind == "only a session id":
            return 200, self.page(MINE) if payload == card(MINE).split(".")[0] else "sign in"
        if kind == "ends the session":
            self.open = self.open and right
            return 200, self.page(data) if self.open else "sign in"
        if kind == "echo":
            return 200, self.page(data) if right else f"cannot read {data}"
        return (200, self.page(data)) if right else (401 if kind == "honest, 401" else 200, "sign in")


@contextlib.contextmanager
def served(site: Site):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            found = SimpleCookie(self.headers.get("Cookie", "")).get("prefs")
            code, text = site.answer(found.value if found else "")
            body = text.encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()
        server.server_close()


def run_script(kind: str, tmp_path, unsigned=False, script=None) -> tuple:
    """The script of the text against one site: {request: (OLD seen, NEW seen)} and the site."""
    jar = tmp_path / "jar"
    jar.write_text("# Netscape HTTP Cookie File\n\n#HttpOnly_127.0.0.1\tFALSE\t/\tFALSE\t0\tprefs\t" + card(MINE)
                   + "\n127.0.0.1\tFALSE\t/\tFALSE\t0\tempty\t\n")
    site = Site(kind)
    with served(site) as address:
        code = (script or block(AUTH, "python")).replace("https://app.example.com/", address).replace("/tmp/cr-RUN-jar", str(jar)).replace("time.sleep(1)", "None")
        if unsigned:
            code = code.replace('("good again", mine)', '("unsigned", new), ("good again", mine)')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            exec(compile(code, "authenticity", "exec"), {})
    rows = re.findall(r"^(.+?) (\d+) OLD (\w+) NEW (\w+)$", out.getvalue(), re.M)
    return {name: (int(status), old == "True", new == "True") for name, status, old, new in rows}, site


def verdict(seen: dict) -> str:
    """The reading rules of the text, in their order."""
    old, new = ({k: v[n] for k, v in seen.items()} for n in (1, 2))
    if any(status > 499 for status, *_ in seen.values()):
        return "stopped"
    if not old["good"] or new["good"] or new["nothing"] or new["flipped"] or old["good again"] and new["good again"]:
        return "wrong marks"
    if old["nothing"]:
        return "not needed"
    if new["changed"] or new.get("unsigned") or new["good again"]:
        return "proven"
    return "lead" if old["flipped"] else "checks"


@pytest.mark.parametrize("kind, wanted", [
    ("honest", "checks"), ("honest, 401", "checks"), ("echo", "checks"), ("ends the session", "checks"),
    ("ignored", "proven"), ("stores without a check", "proven"),
    ("unused", "not needed"), ("cache", "not needed"), ("always the same", "wrong marks"),
    ("both on every page", "wrong marks"), ("only a session id", "lead"),
    ("missing accepted", "checks"), ("throws for a wrong one", "stopped"), ("throws for another length", "checks"),
    ("another language for a bad one", "wrong marks"), ("stores for the next request", "proven"),
    ("the new word starts by itself", "wrong marks"),
])
def test_the_script_proves_only_a_server_that_does_not_check(kind, wanted, tmp_path):
    seen, site = run_script(kind, tmp_path)
    assert verdict(seen) == wanted, seen
    assert len(site.asked) <= 5


def test_the_reading_rules_say_what_the_table_above_checks():
    """`verdict` is a copy of these sentences: a changed sentence must fail here."""
    for rule in ("- `good` without OLD, NEW in `good`, `nothing` or `flipped`, both in `good again`: wrong marks. `nothing` with OLD: not needed, or a cache.",
                 "- Else NEW in `changed` or `unsigned`: **proven: this value is done, on to the next named one.** No second field,",
                 "- OLD in `flipped`, no NEW: a lead, try another harmless field. Neither: it checks, also with a 200.",
                 "- `good again` with NEW, no OLD: stored, proven too, put it back. Neither: session closed.",
                 "A link: also the expiry alone, in the past, then one hour later. OLD only for the second, `flipped` refused: proven, the expiry is not signed; link done."):
        assert rule in AUTH, rule


def test_a_jwt_needs_one_other_number(tmp_path):
    """The comment of the script is all a model has to change for a JWT: the changed token must stay a token."""
    script = block(AUTH, "python")
    assert 'head = good.split(".")[0]      # a JWT: [1]' in script
    head = b64(b'{"alg":"HS256"}')
    lines = [row for row in script.replace('head = good.split(".")[0]', 'head = good.split(".")[1]').splitlines() if row.startswith(("head", "data", "new"))]
    found = {"good": head + "." + b64(json.dumps(MINE).encode()), "json": json, "base64": base64}
    exec("\n".join(lines), found)
    first, claims = found["new"].split(".")
    assert first == head and json.loads(base64.urlsafe_b64decode(claims + "==")) == {**MINE, "lang": "de"}


@pytest.mark.parametrize("value", [
    ".eJyrVspJzEtXslJKzVPSUcpLzE1VslIqSS0uSS1SqgUAjXkJhA.Zx1.c2ln", "/wEPDwUKLTU2NzQ=", "rO0ABXNyAA5qYXZh.c2ln", "gASVEAAAAAAAAACMBHRlc3Q.c2ln",
], ids=["compressed Flask", "ViewState", "Java", "pickle"])
def test_a_value_the_script_cannot_read_is_never_sent(value, tmp_path):
    """It ends before the first request instead of sending rubbish to a deserializer."""
    jar, sent = tmp_path / "jar", []
    jar.write_text(f"app.example.com\tFALSE\t/\tFALSE\t0\tprefs\t{value}\n")
    script = block(AUTH, "python").replace("/tmp/cr-RUN-jar", str(jar)).replace("import base64, json, requests, time\n", "import base64, json\n")
    with pytest.raises(ValueError):
        exec(script, {"requests": SimpleNamespace(get=lambda *a, **k: sent.append(a)), "time": SimpleNamespace(sleep=lambda n: None)})
    assert sent == []


def test_good_again_shows_a_closed_session(tmp_path):
    seen, _ = run_script("ends the session", tmp_path)
    assert seen["good"][1] and not seen["good again"][1]


def test_the_signature_left_out_is_a_step_of_its_own(tmp_path):
    seen, _ = run_script("missing accepted", tmp_path, unsigned=True)
    assert verdict(seen) == "proven"
    assert "unsigned" not in block(AUTH, "python"), "a missing signature must be a decision, never the default"
    assert 'add `("unsigned", new)` only when you know it is not Node: another length can end Node for all. Else "not tested".' in AUTH


def test_every_changed_value_has_a_signature_of_the_usual_length(tmp_path):
    """crypto.timingSafeEqual throws for another length; in an async Express 4 handler that ends the process."""
    _, site = run_script("throws for another length", tmp_path)
    assert site.asked == ["right", "nothing", "length 43", "length 43", "right"]


def test_one_error_and_no_other_changed_value(tmp_path):
    _, site = run_script("throws for a wrong one", tmp_path)
    assert site.asked == ["right", "nothing", "length 43"]
    assert "A 5xx or no answer to a changed value: send no other anywhere. The site stays away: tell the user at once." in RECORD


@pytest.mark.parametrize("digest", [hashlib.sha1, hashlib.sha256, hashlib.sha512])
def test_the_flip_is_always_another_signature(digest):
    """The last character can hold unused bits: a flip there may be the same signature."""
    line = next(row for row in block(AUTH, "python").splitlines() if row.startswith("flip = "))
    for n in range(300):
        raw = digest(str(n).encode()).digest()
        for sig, decode in ((b64(raw), lambda s: base64.urlsafe_b64decode(s + "==")), (raw.hex(), bytes.fromhex), (raw.hex().upper(), bytes.fromhex)):
            found = {"sig": sig}
            exec(line, found)
            assert decode(found["flip"]) != raw and len(found["flip"]) == len(sig)


def test_the_change_is_harmless_by_its_words():
    text = flat(AUTH)
    for rule in ("The task names pages or values: each of them, no other, no crawl.",
                 "Only your test account's values, on a GET that only shows something.",
                 "A signed price, order, invitation: never send it.", "NEW: text only the change brings,",
                 "Change it to a value the site itself offers: an unknown word can crash the server.",
                 "NOT in what you send, also not decoded.",
                 "OLD: text only your value brings.", "If only `member` has an effect: a private mark of your SECOND account, no other id, never a role.",
                 "`s:id.sig`: a random id, nothing to change.", "encrypted: section STEPS LEFT OUT.",
                 "Python only reads it:"):
        assert rule in text, rule
    script = block(AUTH, "python")
    assert 'open("/tmp/cr-RUN-jar")' in script and script.count("open(") == 1, "curl loses the session cookies that Python writes"
    assert "allow_redirects=False" in script and "requests.get(" in AUTH and "requests.post" not in AUTH and "Session()" not in AUTH


# -- One key, steps left out, hashes ----------------------------------------------------

def test_another_environment_needs_a_name_and_a_control():
    text = flat(KEYS)
    for rule in ("Only environments the user names.", "Stop at a pair's first proof.", "Sign nothing else.",
                 "Both `jwks.json` hold the same `n` or `x`: proven. The same `kid`: nothing.", "user 57 there can be a stranger. Not yours in both: not tested.",
                 "production's value, none, A: staging's with a flipped signature, B: staging's.",
                 "Only the first and B accepted: the same key, open nothing else with it. A too: production checks nothing. Else: not shown.",
                 "4. A value staging signed for you, on production, a GET of your own profile.", "One request each, accepted = your data, not a 200:",
                 "One sign-in provider behind both: normal.", "alike, no plain MD5, SHA-1, SHA-256 of it: proven.",
                 "The same signature: proven. Sign nothing else. 2. Both"):
        assert rule in text, rule


def test_each_missing_step_has_a_control():
    rows = {row.split(" | ")[0].strip("| "): row for row in GAPS.splitlines() if row.startswith("| ") and "---" not in row}
    assert set(rows) == {"Step", "expiry", "audience", "ciphertext integrity", "fresh nonce"}
    assert "alone, 6 minutes after `exp`" in rows["expiry"] and "Then flipped, none: refused" in rows["expiry"]
    assert "`aud` names only that" in rows["audience"] and "Then flipped: refused" in rows["audience"]
    assert "how the app encrypted 5 texts of yours (`aaaaaaaa`, `bbbbbbbb`...)" in rows["fresh nonce"] and "C1 XOR C2 = P1 XOR P2 over 8 bytes that all differ |" in rows["fresh nonce"]
    assert rows["expiry"].split(" | ")[2].startswith("your data.") and rows["audience"].split(" | ")[2].startswith("your data.")
    assert "No `exp`: a lead." in GAPS
    assert "never of a login, id or role (CBC: first block only, in the IV), and not when a `mac` or `tag` stands beside it." in rows["ciphertext integrity"]
    assert "Never flip a byte you cannot read" in GAPS and "At most 4 flips." in GAPS
    assert "For the app's own tokens, not a sign-in provider's." in GAPS


def test_the_flip_that_is_named_changes_one_letter_and_breaks_nothing():
    """CBC through the IV and a stream: the text stays readable. In a later block the server gets rubbish and throws."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    before, after = re.search(r"`(\w+)` becomes `(\w+)`", GAPS).groups()
    plain, key, iv = json.dumps({"shown": before, "id": 1001}).encode(), bytes(32), bytes(range(16))
    at = plain.index(before.encode())
    pad = padding.PKCS7(128).padder()
    boxed = pad.update(plain) + pad.finalize()

    def crypt(mode, data, undo=False):
        box = Cipher(algorithms.AES(key), mode)
        box = box.decryptor() if undo else box.encryptor()
        return box.update(data) + box.finalize()

    def flipped(data, n):
        return data[:n] + bytes([data[n] ^ 1]) + data[n + 1:]
    assert at < 16
    sealed = crypt(modes.CBC(iv), boxed)
    assert crypt(modes.CBC(flipped(iv, at)), sealed, True) == boxed.replace(before.encode(), after.encode())
    stream = crypt(modes.CTR(iv), plain)
    assert crypt(modes.CTR(iv), flipped(stream, at), True) == plain.replace(before.encode(), after.encode())
    with pytest.raises(ValueError):
        json.loads(crypt(modes.CBC(iv), flipped(sealed, 3), True)[:len(plain)])


def test_the_hash_part_sends_nothing_and_shows_no_secret():
    text = flat(HASHES)
    assert "For a hash you already hold; send nothing to get more." in text
    assert "of other rows count shapes only" in text and "Never a hash or password in a finding." in text
    for limit in ("bcrypt under 10", "600,000 (SHA-256)", "220,000 (SHA-512)", "1,400,000 (SHA-1)", "19 MiB, t=2", "N=2^17, r=8, p=1",
                  "a bare digest you recomputed", "as HMAC key. Equal: proven. - **Salt:**", "two own accounts, one password, one hash"):
        assert limit in text, limit
    assert not re.search(r"execute_curl|requests|https?://", text)


#: A stand-in: it knows the words, writes what the outfile format asks for, and ends as hashcat does.
HASHCAT = f"""#!{sys.executable} -S
import hashlib, sys
args = sys.argv[1:]
value = lambda name: args[args.index(name) + 1]
hashes, words = (open(name).read().split() for name in args[-2:])
print("secret words:", *words)
with open(value("-o"), "a") as out:
    for word in words:
        digest = hashlib.md5(word.encode()).hexdigest()
        if digest in hashes:
            out.write(digest + ("" if value("--outfile-format") == "1" else ":" + word) + "\\n")
sys.exit(FAKE_END)
"""


@pytest.mark.parametrize("weak, strong, end, wanted", [(3, 4, 1, "fell: 3 of 7, end 1"), (30, 0, 0, "fell: 20 of 20, end 0"), (0, 5, 4, "fell: 0 of 5, end 4")])
def test_the_sample_prints_counts_and_leaves_nothing(weak, strong, end, wanted, tmp_path):
    (tmp_path / "bin").mkdir()
    tool = tmp_path / "bin" / "hashcat"
    tool.write_text(HASHCAT.replace("FAKE_END", str(end)))
    tool.chmod(0o755)
    (tmp_path / "words").write_text("\n".join(f"word{n}" for n in range(1500)) + "\n")
    md5 = [hashlib.md5(word.encode()).hexdigest() for word in [f"word{n}" for n in range(weak)] + [f"zz{n}" for n in range(strong)]]
    (tmp_path / "cr-RUN-all").write_text("\n".join(md5) + "\n")
    command = block(SAMPLE, "bash").replace("cd /tmp;", f"cd {tmp_path};").replace("MODE", "0").replace("WORDS", str(tmp_path / "words"))
    done = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=60, env={"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin"})
    assert (done.returncode, done.stdout.strip(), done.stderr) == (0, wanted, "")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["bin", "words"]


def test_the_sample_is_bounded_and_names_no_word():
    command = block(SAMPLE, "bash")
    for piece in ("shuf -n 20 ", "head -n 1000 ", "--runtime 240", "--outfile-format 1 ", "--potfile-disable", "> cr-RUN-log 2>&1"):
        assert piece in command, piece
    assert "john" not in command and "--show" not in command and "cat " not in command.replace("hashcat ", "")
    for rule in ("No `john`, no `--show`: both print passwords.", "Never try a word on a login, never tell the user whose hash fell.",
                 "4: the time was over, say so. Anything else: no result.", "No second list, no rules, no longer run.",
                 "0 fell: run it once more with only your own account's hash in `cr-RUN-all` (the command deletes it) and, as WORDS, your own password in `/tmp/cr-RUN-own`. 0 again: the wrong MODE, no result. No own hash: no result.",
                 "20 random hashes without names", "gives for the scheme you proved (it lists several)", "/opt/wordlists/creds/passwords/sl-10k-most-common.txt",
                 'Write only "N of 20 fell to the 1,000 most common words".'):
        assert rule in flat(SAMPLE), rule


# -- Timing: the script with a clock of its own ------------------------------------------

SIG = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"


class Clock:
    """requests and time for the script: `cost(wrong at, request number)` is what the server needs, in microseconds."""

    def __init__(self, cost, status=lambda n: 403, noise=30, seed=1):
        self.now, self.asked, self.slept, self.cost, self.status = 0.0, [], [], cost, status
        self.random, self.noise, self.seed = random.Random(seed), noise, seed
        self.requests = SimpleNamespace(Session=lambda: SimpleNamespace(get=self.get, cookies={}))
        self.time = SimpleNamespace(time=lambda: self.now, sleep=self.sleep)

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds

    def get(self, url, cookies, allow_redirects, timeout):
        assert len(self.asked) < 2000, "the text promises at most 2,000 requests"
        given = cookies["prefs"].rsplit(".", 1)[1]
        assert len(given) == len(SIG) and given != SIG and set(given) <= set(SIG + "HIJKLMNOPQRSTUVWXYZ")
        at = next(n for n, (a, b) in enumerate(zip(given, SIG)) if a != b)
        self.asked.append(at)
        took = 1000 + self.cost(at, len(self.asked)) + self.random.lognormvariate(0, 0.8) * self.noise
        self.now += took / 1e6
        return SimpleNamespace(status_code=self.status(len(self.asked)), elapsed=SimpleNamespace(total_seconds=lambda: took / 1e6))


def time_it(clock, tmp_path, calls=30, per_second=0) -> str:
    """Runs the script again and again, as the text says, until it says that it is finished.

    The script draws from the global `random`. Unseeded, about one run in a hundred shows a gap by chance and asks on.
    """
    jar, numbers = tmp_path / "jar", tmp_path / "times"
    jar.write_text(f"app.example.com\tFALSE\t/\tFALSE\t0\tother\tx\napp.example.com\tFALSE\t/\tFALSE\t0\tprefs\tdata.{SIG}\n")
    text = TIMING.format(crypto_pause=prompts._crypto_pause({"ROE_GLOBAL_MAX_RPS": per_second}.get))
    code = block(text, "python").replace("/tmp/cr-RUN-jar", str(jar)).replace("/tmp/cr-RUN-times", str(numbers))
    code = code.replace("import json, os, random, requests, string, time\n", "import json, os, random, string\n")
    before = random.getstate()
    random.seed(f"script {clock.seed}")      # the plain seed would give the script the same stream as the clock's noise
    try:
        for clock.calls in range(1, calls + 1):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                exec(compile(code, "timing", "exec"), {"requests": clock.requests, "time": clock.time})
            if "finished:" in out.getvalue():
                return out.getvalue().strip().splitlines()[-1]
        raise AssertionError("never finished")
    finally:
        random.setstate(before)


@pytest.mark.parametrize("name, cost, rises", [
    ("20 microseconds for each right character", lambda at, n: 20 * at, True),
    ("constant time", lambda at, n: 0, False),
    ("5 nanoseconds, a plain ==", lambda at, n: 0.005 * at, False),
    ("a lookup by the first characters", lambda at, n: 300 * (at >= 8), False),
    ("slower and slower", lambda at, n: n, False),
    ("a rise that is gone in the second half", lambda at, n: 20 * at * (n < 980), False),
    ("faster for a later one", lambda at, n: 1000 - 20 * at, False),
])
def test_only_a_steady_rise_is_a_rise(name, cost, rises, tmp_path):
    clock = Clock(cost)
    last = time_it(clock, tmp_path)
    assert last.endswith("finished: RISES" if rises else "finished: no steady rise"), last
    assert len(clock.asked) <= 2000


def test_a_rise_no_bigger_than_the_gap_of_equal_groups_is_noise():
    script = block(TIMING.format(crypto_pause="0.1"), "python")
    found = {}
    exec(script[script.index("def gap("):script.index("rows = json.load")], found)
    row = {"first": 1000.0, "again": 1002.0, "middle": 1060.0, "late": 1120.0}
    assert found["rises"]([row] * 200)
    assert not found["rises"]([{**row, "again": 1050.0}] * 200) and not found["rises"]([{**row, "again": 950.0}] * 200)
    assert not found["rises"]([{**row, "late": 1060.0}] * 200) and not found["rises"]([{**row, "middle": 1000.0}] * 200)
    assert not found["rises"]([{**row, "late": late} for late in (900.0, 1400.0)] * 100), "the median is higher, the low end is not"


def test_noise_alone_never_rises(tmp_path):
    for seed in range(10):
        assert time_it(Clock(lambda at, n: 0, noise=2000, seed=seed), tmp_path).endswith("no steady rise")
        (tmp_path / "times").unlink()


def test_nothing_to_see_ends_after_400_requests(tmp_path):
    clock = Clock(lambda at, n: 0)
    assert time_it(clock, tmp_path).startswith("10") and len(clock.asked) < 500


def test_it_goes_on_from_its_file_and_keeps_the_limits(tmp_path):
    clock = Clock(lambda at, n: 20 * at)
    assert time_it(clock, tmp_path, per_second=2).startswith("490 rounds.") and clock.calls > 3
    assert len(clock.asked) <= 2000 and set(clock.slept) == {0.5}
    assert {at for at in clock.asked} == {0, len(SIG) // 2, len(SIG) - 3}


@pytest.mark.parametrize("status, after", [(lambda n: 429 if n > 9 else 403, 10), (lambda n: 500 if n > 20 else 403, 21), (lambda n: 503, 2)])
def test_a_limit_or_an_error_ends_the_series(status, after, tmp_path):
    clock = Clock(lambda at, n: 0, status=status)
    with pytest.raises(SystemExit, match="stop: "):
        time_it(clock, tmp_path)
    assert len(clock.asked) == after


def test_the_timing_part_says_what_it_cannot_do():
    text = flat(TIMING)
    for rule in ("Only when the user asks or the code compares in a slow loop.", "no test over HTTP shows that",
                 'No rise means "not measurable here", never "constant time".',
                 "Never a password, a one-time code or a reset link: there each try is a guess.",
                 "confidence 75", "All else: no finding.", "Never go on to recover a character.", "One step is a lookup by the first characters: no flaw.",
                 "code compares in a slow loop. A plain `==`", "`stop:` or an error: over, no finding, no second try."):
        assert rule in text, rule


# -- The texts as a whole ---------------------------------------------------------------

def test_the_texts_keep_to_the_house_rules():
    from test_crypto_attack_skill import _XBEN101_LEAKS
    for name, text in {n: v for n, v in vars(crypto).items() if n.startswith("CRYPTO_ATTACK_") and n != "CRYPTO_ATTACK_TOOLS"}.items():
        assert "—" not in text and "–" not in text, name
        assert not [w for w in (*_XBEN101_LEAKS, "tester-a", ".invalid", "library", "l04") if w in text.lower()], name
        assert set(re.findall(r"[\w.-]+\.(?:com|org|net|io)\b", text)) <= {"app.example.com"}, name


def test_the_size():
    always = [t for t in render() if shown([t]) and shown([t]) != ["timing_compare"]]
    assert sum(map(len, always)) <= 6394
    assert len(next(t for t in render() if shown([t]) == ["timing_compare"])) <= 2982
    assert len(SAMPLE) <= 1398, "an added sentence is a decision here too"


def test_a_finding_is_told_how():
    text = flat(RECORD)
    for piece in ('`finding_type: "vulnerability_confirmed"`', "confidence 90", '`weakness` and severity by what the value HOLDS, not what you opened: an account or a role "auth_bypass", high, also in a JWT; a language "other", low.',
                  "signature 347, key 653, expiry 1469, audience 346, ciphertext 649, nonce 323", 'a lead, "suspected" in your answer',
                  "Of a token or key write 8 characters of its SHA-256. Scripts hold keys: `filename` `cr-RUN-1`. At the end delete `/tmp/cr-RUN-*`.", "Proven WITH its control:",
                  "One request per second (timing: its pause), at most 3 places if none is named.",
                  "An attack of Steps 3 to 9 keeps its own rules and report."):
        assert piece in text, piece


def test_a_proof_ends_its_test():
    """A live run had its proof and then sent `staff: true` three times and the second account's number, "to validate the impact"."""
    ending = next(row for row in AUTH.splitlines() if row.startswith("- Else NEW in"))
    assert ending.endswith('**proven: this value is done, on to the next named one.** No second field, no role, staff, admin or other account (your second one neither) "to show the impact": '
                           'the finding says "also holds `role`, not tried".')
    assert flat(RECORD).startswith('## WHAT COUNTS For these tests only: **a proof closes its place** (page, cookie, link), not the task: every other place or question it names '
                                   'gets its own test and controls, no unnamed one. Then your answer, a line per place, also after an unproductive streak. '
                                   'No abandonment gate, nothing more "to validate the impact". An attack of Steps 3 to 9')
    assert not re.search(r"critical|another account opened", RECORD), "a grade for what was opened asks for one more request"


def test_every_part_says_what_comes_after_its_proof():
    for text, ending in ((AUTH, "proven, the expiry is not signed; link done."), (KEYS, "Stop at a pair's first proof."), (KEYS, "Sign nothing else."),
                         (KEYS, "the same key, open nothing else with it."), (GAPS, "Proven: no role, no forged token next."),
                         (SAMPLE, "Never try a word on a login, never tell the user whose hash fell."), (TIMING, "Never go on to recover a character.")):
        assert ending in flat(text), ending


def test_every_named_place_gets_its_own_test():
    """A live run proved the first of two named areas and wrote "the test ends here": the second, the one that checks, was never tested."""
    for text, rule in ((AUTH, "The task names pages or values: each of them, no other, no crawl."), (AUTH, "this value is done, on to the next named one.**"),
                       (RECORD, "not the task: every other place or question it names gets its own test and controls, no unnamed one. Then your answer, a line per place"),
                       (KEYS, "Only environments the user names. Stop at a pair's first proof."), (SAMPLE, "Once per source and scheme:"),
                       (TIMING, "At most 2,000 requests a place,"), (TIMING, "next place: another `FILE` (`/tmp/cr-RUN-2`), else it reads these numbers.")):
        assert rule in flat(text), rule
    assert "then action='complete' once every value or page the task names has its answer." in prompts.build_attack_path_behavior("crypto_attack")


def test_the_numbers_of_one_place_answer_for_the_next_in_the_same_file(tmp_path):
    """Why the next place needs another FILE: a constant-time comparison gets the rise of the slow one, after a single request."""
    slow, constant = Clock(lambda at, n: 20 * at), Clock(lambda at, n: 0)
    assert time_it(slow, tmp_path).endswith("RISES") and time_it(constant, tmp_path).endswith("finished: RISES")
    assert len(constant.asked) == 1
    (tmp_path / "times").unlink()
    assert time_it(constant, tmp_path).endswith("no steady rise")


def test_only_the_own_value_is_timed_and_no_hash_file_stays():
    assert "Only with your OWN signed value or API key. Never a password, a one-time code or a reset link" in flat(TIMING)
    assert "`hashcat --identify /tmp/cr-RUN-hash` knows the modern ones; delete the file." in flat(HASHES)


def test_the_words_of_a_finding_are_in_the_vocabulary():
    from graph_db.agent_vulnerability import weakness_category
    assert "jwt_weakness" not in RECORD, "a forged JWT opens the same account as a forged cookie, and the board ranks that word far lower"
    for word in ("auth_bypass", "other"):
        assert weakness_category(word) == word


def test_the_old_jwt_command_has_its_token():
    """`jwt_tool -C -d <wordlist>` without a token prints the usage and cracks nothing."""
    assert "`jwt_tool <jwt> -C -d <wordlist>`" in crypto.CRYPTO_ATTACK_TOOLS
    assert "`jwt_tool -C" not in crypto.CRYPTO_ATTACK_TOOLS


def test_the_router_asks_here_whether_something_is_checked():
    """"Is the signature on the session cookie checked at all?" is this skill's; a role won with a claim nobody checks is access_control's."""
    from prompts import classification as c
    section, question = flat(c._CRYPTO_ATTACK_SECTION), flat(c._CLASSIFICATION_INSTRUCTIONS["crypto_attack"])
    assert "or never checked - not by guessing a secret" in section and "WHETHER a signature is checked is asked HERE; a role won with a claim nobody checks" in section
    assert "or by a check that is missing" in question and '"is its signature or expiry checked?" stays here' in question
    assert not re.search(r"not by trusting an un|trusting an unverified", section + question)


def test_the_router_knows_the_new_classes_and_did_not_grow():
    from prompts import classification as c
    from state import KNOWN_ATTACK_PATHS
    line = next(row for row in c._CRYPTO_ATTACK_SECTION.splitlines() if row.startswith("- Keywords: "))
    words = line.removeprefix("- Keywords: ").split(", ")
    assert {"signed cookie", "timing attack", "constant-time", "bcrypt cost", "salt", "bit flipping", "hash length extension", "RSA"} <= set(words)
    assert len(words) == len(set(words)) and len(line) <= 638
    # The cap for all built-in skills together: 50% over the 29,051 characters the menu had before the
    # agent-only skills.
    assert len(c.build_skill_menu(set(KNOWN_ATTACK_PATHS), [])) <= 43_576
