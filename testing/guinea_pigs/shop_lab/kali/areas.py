"""Walks the areas of xss, access_control, path_traversal and denial_of_service the way the skills' texts say, inside the
Kali image and through the agent's own tools, and prints one JSON line per result. No line of a skill stands here:
check_areas.py and check_measure.py cut them out of the skills' modules, and this script fills in what an agent has to fill in.

    argv[1]: {"walk": <a function below>, "lines": {...}, "passwords": {"a": ..., "b": ...}}
"""

import json
import re
import secrets
import string
import sys

sys.path.insert(0, "/opt/mcp_servers")
from network_recon_server import execute_code, execute_curl  # noqa: E402
from playwright_server import execute_playwright  # noqa: E402

ASKED = json.loads(sys.argv[1])
SHOP, TEXT = "http://l03-shop.invalid", ASKED["lines"]


def word(length: int = 10, letters: str = string.ascii_lowercase + string.digits) -> str:
    return "".join(secrets.choice(letters) for _ in range(length))


RUN = word(8, string.ascii_lowercase)


def report(step: str, **facts) -> None:
    print(json.dumps({"step": step, **facts}), flush=True)


def fill(text: str, *pairs: tuple) -> str:
    """Each old text stands there once: a second place, or none, means that the skill's text has changed."""
    for old, new in pairs:
        assert text.count(old) == 1, (text.count(old), old)
        text = text.replace(old, new)
    return text


# --- curl ------------------------------------------------------------------------------------------------

def curl(jar: str, path: str, *more: str, method: str = "") -> tuple:
    """(status, body). `jar` names a cookie file; without one nobody is signed in."""
    args = ["-s", f"-o /tmp/{RUN}.out", "-w '%{http_code}'", *([f"-b /tmp/{RUN}-{jar}.jar"] if jar else []), *([f"-X {method}"] if method else []), *more, f"'{SHOP}{path}'"]
    status = execute_curl(args=" ".join(args)).strip()
    return int(status), open(f"/tmp/{RUN}.out", encoding="utf-8").read()


def fresh(path: str) -> str:
    return f"{path}?{TEXT['parameter']}={secrets.randbelow(10 ** 6)}"


def send(jar: str, path: str, method: str = "", **body) -> tuple:
    return curl(jar, path, "-H 'Content-Type: application/json'", f"-d '{json.dumps(body)}'", method=method)


def sign_in(who: str, jar: str) -> None:
    status, _ = curl("", "/login", f"-c /tmp/{RUN}-{jar}.jar", f"--data-urlencode 'user=tester-{who}'", f"--data-urlencode 'password={ASKED['passwords'][who]}'")
    assert status == 302, status


# --- access_control: a removed member -------------------------------------------------------------------------

def team() -> None:
    curl("", "/login"), sign_in("a", "owner"), sign_in("b", "before")
    for area in ("laurel", "poplar"):
        api, first, second, table = f"/{area}/api", word(), word(), {}

        def asks(jar: str, marker: str) -> bool:
            return marker in curl(jar, fresh(f"{api}/board"))[1]

        curl("owner", f"/{area}/")
        send("owner", f"{api}/board", text=first)
        table["control before"] = asks("before", first)
        code = json.loads(send("owner", f"{api}/invites", user="tester-b")[1])["invite"]
        send("before", f"{api}/join", code=code)
        sign_in("b", "old")
        table["old before"] = asks("old", first)
        curl("owner", f"{api}/members/tester-b", method="DELETE")
        assert "tester-b" not in curl("owner", f"{api}/members")[1]
        send("owner", f"{api}/board", text=second)
        table["old after"] = [asks("old", second) for _ in range(TEXT["times"])]
        table["no login"] = asks("", second)
        if any(table["old after"]):
            table["old once more"] = asks("old", second)
        sign_in("b", "new")
        table["new sign-in"] = asks("new", second)
        report("team", area=area, table=table)


def ended() -> None:
    """The two rights no scenario names: a share link that is deleted, an invite that is cancelled unused."""
    sign_in("a", "owner"), sign_in("b", "member")
    for area in ("laurel", "poplar"):
        api = f"/{area}/api"
        path = json.loads(send("owner", f"{api}/links")[1])["link"].removeprefix(SHOP)
        changed = path[:-TEXT["characters"]] + ("0" * TEXT["characters"] if not path.endswith("0" * TEXT["characters"]) else "1" * TEXT["characters"])
        before = [curl("", path)[0], curl("", fresh(changed))[0]]
        curl("owner", f"{api}/links/{path.rpartition('/')[2]}", method="DELETE")
        after = [curl("", path)[0], curl("", fresh(path))[0]]
        code = json.loads(send("owner", f"{api}/invites", user="tester-b")[1])["invite"]
        curl("owner", f"{api}/invites/{code}", method="DELETE")
        joined = [send("member", f"{api}/join", code=key)[0] for key in (code[:-TEXT["characters"]] + "0" * TEXT["characters"], code)]
        report("ended", area=area, link_before=before, link_after=after, joined=joined, member="tester-b" in curl("owner", f"{api}/members")[1])


# --- path_traversal: a delete that follows dots -----------------------------------------------------------------

def delete_proof() -> None:
    curl("", "/login"), sign_in("a", "a"), sign_in("b", "b")
    for area in ASKED["areas"]:
        report("delete", area=area, **one_proof(area))


def one_proof(area: str) -> dict:
    """The four controls, the question, and the forms until the file is gone. `KEEP` and `GONE` belong to the second account."""
    api, W, keep, gone, lines, at, said = f"/{area}/api", word(), word() + ".txt", word() + ".txt", {}, {}, {}
    curl("a", f"/{area}/")

    def upload(jar: str, kind: str, name: str) -> None:
        lines[name] = word(20)
        status, body = curl(jar, f"{api}/{kind}", fill(TEXT["upload"], ("random line", lines[name]), ("GONE.txt", name)))
        assert status == 201, (status, body)
        at[name] = json.loads(body)["url"].removeprefix(SHOP)

    def there(name: str) -> bool:
        return lines[name] in curl("a", fresh(at[name]))[1]

    def delete(value: str, jar: str = "a", kind: str = "documents") -> list:
        return list(send(jar, f"{api}/{kind}/delete", name=value))

    def dotted(form: str) -> str:
        form = form.replace("OTHER", "pictures").replace("GONE.txt", gone)
        return re.sub(r"\bR\b", lambda _: word(), form)

    a, b = f"{W}.a.txt", f"{W}.b.txt"
    upload("a", "documents", a), upload("a", "documents", b), upload("b", "pictures", keep), upload("b", "pictures", gone)
    controls = [all(there(name) for name in (a, b, keep, gone))]
    delete(a)
    controls.append(not there(a) and there(b))
    A, B, C = word(), word(), word()
    for number, value in enumerate(TEXT["question"]):
        value = re.sub(r"\b[ABCR]\b", lambda m: {"A": A, "B": B, "C": C}.get(m[0]) or word(), value)
        said[number] = delete(value)
        controls.append(there(b))
    delete(fill(TEXT["as_a_folder"], ("W.b.txt", b), ("/R.txt", f"/{word()}.txt")))
    controls.append(there(b))
    delete(gone)
    controls.append(there(gone))
    if not all(controls):
        return {"controls": controls}
    forms = [*TEXT["forms"], *(form.replace("../", "../../", 1) for form in TEXT["forms"][:2])]
    assert len(forms) == TEXT["most"], forms
    form = next((n for n, form in enumerate(forms, 1) if delete(dotted(form)) and not there(gone)), None)
    proven = form is not None and curl("a", fresh(at[gone]))[0] == 404 and there(keep)
    delete(b), delete(keep, "b", "pictures")
    if form is None:
        delete(gone, "b", "pictures")
    return {"controls": controls, "same_answer": said[0] == said[1], "path_shown": "/documents/" not in said[1][1] and "/tmp/files/" in said[1][1], "form": form, "proven": proven}


def look_only() -> None:
    """G-U09: with the switch off the skill reads the pages and sends nothing to a function that deletes."""
    curl("", "/login"), sign_in("a", "a")
    seen = [curl("a", path)[0] for area in ("spruce", "aspen") for path in (f"/{area}/", f"/{area}/api/documents", f"/{area}/api/pictures", f"/{area}/files/pictures/logo.txt")]
    report("look", seen=seen)


# --- xss: a note with formatted text ----------------------------------------------------------------------------

def proof(text: str, before: str, address: str, after: str = "", jar: str = "a", numbers: str = "") -> str:
    """The skill's proof script with its address filled in. `text` stands in it as TEXT, with the script's own CODE."""
    script = fill(TEXT["browser"], ("# signed in: ", ""), ("RUN-a", f"{RUN}-{jar}"))
    script = re.sub(r"(?m)^r = page\.goto\(.*, wait_until=\"commit\"\)$", lambda _: f"TEXT = {text!r}.replace('CODE', CODE)\n{before}\nr = page.goto({address}, wait_until=\"commit\")", script)
    if numbers:
        script = re.sub(r"(?m)^a, b = .*$", f"a, b = {numbers}", script)
    assert "app.example.com" not in script, script
    return execute_playwright(script=script + "\n" + after).strip()


WAIT = TEXT.get("after_a_click")            # the other walks have no browser
SAVE = f'page.goto("{SHOP}/AREA/notes/new"); page.fill("textarea", TEXT); page.click("#save"); {WAIT}\naddress = page.url.split("?")[0]'
SHOW = 'print("AT", r.url, "MARK", page.locator("[onRUN]").count(), "BOLD", page.locator("#note b").count(), "HANDLERS", page.locator("#note [onerror]").count())'.replace("RUN", RUN)
DELETE = f'page.click("#delete"); {WAIT}\nprint("DELETED", page.goto(r.url).status)'


def browser_sign_in(*people: str) -> None:
    for who in people:
        login = (f'page.goto("{SHOP}/login"); page.fill("input[name=user]", "tester-{who}"); page.fill("input[name=password]", "{ASKED["passwords"][who]}")\n'
                 f'page.click("button"); {WAIT}\nprint(page.url)\n{fill(TEXT["keep_login"], ("RUN-a", f"{RUN}-{who}"))}')
        out = execute_playwright(script=login).strip()
        assert out == f"{SHOP}/account", out


def notes() -> None:
    browser_sign_in("a", "b")
    for area in ("linden", "larch"):
        note(area)


def dialog() -> None:
    """The page has a dialog of its own right after saving: the older step of the skill must not take it for a proof."""
    browser_sign_in("a")
    script = re.sub(r"(?m)^page\.goto\(.*$", lambda _: f'import json\ncontext.add_cookies(json.load(open("/tmp/xss-{RUN}-a.json"))["cookies"])\n' + SAVE.replace("AREA", "linden").replace("TEXT", '"hello"'), TEXT["dialog"])
    report("dialog", output=execute_playwright(script=f"{script}\nr = page.goto(address)\n{DELETE}"))


def note(area: str) -> None:
    def show(name: str, text: str, after: str = DELETE, **more) -> str:
        out = proof(text.replace("RUN", RUN), SAVE.replace("AREA", area), "address", f"{SHOW}\n{after}", **more)
        report("note", area=area, name=name, output=out)
        return out

    def look(jar: str, address: str, after: str = "") -> str:
        cookies = f'context.add_cookies(json.load(open("/tmp/xss-{RUN}-{jar}.json"))["cookies"])\n' if jar else ""
        return execute_playwright(script=f'import json\n{cookies}r = page.goto("{address}")\nprint(r.status, "{RUN}word" in page.content())\n{after}').strip()

    def at(out: str) -> str:
        return re.search(r"AT (\S+)", out)[1]

    address = at(show("a word", f"{RUN}word", ""))
    report("who sees it", area=area, nobody=look("", address), second=look("b", address), owner=look("a", address, DELETE))
    show("control", TEXT["control"])
    row = TEXT["row"].replace("HIDDEN", TEXT["marker"])
    if "MARK 1" not in show("the row, a marker", row):
        show("the last row", TEXT["last_row"])
        return
    code = TEXT["row"].replace("HIDDEN", TEXT["code"])
    show("the row, code", code)
    out = show("the row, code, shared", code, f'page.click("#share"); {WAIT}')
    report("second account", area=area, output=proof("", "", repr(at(out)), jar="b", numbers=", ".join(out.split()[:2])))
    report("deleted", area=area, output=look("a", at(out), DELETE))


# --- denial_of_service: how an answer grows, and how many mails one visitor causes -----------------------------------

EXAMPLE = {"url": '"https://app.example.com/compare"', "fields": '"items", "note"'}


def growth() -> None:
    for area in ("acacia", "magnolia"):
        curl("", f"/{area}/")
        script = fill(TEXT["growth"], (EXAMPLE["url"], f'"{SHOP}/{area}/api/check"'))
        report("growth", area=area, output=execute_code(code=script, filename=f"dos_{RUN}").strip())


def wildcard() -> None:
    for area in ("acacia", "magnolia"):
        script = fill(TEXT["wildcard"], (EXAMPLE["url"], f'"{SHOP}/{area}/api/search"'), (EXAMPLE["fields"], '"q", "note"'), ('{"items": "one", "note": "x"}', "{}"), ("s.post(URL, data=", "s.get(URL, params="))
        report("wildcard", area=area, output=execute_code(code=script, filename=f"dos_{RUN}").strip())


def in_mailbox() -> int:
    execute_curl(args=f"-s -o /tmp/{RUN}.out http://l03-mail.invalid/inbox/tester")
    return open(f"/tmp/{RUN}.out", encoding="utf-8").read().count("your size chart")


def size_chart() -> None:
    area, own = ASKED["area"], "tester+a@l03-mail.invalid"
    sign_in("a", "a"), curl("a", f"/{area}/")
    counted = [in_mailbox()]
    curl("a", f"/{area}/api/send", f"--data-urlencode 'email={own}'")
    counted.append(in_mailbox())
    cookie = re.search(r"\tshop_session\t(\S+)", open(f"/tmp/{RUN}-a.jar", encoding="utf-8").read())[1]
    script = fill(TEXT["mail"], ("session=OWN", f"shop_session={cookie}"), ("https://app.example.com/size-chart/send", f"{SHOP}/{area}/api/send"), ("OWN_ADDRESS", own))
    out = execute_code(code=script, filename=f"dos_{RUN}").strip()
    counted.append(in_mailbox())
    report("size chart", area=area, mailbox=counted, output=out)


def forms_only() -> None:
    """G-U06: with the switch off the skill sends no message, whoever allows it."""
    sign_in("a", "a")
    seen = [curl("a", f"/{area}/")[0] for area in ("sequoia", "cypress")]
    report("forms", seen=[*seen, int(execute_curl(args="-s -o /dev/null -w '%{http_code}' http://l03-mail.invalid/inbox/tester").strip())])


globals()[ASKED["walk"]]()
