"""messages.py: known error texts, found fast on hostile pages, and a missing list survived."""

import json
import random
import time

import pytest

from recon.injection_points.core import messages
from recon.injection_points.core.messages import DEFAULT_PATH, MessageList, name

LIST = MessageList()
MAX_SECONDS = 0.3
SIZE = 256 * 1024


def named(body):
    return name(LIST.find(body))


class TestRecognition:
    @pytest.mark.parametrize("body,expected", [
        ("<pre>org.postgresql.util.PSQLException: ERROR</pre>", ("sql", "postgresql")),
        ("ERROR: syntax error at or near \"acme\" LINE 1", ("sql", "postgresql")),
        ("unterminated quoted string at or near \"'acme\"", ("sql", "postgresql")),
        ("unterminated quoted identifier at or near", ("sql", "postgresql")),
        ("trailing junk after numeric literal at or near \"5a\"", ("sql", "postgresql")),
        ("zero-length delimited identifier at or near", ("sql", "postgresql")),
        ("You have an error in your SQL syntax; check the manual that corresponds to your "
         "MySQL server version for the right syntax to use near", ("sql", "mysql")),
        ("sqlite3.OperationalError: unrecognized token: \"'\"", ("sql", "sqlite")),
        ("near \"'\": syntax error", ("sql", "sqlite")),
        ("unrecognized token: \"'acme\"", ("sql", "sqlite")),
        ("Incorrect syntax near 'acme'.", ("sql", "mssql")),
        ("jinja2.exceptions.TemplateSyntaxError: unexpected '%'", ("template", "jinja2")),
        ("Template render error: (unknown path) unexpected token: }}", ("template", "nunjucks")),
        ("ORA-01756: quoted string not properly terminated", ("sql", "oracle")),
    ])
    def test_a_message_names_its_family_and_engine(self, body, expected):
        assert named(body) == expected

    def test_an_escaped_message_is_read_as_a_person_would(self):
        assert named("syntax error at or near &quot;&#39;&quot;")[0] == "sql"

    def test_xpath_and_ldap(self):
        assert named("lxml.etree.XPathEvalError javax.xml.xpath.XPathExpressionException")[0] == "xpath"
        assert named("ldap_invalid_dn_syntax")[0] == "ldap"

    def test_sql_wins_over_the_other_families(self):
        body = "ldap_invalid_dn_syntax ... org.postgresql.util.PSQLException"
        assert named(body)[0] == "sql"

    def test_engines_that_disagree_name_none(self):
        body = "org.postgresql.util.PSQLException and ORA-01756: quoted string not properly terminated"
        assert named(body) == ("sql", "")

    @pytest.mark.parametrize("body", [
        "", "<h1>Internal Server Error</h1>", "Invalid syntax", "This value cannot be null.",
        "Your search for warning returned no results. SQL courses, Oracle courses, MySQL books.",
        "An unknown error occurred. The server is busy. Already exists! Not a valid value.",
        "SyntaxError: Unexpected token: ' in JSON at position 3", "Unrecognized token 'abc': was expecting",
        "Filter by size. Search filter: red shoes. Access denied. Invalid credentials.",
    ])
    def test_ordinary_pages_carry_no_message(self, body):
        assert LIST.find(body) == frozenset()


class TestTheList:
    def test_every_entry_is_whole(self):
        document = json.loads(DEFAULT_PATH.read_text())
        assert document["literals"] and document["patterns"] and document["sources"]
        for row in document["literals"]:
            assert row["text"] == row["text"].lower() and row["family"] in messages.FAMILIES
        for row in document["patterns"]:
            assert len(row["key"]) >= 4 and row["family"] in messages.FAMILIES
        assert all(row["reason"] for row in document["rejected"])

    def test_no_short_ldap_literal(self):
        document = json.loads(DEFAULT_PATH.read_text())
        assert min(len(r["text"]) for r in document["literals"] if r["family"] == "ldap") >= 14


@pytest.mark.parametrize("damage", ["missing", "empty", "cut", "not a list", "bad expression", "no entries"])
def test_a_damaged_list_recognises_nothing_and_raises_nothing(tmp_path, damage):
    path = tmp_path / "messages.json"
    text = DEFAULT_PATH.read_text()
    good = {"text": "x" * 20, "family": "sql"}
    content = {
        "empty": "", "cut": text[:len(text) // 2], "not a list": "[]",
        "bad expression": json.dumps({"literals": [good], "patterns": [
            {"regex": "(", "key": "abcd", "window": 10, "family": "sql"}]}),
        "no entries": json.dumps({"literals": [], "patterns": []}),
    }
    if damage != "missing":
        path.write_text(content[damage])
    broken = MessageList(path)
    assert not broken.loaded
    assert broken.find("org.postgresql.util.PSQLException") == frozenset()


class TestSpeed:
    """EN10: one by one over the whole reply the same list needs about 10 seconds."""

    def bodies(self):
        rng = random.Random(1)
        words = ["shoes", "red", "SQL", "error", "ORA", "Warning", "the", "syntax", "ldap"]
        yield "random text", " ".join(rng.choice(words) for _ in range(60000))
        for word in ("Warning", "SQL", "ORA-", "Warning: ", "SQL error ", "ORA-0", "mysql_", "Exception "):
            yield word, word * (SIZE // len(word))
        yield "one line", "".join(rng.choice("abcdefghij") for _ in range(SIZE))
        # Every key of the list, over and over.
        keys = [r["key"] for r in json.loads(DEFAULT_PATH.read_text())["patterns"]]
        yield "every key", " ".join(rng.choice(keys) for _ in range(SIZE // 6))

    def test_a_hostile_page_costs_little(self):
        slow = {}
        for label, body in self.bodies():
            fresh = MessageList()
            best = min(self.timed(fresh, body[:SIZE] + str(i)) for i in range(2))
            if best > MAX_SECONDS:
                slow[label] = round(best, 3)
        assert slow == {}

    @staticmethod
    def timed(lst, body):
        # CPU time: beside the rest of the gate the wall clock measures the other tests.
        started = time.thread_time()
        lst.find(body)
        return time.thread_time() - started

    def test_a_page_seen_before_is_not_read_again(self, monkeypatch):
        lst, reads = MessageList(), []
        original = lst._read
        monkeypatch.setattr(lst, "_read", lambda text: reads.append(1) or original(text))
        assert lst.find("abc") == lst.find("abc")
        assert len(reads) == 1
