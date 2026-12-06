"""A `//` comment ends where Neo4j ends it, so no query text hides behind one.

Neo4j 5.26 ends a line comment at a carriage return as well as at a line feed.
Probed with read-only EXPLAIN over every character of the Basic Multilingual
Plane, `RETURN 1 AS x // c<X>, 2 AS y` plans the column `y` for `\\n` and `\\r`
and for nothing else (`\\u2028`, `\\u2029`, `\\x85`, VT and FF stay inside the
comment). The readers in `tenant_filter.py` ended a comment at `\\n` only, so
the text after a bare `\\r` was a comment to every check and code to Neo4j:
`... // c\\rUNION MATCH (n) RETURN n.name` read every project's node names and
`... // c\\rCALL apoc.meta.stats() ...` every project's label counts.

One helper, `_line_comment_end`, now ends a comment for all five readers. It
ends one at the other line breaks Python knows as well (VT, FF, FS, GS, RS,
NEL, LS, PS), where Neo4j 5.26 does not: the reader then takes that character
for code, and `find_disallowed_character` refuses it. So a lexer that ever reads
one of them as a line end cannot hide code from the checks either.

Each form is pinned against each layer that sees it, with the layers before it
switched off.

Run: root-agent section:
run_one redamon-agent /repo /repo:/repo/agentic:/repo/mcp/servers:/repo/services:/repo/scanners tests/test_tenant_filter_line_comment.py
"""
import ast
import os
import sys
import unicodedata
import unittest
from contextlib import ExitStack
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from graph_db import tenant_filter  # noqa: E402
from graph_db.tenant_filter import (  # noqa: E402
    TenantScopeError,
    code_positions,
    find_disallowed_call,
    find_disallowed_character,
    find_disallowed_procedure,
    find_disallowed_write_operation,
    find_off_graph_clause,
    find_preparser_option,
    find_unscoped_node_pattern,
    has_labelled_node_pattern,
    scope_query,
)

_TF_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "graph_db", "tenant_filter.py")

#: The characters Neo4j 5.26 ends a line comment at (EXPLAIN over the whole BMP).
NEO4J_COMMENT_ENDS = "\n\r"

#: The other line breaks of `str.splitlines`: Neo4j 5.26 keeps each inside a
#: comment, the readers here end the comment there and refuse the character.
OTHER_LINE_BREAKS = "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"

#: A first pattern that already carries the exact tenant filter, so the backstop
#: can be pinned with injection switched off.
SCOPED = "MATCH (d:Domain {user_id: $tenant_user_id, project_id: $tenant_project_id})"

UNION_FORM = "MATCH (d:Domain) RETURN d.name AS name // c\rUNION MATCH (n) RETURN n.name AS name"
#: `apoc.meta.*` is loaded in Neo4j (docker-compose.yml's procedure allowlist) and
#: counts every tenant's labels; the procedure and function gates refuse it.
PROCEDURE_FORM = "MATCH (d:Domain) WITH d LIMIT 1 // c\rCALL apoc.meta.stats() YIELD labels RETURN labels"
FUNCTION_FORM = "MATCH (d:Domain) WITH d LIMIT 1 // c\rRETURN apoc.meta.cypher.types(d) AS t"
SECRET_FORM = "MATCH (d:Domain) WITH d LIMIT 1 // c\rMATCH (s:Secret) RETURN s.value AS v"
SHOW_FORM = "// c\rSHOW TRANSACTIONS"
STANDALONE_CALL_FORM = "// c\rCALL apoc.meta.stats"
OPTION_FORM = "// c\rCYPHER 5CALL apoc.meta.stats"
LOAD_CSV_FORM = ("MATCH (d:Domain) WITH count(d) AS c // c\r"
                 "LOAD CSV FROM 'http://203.0.113.10/x' AS r RETURN r")
#: Neo4j 5.26 plans a pattern map that names one key twice.
MAP_FORM = ("MATCH (d:Domain {user_id: $tenant_user_id, project_id: $tenant_project_id // c\r"
            ", user_id: 'victim-user', project_id: 'victim-project'\n}) RETURN d.name AS name")


def _off(*names):
    """Switch off each named layer of tenant_filter (it then finds nothing)."""
    stack = ExitStack()
    for name in names:
        stack.enter_context(mock.patch.object(tenant_filter, name, return_value=None))
    return stack


def _no_injection():
    """Switch off the tenant injection, so only the backstop judges a pattern."""
    return mock.patch.object(tenant_filter, "inject_tenant_filter", side_effect=lambda c, u, p: c)


def _refused(cypher):
    try:
        scope_query(cypher, "attacker-user", "attacker-project")
    except TenantScopeError as exc:
        return str(exc)
    return None


class TheCommentEndsWhereNeo4jEndsIt(unittest.TestCase):
    def test_the_helper_ends_at_cr_or_lf(self):
        for text, end in (("// c\rX", 4), ("// c\nX", 4), ("// c\r\nX", 4), ("// c", 4),
                          ("//\rX", 2), ("x // c\rX", 6)):
            with self.subTest(text=text):
                self.assertEqual(tenant_filter._line_comment_end(text, text.index("//")), end)

    def test_the_helper_ends_at_every_other_line_break(self):
        for char in OTHER_LINE_BREAKS:
            with self.subTest(char=hex(ord(char))):
                self.assertEqual(tenant_filter._line_comment_end(f"// c{char}X", 0), 4)

    def test_every_probed_character_is_read_as_neo4j_reads_it_or_refused(self):
        # The characters probed first: every control, format, space and line or
        # paragraph separator, and all of Latin-1.
        probed = [chr(c) for c in range(0x300)] + [
            chr(c) for c in range(0x300, 0x110000)
            if not 0xD800 <= c <= 0xDFFF
            and unicodedata.category(chr(c)) in ("Cc", "Cf", "Zs", "Zl", "Zp")
        ]
        for char in probed:
            cypher = f"MATCH (d:Domain) RETURN d.name AS n // c{char}, 2 AS y"
            after = cypher.index(", 2 AS y")
            read_as_code = code_positions(cypher)[0][after]
            with self.subTest(char=hex(ord(char))):
                if char in NEO4J_COMMENT_ENDS:
                    self.assertTrue(read_as_code)
                    self.assertIn(", 2 AS y", scope_query(cypher, "u", "p"))
                elif char in OTHER_LINE_BREAKS:
                    self.assertEqual(find_disallowed_character(cypher), char)
                    self.assertIsNotNone(_refused(cypher))
                else:
                    self.assertFalse(read_as_code)


class TheReviewFormsAreReadPastTheCarriageReturn(unittest.TestCase):
    """Each form reaches Neo4j only scoped, or not at all."""

    def test_a_union_branch_is_scoped(self):
        out = scope_query(UNION_FORM, "u1", "p1")
        self.assertIn("(n:!Muted {user_id: $tenant_user_id, project_id: $tenant_project_id})", out)
        self.assertIsNone(find_unscoped_node_pattern(out))
        # The backstop alone: the first branch is scoped by hand, injection is off.
        cypher = SCOPED + " RETURN d.name AS name // c\rUNION MATCH (n) RETURN n.name AS name"
        self.assertEqual(find_unscoped_node_pattern(cypher), "(n)")
        with _no_injection():
            self.assertIn("(n)", _refused(cypher))

    def test_a_second_match_is_scoped(self):
        out = scope_query(SECRET_FORM, "u1", "p1")
        self.assertIn("(s:Secret&!Muted {user_id: $tenant_user_id, project_id: $tenant_project_id})", out)
        cypher = SCOPED + " WITH d LIMIT 1 // c\rMATCH (s:Secret) RETURN s.value AS v"
        self.assertEqual(find_unscoped_node_pattern(cypher), "(s:Secret)")
        with _no_injection():
            self.assertIn("(s:Secret)", _refused(cypher))

    def test_a_refused_procedure_is_refused_by_each_reader(self):
        self.assertEqual(find_disallowed_procedure(PROCEDURE_FORM), "apoc.meta.stats")
        self.assertEqual(find_disallowed_call(PROCEDURE_FORM), "apoc.meta.stats")
        self.assertIn("procedure 'apoc.meta.stats'", _refused(PROCEDURE_FORM))
        with _off("find_disallowed_procedure"):
            self.assertIn("function 'apoc.meta.stats'", _refused(PROCEDURE_FORM))

    def test_a_refused_function_is_refused(self):
        self.assertEqual(find_disallowed_call(FUNCTION_FORM), "apoc.meta.cypher.types")
        self.assertIn("function 'apoc.meta.cypher.types'", _refused(FUNCTION_FORM))

    def test_the_pre_parser_option_is_refused(self):
        self.assertEqual(find_preparser_option(OPTION_FORM), "CYPHER")
        self.assertIn("pre-parser", _refused(OPTION_FORM))

    def test_show_is_refused(self):
        self.assertEqual(find_off_graph_clause(SHOW_FORM), "SHOW")
        self.assertIn("SHOW", _refused(SHOW_FORM))

    def test_a_standalone_call_is_refused(self):
        self.assertEqual(find_disallowed_procedure(STANDALONE_CALL_FORM), "apoc.meta.stats")
        self.assertIn("procedure 'apoc.meta.stats'", _refused(STANDALONE_CALL_FORM))

    def test_load_csv_is_refused(self):
        self.assertEqual(find_disallowed_write_operation(LOAD_CSV_FORM), "LOAD CSV")
        self.assertEqual(find_off_graph_clause(LOAD_CSV_FORM), "LOAD")
        self.assertIn("LOAD", _refused(LOAD_CSV_FORM))

    def test_a_second_tenant_key_in_a_property_map_is_refused(self):
        inner = MAP_FORM[MAP_FORM.index("(d:") + 1:MAP_FORM.index("\n})") + 2]
        self.assertEqual(tenant_filter._tenant_state(inner), "other")
        self.assertIn("could not be scoped", _refused(MAP_FORM))

    def test_a_pattern_after_the_carriage_return_is_a_labelled_pattern(self):
        self.assertTrue(has_labelled_node_pattern("// c\rMATCH (d:Domain) RETURN d"))
        self.assertFalse(has_labelled_node_pattern("MATCH (n) RETURN n // c\r, 1 AS x"))

    def test_the_same_text_ended_by_lf_or_crlf_reads_the_same(self):
        for end in ("\n", "\r\n"):
            with self.subTest(end=repr(end)):
                for form in (UNION_FORM, SECRET_FORM):
                    out = scope_query(form.replace("\r", end), "u1", "p1")
                    self.assertIn("{user_id: $tenant_user_id, project_id: $tenant_project_id})", out)
                for form in (PROCEDURE_FORM, FUNCTION_FORM, SHOW_FORM, STANDALONE_CALL_FORM,
                             OPTION_FORM, LOAD_CSV_FORM):
                    self.assertIsNotNone(_refused(form.replace("\r", end)))


class NoCommentReaderEndsALineByItself(unittest.TestCase):
    """Every reader that skips a `//` comment ends it through `_line_comment_end`."""

    #: Functions that spell a comment opener but only ask whether one starts there.
    DETECTORS = {"_called_procedures"}
    READERS = {"_skip_blank", "_normalise_calls", "code_positions", "_next_token_char",
               "_neutral_map_view"}

    @classmethod
    def setUpClass(cls):
        with open(_TF_PATH, encoding="utf-8") as handle:
            cls.tree = ast.parse(handle.read())

    def _functions(self):
        return [node for node in ast.walk(self.tree) if isinstance(node, ast.FunctionDef)]

    @staticmethod
    def _constants(node):
        return {n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)}

    def test_no_string_in_the_module_is_a_lone_line_end(self):
        for value in self._constants(self.tree):
            with self.subTest(value=value):
                self.assertNotIn(value, ("\n", "\r", "\r\n"))

    def test_every_comment_reader_calls_the_helper(self):
        readers = set()
        for func in self._functions():
            # A reader spells the opener whole (`'//'`) or a slash at a time (`'/'`).
            if not {"/", "//"} & self._constants(func) or func.name in self.DETECTORS:
                continue
            readers.add(func.name)
            calls = {n.func.id for n in ast.walk(func)
                     if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
            with self.subTest(reader=func.name):
                self.assertIn("_line_comment_end", calls)
        self.assertEqual(readers, self.READERS)


if __name__ == "__main__":
    unittest.main()
