"""Caller Cypher never carries Neo4j's CYPHER pre-parser option.

Neo4j reads `CYPHER 5`, `CYPHER runtime=...` and the like at the head of a
query, before or after EXPLAIN / PROFILE, in any case and after comments. Its
pre-parser ends the version number at the first letter, so `CYPHER 5CALL
apoc.meta.stats` runs `CALL apoc.meta.stats`, and `CYPHER 5LOAD CSV ...` fetches
a URL from inside the database container (Neo4j 5.26 plans both READ_ONLY).
Python's `\\b` sees no word boundary between `5` and `C`, so a keyword reader
built on it does not see that CALL, LOAD or SHOW. Neo4j's main grammar refuses a
word written against a number (`RETURN 1AS x`, `LIMIT 1CALL ...`): only the
pre-parser runs one.

Two layers, each pinned alone:
  1. the option is refused outright, first in `scope_query`;
  2. every keyword reader counts a keyword written right after a number.

The option is refused in `scope_query`, not in the write gate: each function
that calls `find_disallowed_write_operation` also calls `scope_query`, which a
static test below checks.

Run: root-agent section:
run_one redamon-agent /repo /repo:/repo/agentic:/repo/mcp/servers:/repo/services:/repo/scanners tests/test_tenant_filter_preparser.py
"""
import ast
import os
import sys
import unittest
from contextlib import ExitStack
from unittest import mock

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _REPO)

from graph_db import tenant_filter  # noqa: E402
from graph_db.tenant_filter import (  # noqa: E402
    TenantScopeError,
    find_disallowed_procedure,
    find_disallowed_write_operation,
    find_off_graph_clause,
    find_preparser_option,
    scope_query,
)

#: Each planned by Neo4j 5.26 (EXPLAIN) as a statement that runs what follows the `5`.
GLUED_TO_THE_VERSION = [
    "CYPHER 5CALL db.labels",
    "CYPHER 5CALL `db`.`labels`",
    "CYPHER 5CALL apoc.meta.stats",
    "CYPHER 5CALL dbms.listConfig",
    "EXPLAIN CYPHER 5CALL db.labels",
    "/* c */ cypher 5CALL `apoc`.`meta`.`stats`",
    "CYPHER 5LOAD CSV FROM 'http://203.0.113.10/x' AS r MATCH (d:Domain) RETURN r",
    "CYPHER 5SHOW TRANSACTIONS",
    "CYPHER 5TERMINATE TRANSACTIONS 'neo4j-transaction-1'",
    "CYPHER 5CYPHER 5CALL db.labels",
    "CYPHER 5runtime=slotted CALL db.labels",
    "CYPHER 5MATCH (d:Domain) RETURN d",
]

#: The option with nothing glued to it: refused too, since no graph read needs one
#: and each selects a parser or planner the readers here do not model.
SPACED_OPTIONS = [
    "CYPHER 5 MATCH (d:Domain) RETURN d",
    "CYPHER runtime=slotted MATCH (d:Domain) RETURN d",
    "PROFILE CYPHER 5 MATCH (d:Domain) RETURN d",
    "CYPHER 5 EXPLAIN MATCH (d:Domain) RETURN d",
    "EXPLAIN PROFILE CYPHER 5 MATCH (d:Domain) RETURN d",
    "// c\nCyPhEr 5 MATCH (d:Domain) RETURN d",
    "EXPLAIN/**/cypher\t5\nMATCH (d:Domain) RETURN d",
    "  \n CYPHER planner=cost MATCH (d:Domain) RETURN d",
]

#: The word CYPHER anywhere but the head is a name or data, never the option.
NOT_THE_OPTION = [
    "MATCH (d:Domain) RETURN d.cypher",
    "MATCH (d:Domain) WITH d AS cypher RETURN cypher.name",
    "MATCH (d:Domain) WHERE d.note = 'CYPHER 5CALL db.labels' RETURN d",
    "// CYPHER 5\nMATCH (d:Domain) RETURN d",
    "EXPLAIN MATCH (d:Domain) RETURN d",
    "MATCH (d:Domain) RETURN d.name AS `CYPHER 5`",
]

#: A number next to a name that Neo4j reads as a number: legitimate, never refused.
NUMBERS = [
    "MATCH (p:Port) WHERE p.number = 443 RETURN p LIMIT 5",
    "MATCH (v:Vulnerability) WHERE v.cvss >= 7.5e0 AND v.cvss < 1E1 RETURN v",
    "MATCH (v:Vulnerability) WHERE v.epss > 1e-3 RETURN v",
    "MATCH (p:Port) WHERE p.number IN [0x50, 0o17, 1_000, .5] RETURN p",
    "MATCH (d:Domain) WITH d AS x5call RETURN x5call.name",
    "MATCH (i:IP) RETURN i.ipv4set, i.sha256load",
]


def _off(*names):
    """Switch off each named layer of tenant_filter (it then finds nothing)."""
    stack = ExitStack()
    for name in names:
        stack.enter_context(mock.patch.object(tenant_filter, name, return_value=None))
    return stack


class TheOptionIsRefused(unittest.TestCase):
    def _refusal(self, cypher):
        with self.assertRaises(TenantScopeError, msg=f"STILL APPROVED: {cypher!r}") as ei:
            scope_query(cypher, "attacker-user", "attacker-project")
        return str(ei.exception)

    def test_every_form_is_refused(self):
        for cypher in GLUED_TO_THE_VERSION + SPACED_OPTIONS:
            with self.subTest(cypher=cypher):
                self.assertIn("CYPHER", self._refusal(cypher))

    def test_it_is_the_first_refusal(self):
        # The option changes how Neo4j reads everything after it, so it is
        # refused before any other reader runs.
        self.assertIn("pre-parser", self._refusal("CYPHER 5CALL apoc.meta.stats"))
        self.assertIn("pre-parser", self._refusal("CYPHER 5SHOW TRANSACTIONS"))

    def test_the_reader_finds_it_at_the_head_only(self):
        for cypher in GLUED_TO_THE_VERSION + SPACED_OPTIONS:
            with self.subTest(cypher=cypher):
                self.assertEqual(find_preparser_option(cypher), "CYPHER")
        for cypher in NOT_THE_OPTION:
            with self.subTest(cypher=cypher):
                self.assertIsNone(find_preparser_option(cypher))
                scope_query(cypher, "u1", "p1")

    def test_a_number_neo4j_reads_as_a_number_is_kept(self):
        for cypher in NUMBERS:
            with self.subTest(cypher=cypher):
                self.assertIsNone(find_disallowed_write_operation(cypher))
                self.assertIn("$tenant_user_id", scope_query(cypher, "u1", "p1"))


class EachKeywordReaderCountsAKeywordAfterANumber(unittest.TestCase):
    """With the option's refusal off, the readers themselves see the keyword."""

    def test_every_form_is_still_refused_by_scope_query_or_the_write_gate(self):
        # `CALL db.labels` is on the procedure allowlist, so its glued forms are
        # refused by the option alone; every other form by a reader too.
        with _off("find_preparser_option"):
            for cypher in GLUED_TO_THE_VERSION:
                if "db.labels" in cypher or "`db`" in cypher:
                    continue
                with self.subTest(cypher=cypher):
                    try:
                        scope_query(cypher, "attacker-user", "attacker-project")
                    except TenantScopeError:
                        continue
                    # TERMINATE and the MATCH form are left to the write gate
                    # and to the scoping that follows.
                    self.assertTrue(
                        find_disallowed_write_operation(cypher)
                        or "$tenant_user_id" in scope_query(cypher, "u", "p"),
                        cypher,
                    )

    def test_the_procedure_reader(self):
        for cypher, name in (
            ("CYPHER 5CALL apoc.meta.stats", "apoc.meta.stats"),
            ("CYPHER 5CALL dbms.listConfig", "dbms.listConfig"),
            ("/* c */ cypher 5CALL `apoc`.`meta`.`stats`", "apoc.meta.stats"),
            ("CYPHER 5CYPHER 5CALL apoc.meta.data", "apoc.meta.data"),
        ):
            with self.subTest(cypher=cypher):
                self.assertEqual(find_disallowed_procedure(cypher), name)
                with _off("find_preparser_option"), self.assertRaises(TenantScopeError) as ei:
                    scope_query(cypher, "attacker-user", "attacker-project")
                self.assertIn(name, str(ei.exception))

    def test_the_off_graph_reader(self):
        self.assertEqual(find_off_graph_clause(
            "CYPHER 5LOAD CSV FROM 'http://203.0.113.10/x' AS r MATCH (d:Domain) RETURN r"), "LOAD")
        self.assertEqual(find_off_graph_clause("CYPHER 5SHOW TRANSACTIONS"), "SHOW")
        self.assertEqual(find_off_graph_clause("CYPHER 5USE system MATCH (d:Domain) RETURN d"), "USE")

    def test_the_write_reader(self):
        for cypher, found in (
            ("CYPHER 5LOAD CSV FROM 'http://203.0.113.10/x' AS r RETURN r", "LOAD CSV"),
            ("CYPHER 5TERMINATE TRANSACTIONS 'neo4j-transaction-1'", "TERMINATE"),
            ("CYPHER 5CREATE (x:Pwn)", "CREATE"),
            ("CYPHER 5DETACH DELETE x", "DETACH DELETE"),
            ("CYPHER 5CALL apoc.create.node(['X'], {})", "apoc.create"),
        ):
            with self.subTest(cypher=cypher):
                self.assertEqual(find_disallowed_write_operation(cypher), found)

    def test_the_subquery_reader(self):
        # The word before a brace decides whether it opens a pattern subquery,
        # whose bare `(n)` is then a node to scope; it drops a leading number as
        # the other readers do.
        for cypher, word in (("RETURN 5COUNT {", "COUNT"), ("WHERE 5EXISTS {", "EXISTS"),
                             ("RETURN x5 {", "X5"), ("RETURN count5 {", "COUNT5")):
            with self.subTest(cypher=cypher):
                is_code, _ = tenant_filter.code_positions(cypher)
                self.assertEqual(tenant_filter._prev_code_word(cypher, len(cypher) - 1, is_code), word)
        scoped = "(n:!Muted {user_id: $tenant_user_id, project_id: $tenant_project_id})"
        with _off("find_preparser_option"):
            for cypher in ("CYPHER 5RETURN 5COUNT { (n) } AS c",
                           "CYPHER 5MATCH (d:Domain) WHERE 5EXISTS { (n) } RETURN d"):
                with self.subTest(cypher=cypher):
                    self.assertIn(scoped, scope_query(cypher, "attacker-user", "attacker-project"))

    def test_a_keyword_inside_a_name_is_still_a_name(self):
        for cypher in NUMBERS:
            with self.subTest(cypher=cypher):
                self.assertIsNone(find_disallowed_procedure(cypher))
                self.assertIsNone(find_off_graph_clause(cypher))
                self.assertIsNone(find_disallowed_write_operation(cypher))


class EveryWriteGateCallerAlsoScopesTheQuery(unittest.TestCase):
    """The option is refused in `scope_query` alone, so each function that asks
    the write gate must also call `scope_query`. The check is that both calls
    sit in the same function body, not the order they run in."""

    WRITE_GATE = {"find_disallowed_write_operation", "_find_disallowed_write_operation",
                  "_shared_find_disallowed_write_operation"}
    SCOPE = {"scope_query", "_scope_query", "_shared_scope_query"}
    CALLERS = {"agentic/tools.py", "agentic/api.py", "agentic/cypherfix_triage/tools.py"}

    @staticmethod
    def _own_calls(func):
        """The names `func` calls in its own body, not in a function nested in it."""
        names, todo = set(), list(func.body)
        while todo:
            node = todo.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Call):
                target = node.func
                names.add(target.id if isinstance(target, ast.Name)
                          else getattr(target, "attr", None))
            todo.extend(ast.iter_child_nodes(node))
        return names

    def test_the_callers_are_the_known_ones(self):
        found = set()
        for root in ("agentic", "graph_db", "mcp", "services"):
            for folder, _dirs, files in os.walk(os.path.join(_REPO, root)):
                if f"{os.sep}tests" in folder or "node_modules" in folder:
                    continue
                for name in files:
                    path = os.path.join(folder, name)
                    if not name.endswith(".py") or name == "tenant_filter.py":
                        continue
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        if "find_disallowed_write_operation" in handle.read():
                            found.add(os.path.relpath(path, _REPO))
        self.assertEqual(found, self.CALLERS)

    def test_each_caller_calls_scope_query_in_the_same_function(self):
        for rel in sorted(self.CALLERS):
            with open(os.path.join(_REPO, rel), encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            asked = 0
            for func in ast.walk(tree):
                if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if func.name in self.WRITE_GATE:
                    continue
                calls = self._own_calls(func)
                if calls & self.WRITE_GATE:
                    asked += 1
                    with self.subTest(file=rel, function=func.name):
                        self.assertTrue(calls & self.SCOPE)
            with self.subTest(file=rel):
                self.assertGreater(asked, 0)


if __name__ == "__main__":
    unittest.main()
