"""The cve_intel guidance teaches only queries the CVE index accepts.

The field report: an agent session copied `vstatus:confirmed` and a bare
`product:nginx` from this guidance and lost two waves to "unsupported query"
errors. vulnx queries ProjectDiscovery's SecurityContext index, whose query
language is narrower than the cvemap one the guidance was written for: 25
searchable fields, scores as minimums only (`>=`), products as NVD's
vendor:product, one vendor per search, no wildcards.

Every example query in the agent's tool description and in the MCP tool's
docstring (the model reads both) is pulled out and checked against those rules,
so an example that would be refused fails here. The rules were read from the
live service (`vulnx filters` and its refusals, vulnx 2.1.0); the examples
themselves were run against it when written.
"""
from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

_AGENTIC_DIR = Path(__file__).resolve().parents[1]
_REPO = _AGENTIC_DIR.parent
sys.path.insert(0, str(_AGENTIC_DIR))

from prompts.tool_registry import TOOL_REGISTRY  # noqa: E402

#: `vulnx filters`: the fields a query may filter on.
SEARCHABLE = {
    "cve_id", "cpe", "severity", "is_kev", "is_vkev", "is_poc", "is_template",
    "is_ransomware", "is_initial_access", "is_remote", "is_auth", "is_oss",
    "cvss_score", "epss_score", "age_in_days", "cve_created_at", "vuln_status",
    "cwe", "vendor", "product", "category", "deployment_model",
}
#: Fields the old guidance taught, which the index refuses.
RETIRED = ("vstatus", "epss_percentile", "is_hackerone", "vuln_type", "tags",
           "affected_products.vendor", "affected_products.product", "description", "references")

_QUOTED = re.compile(r"""(?:search|--query)\s+(['"])(.+?)\1""")
_CLAUSE = re.compile(r"""(?<![\w.])([a-z_.]+):(>=|<=|>|<)?("[^"]*"|[^\s()]+)""")
_OR = re.compile(r"\|\||\bOR\b")


def _registry_text() -> str:
    return TOOL_REGISTRY["cve_intel"]["description"] + TOOL_REGISTRY["cve_intel"]["args_format"]


def _mcp_docstring() -> str:
    tree = ast.parse((_REPO / "mcp" / "servers" / "network_recon_server.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "cve_intel":
            return ast.get_docstring(node) or ""
    raise AssertionError("mcp/servers/network_recon_server.py has no cve_intel tool")


def _queries(text: str) -> list[str]:
    return [m.group(2) for m in _QUOTED.finditer(text)]


def _problems(query: str) -> list[str]:
    problems, vendors = [], set()
    for field, op, value in _CLAUSE.findall(query):
        if field not in SEARCHABLE:
            problems.append(f"{field} is not searchable")
            continue
        if field in ("cvss_score", "epss_score") and op != ">=":
            problems.append(f"{field} takes a minimum only ({field}:>=N)")
        if field == "product" and ":" not in value:
            problems.append(f"product:{value} is not vendor:product")
        if "*" in value:
            problems.append(f"{field}:{value} is a wildcard")
        if field == "vendor":
            vendors.add(value)
    if len(vendors) > 1:
        problems.append(f"several vendors in one search ({', '.join(sorted(vendors))})")
    clauses = [(m.start(), m.end(), m.group(1)) for m in _CLAUSE.finditer(query)]
    for op in _OR.finditer(query):
        left = [field for _, end, field in clauses if end <= op.start()]
        right = [field for start, _, field in clauses if start >= op.end()]
        if left and right and left[-1] != right[0]:
            problems.append(f"OR between different fields ({left[-1]}, {right[0]})")
    return problems


class CheckerTest(unittest.TestCase):
    """The checker refuses what the service refused in the field report and since."""

    def test_the_refused_queries_are_caught(self):
        for query in ("product:nginx AND is_template:true AND vstatus:confirmed",
                      "vendor:apache AND product:http_server",
                      "epss_score:>0.7 AND is_template:true",
                      "cvss_score:>7",
                      "vendor:apache*",
                      "(vendor:apache OR vendor:f5) AND severity:critical",
                      "is_poc:true AND is_hackerone:true",
                      "is_kev:true || is_template:true",
                      "(is_kev:true AND is_template:true) || is_poc:true"):
            with self.subTest(query=query):
                self.assertTrue(_problems(query))

    def test_the_accepted_queries_pass(self):
        for query in ("product:apache:http_server AND is_template:true",
                      "epss_score:>=0.7 AND is_template:true",
                      "cvss_score:>=9 AND (severity:critical || severity:high)",
                      '"buffer overflow" AND is_kev:true',
                      "is_poc:true AND is_remote:true AND NOT is_auth:true",
                      "vendor:apache AND age_in_days:<30",
                      "vendor:apache AND (severity:critical || severity:high)"):
            with self.subTest(query=query):
                self.assertEqual(_problems(query), [])


class GuidanceTest(unittest.TestCase):

    def _check(self, name: str, text: str) -> None:
        queries = _queries(text)
        self.assertGreaterEqual(len(queries), 3, f"{name}: no example queries found")
        for query in queries:
            with self.subTest(source=name, query=query):
                self.assertEqual(_problems(query), [])

    def test_every_agent_example_is_accepted(self):
        self._check("tool_registry cve_intel", _registry_text())

    def test_every_mcp_docstring_example_is_accepted(self):
        self._check("network_recon_server cve_intel", _mcp_docstring())

    def test_no_retired_field_is_offered_as_a_filter(self):
        for name, text in (("tool_registry", _registry_text()), ("mcp docstring", _mcp_docstring())):
            for field in RETIRED:
                with self.subTest(source=name, field=field):
                    self.assertNotRegex(text, rf"`{re.escape(field)}:")
                    self.assertNotRegex(text, rf"'{re.escape(field)}:")

    def test_the_old_field_count_is_gone(self):
        for text in (_registry_text(), _mcp_docstring()):
            self.assertNotIn("69", text)

    def test_the_exact_version_lookup_is_taught(self):
        """The usual question a banner asks: the CVEs of one product version."""
        for text in (_registry_text(), _mcp_docstring()):
            self.assertRegex(text, r"search --product [a-z_]+:[a-z_]+ --version \S+")

    def test_id_is_never_given_a_search_flag(self):
        """`id` refuses --limit, --fields and --detailed.

        Taught as flags for every call ("ALWAYS pass --json --limit N", a bare
        `--detailed` in the flag list), they were put on `id` in live runs.
        """
        for text in (_registry_text(), _mcp_docstring()):
            self.assertNotRegex(text, r"(?i)always (pass|include) `?--json --limit")
            self.assertNotRegex(text, r"\bid CVE[^`\n\"]*--(limit|fields|detailed)")
            self.assertNotRegex(text, r"`--silent`, `--detailed`")

    def test_the_analyze_example_uses_its_current_flags(self):
        for text in (_registry_text(), _mcp_docstring()):
            self.assertNotIn("analyze --field ", text)
            self.assertIn("analyze --fields ", text)


if __name__ == "__main__":
    unittest.main()
