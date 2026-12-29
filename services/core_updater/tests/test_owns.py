"""What a plugin may own, by the cases the webapp's validator answers too, and against the real schema."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from core_updater.owns import owns_problem, read_markers

REPO = Path(__file__).resolve().parents[3]
VECTORS = json.loads((REPO / "tests/fixtures/core_owns_vectors.json").read_text(encoding="utf-8"))
SCHEMA = (REPO / "webapp/prisma/schema.prisma").read_text(encoding="utf-8")
CORE = json.loads((REPO / "webapp/src/lib/corePlugins/coreNames.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_the_shared_cases(case):
    assert owns_problem("widget", case["manifest"], "\n".join(VECTORS["schema"]), VECTORS["core"],
                        case["others"]) == case["problem"]


def test_the_real_schema_gives_no_plugin_a_table_of_the_core():
    models = read_markers(SCHEMA)
    assert {"User", "Project", "Conversation", "CorePluginInstall"} <= models.keys()
    assert {name for name, m in models.items() if m.owner} == set()
    assert owns_problem("widget", {"owns": {"models": ["Project"]}}, SCHEMA, CORE, {}) \
        == "owns.models names Project, which is RedAmon's own"
    assert len(models["Project"].columns) > 300
