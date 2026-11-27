"""White-box mode: the project's source code as a frozen snapshot the agent can question.

A project's source (a workspace folder or a GitHub repo@commit) is copied once into
`/workspace/.code/<projectId>/<snapshotId>/`, outside every project folder: the fs_*
tools are confined to `/workspace/<projectId>/` and the Kali sandbox mounts only folders
whose name matches the project-id pattern, so a black-box session can never read it.
A white-box chat session pins one snapshot; the code_* tools and code_analyst read only
that snapshot, through the run's ContextVar (session.py), never a model-supplied root.

Stdlib only at import time: the settings gate and the prompt builder import this module.
"""
from __future__ import annotations

import os

#: Read-only primitives, in the order the tool table lists them.
PRIMITIVE_TOOLS = (
    "code_brief",
    "code_routes",
    "code_locate",
    "code_tree",
    "code_find",
    "code_grep",
    "code_read",
    "code_symbols",
    "code_definition",
    "code_references",
    "code_coverage",
)
#: The evaluation sub-agent, and the Tool Matrix row every code tool follows.
ANALYST_TOOL = "code_analyst"
MATRIX_ROW = ANALYST_TOOL
CODE_TOOL_NAMES = frozenset(PRIMITIVE_TOOLS + (ANALYST_TOOL,))
#: Companions of the matrix row: offered exactly where `code_analyst` is.
CODE_COMPANION_TOOLS = frozenset(PRIMITIVE_TOOLS)


def white_box_enabled() -> bool:
    """The deployment switch. Off: no snapshot job runs, no session binds a snapshot, and
    every code tool stays out of every prompt (black-box is byte-identical either way)."""
    return os.environ.get("WHITE_BOX_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")
