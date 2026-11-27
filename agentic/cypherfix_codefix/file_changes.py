"""A CodeFix run's review history, as the fix item stores it (CypherFix bug 8).

The run used to store its blocks as a flat list of `DiffBlock.model_dump()`s
with snake_case keys, while the webapp reads `Remediation.fileChanges` as files
that hold blocks (cypherfix-types.ts). So after a reload nobody could see what
was proposed, accepted or rejected. Every ending of a run writes this shape; the
webapp's `fileChangesOf` still groups an old flat row as it reads it.
"""

from __future__ import annotations

import json

#: Each side of a block is cut to this many characters: a github_write carries a
#: whole file, and a run may propose a hundred blocks into one JSON column.
MAX_BLOCK_CODE_CHARS = 10_000

#: The whole history stays within these, so one runaway run cannot write
#: megabytes into the row every remediation list reads.
MAX_HISTORY_BLOCKS = 200
MAX_HISTORY_CHARS = 1_000_000

BLOCK_STATUSES = ("pending", "accepted", "rejected")

#: Which blocks a full history keeps first: the accepted ones, which are what a
#: PR carries; then the ones nobody decided; then the rejected. Newest first
#: within each, as a later block revises an earlier one.
_KEEP_ORDER = {"accepted": 0, "pending": 1, "rejected": 2}


def _field(block, name: str, default=None):
    if isinstance(block, dict):
        return block.get(name, default)
    return getattr(block, name, default)


def _capped(code) -> str:
    text = code if isinstance(code, str) else ""
    if len(text) <= MAX_BLOCK_CODE_CHARS:
        return text
    return text[:MAX_BLOCK_CODE_CHARS] + f"\n… [{len(text) - MAX_BLOCK_CODE_CHARS:,} more characters not kept]"


def _line(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _entry(block) -> dict:
    status = _field(block, "status", "pending")
    entry = {
        "id": str(_field(block, "block_id", "") or ""),
        "oldCode": _capped(_field(block, "old_code", "")),
        "newCode": _capped(_field(block, "new_code", "")),
        "status": status if status in BLOCK_STATUSES else "pending",
        "description": str(_field(block, "description", "") or ""),
    }
    start, end = _line(_field(block, "start_line")), _line(_field(block, "end_line"))
    if start is not None:
        entry["startLine"] = start
    if end is not None:
        entry["endLine"] = end
    return entry


def serialize_file_changes(blocks) -> list[dict]:
    """The blocks grouped by file, in the order the run first touched each file.

    `[{filePath, language, blocks: [{id, oldCode, newCode, status, description,
    startLine, endLine}], omittedBlocks?}]`, each block with its status
    (`pending` when nobody decided: the run ended first, or the project does not
    require approval) and each side of its code capped. Past MAX_HISTORY_BLOCKS
    or MAX_HISTORY_CHARS, the blocks kept are chosen by _KEEP_ORDER, and each
    file counts the ones it lost in `omittedBlocks` (a file can then hold no
    block at all). Takes DiffBlocks or their dumps.
    """
    rows = []
    for block in blocks or []:
        path = str(_field(block, "file_path", "") or "")
        rows.append((path, str(_field(block, "language", "") or ""), _entry(block)))

    kept, size = set(), 0
    for index in sorted(range(len(rows)), key=lambda i: (_KEEP_ORDER[rows[i][2]["status"]], -i)):
        if len(kept) >= MAX_HISTORY_BLOCKS:
            break
        path, language, entry = rows[index]
        cost = len(json.dumps(entry, ensure_ascii=False)) + len(path) + len(language)
        if size + cost <= MAX_HISTORY_CHARS:
            kept.add(index)
            size += cost

    files: dict[str, dict] = {}
    for index, (path, language, entry) in enumerate(rows):
        file = files.setdefault(path, {"filePath": path, "language": language, "blocks": []})
        if index in kept:
            file["blocks"].append(entry)
        else:
            file["omittedBlocks"] = file.get("omittedBlocks", 0) + 1
    return list(files.values())
