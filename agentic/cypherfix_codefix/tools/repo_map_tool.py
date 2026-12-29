"""RepoMap tool: tree-sitter + PageRank codebase overview."""

import logging
from collections import defaultdict
from pathlib import Path
from .repo_paths import RepoPathError, read_repo_file_bytes, resolve_in_repo
from .symbols_tool import EXT_TO_LANG, _get_parser, _walk_definitions

logger = logging.getLogger(__name__)

SKIP_DIRS = {
    '.git', 'node_modules', 'vendor', '__pycache__', '.tox', 'venv', '.venv',
    'dist', 'build', '.next', '.cache', 'coverage',
}
MAX_FILE_SIZE = 100 * 1024  # 100KB


def _collect_confined_files(repo_root: Path, root: Path) -> list[Path]:
    """Collect non-symlink files confined under `repo_root`."""
    collected: list[Path] = []
    for ext in EXT_TO_LANG:
        for f in root.rglob(f"*{ext}"):
            if f.is_symlink():
                continue
            try:
                rel_parts = f.relative_to(repo_root).parts
            except ValueError:
                continue
            if any(skip in rel_parts for skip in SKIP_DIRS):
                continue
            try:
                resolved = resolve_in_repo(repo_root, str(Path(*rel_parts)), allow_root=False)
            except RepoPathError:
                continue
            if resolved != f:
                continue
            collected.append(f)
    return collected


async def github_repo_map(state, max_tokens: int = 2000, focus_paths: list = None) -> str:
    """Generate a ranked codebase overview."""
    try:
        base = resolve_in_repo(state.repo_path, None)
    except RepoPathError:
        return "No source files found to map."

    file_symbols = {}

    # Collect files to index
    if focus_paths:
        source_files = []
        for fp in focus_paths:
            try:
                target = resolve_in_repo(base, fp)
            except RepoPathError:
                continue
            if target.is_dir():
                source_files.extend(_collect_confined_files(base, target))
            elif target.is_file() and not target.is_symlink():
                source_files.append(target)
    else:
        source_files = _collect_confined_files(base, base)

    # Parse each file once via nofollow descriptor read (cap at 500 eligible files)
    all_symbol_names = set()
    file_texts: list[str] = []
    processed = 0
    for file_path in source_files:
        if processed >= 500:
            break
        ext = file_path.suffix
        lang = EXT_TO_LANG.get(ext)
        if not lang:
            continue
        parser = _get_parser(lang)
        if not parser:
            continue

        content = read_repo_file_bytes(base, file_path, max_bytes=MAX_FILE_SIZE)
        if content is None:
            continue
        processed += 1

        try:
            tree = parser.parse(content)
            defs = _walk_definitions(tree.root_node, lang)
            rel = str(file_path.relative_to(base))
            file_symbols[rel] = defs
            file_texts.append(content.decode('utf-8', errors='replace'))
            for d in defs:
                all_symbol_names.add(d['name'])
        except Exception:
            continue

    # Count references for ranking
    ref_counts = defaultdict(int)
    for text in file_texts:
        for name in all_symbol_names:
            count = text.count(name)
            if count > 0:
                ref_counts[name] += count

    # Rank files by total reference count of their symbols
    file_scores = defaultdict(int)
    for rel, defs in file_symbols.items():
        for d in defs:
            file_scores[rel] += ref_counts.get(d['name'], 0)

    # Sort by score
    ranked_files = sorted(file_symbols.keys(), key=lambda f: file_scores[f], reverse=True)

    # Build output within token budget
    output_lines = ["Repository Map (ranked by importance):", ""]
    chars_used = 50
    chars_budget = max_tokens * 4  # ~4 chars per token

    for rel in ranked_files:
        defs = file_symbols[rel]
        if not defs:
            continue

        file_line = f"{rel}:"
        def_lines = []
        for d in defs:
            if d['depth'] == 0:
                def_lines.append(
                    f"  {d['kind']} {d['name']}  [{d['start_line']}-{d['end_line']}]"
                )

        section = file_line + '\n' + '\n'.join(def_lines) + '\n'
        if chars_used + len(section) > chars_budget:
            output_lines.append(f"\n[Map truncated at token budget ({max_tokens} tokens)]")
            break
        output_lines.append(section)
        chars_used += len(section)

    if not ranked_files:
        return "No source files found to map."

    return '\n'.join(output_lines)
