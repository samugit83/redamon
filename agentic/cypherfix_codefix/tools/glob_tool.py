"""Glob tool: find files by pattern."""

from pathlib import Path

from .repo_paths import RepoPathError, resolve_in_repo


async def github_glob(state, pattern: str, path: str = None) -> str:
    """Find files matching a glob pattern. Sorted by modification time."""
    try:
        repo_root = resolve_in_repo(state.repo_path, None)
        base = resolve_in_repo(repo_root, path)
    except RepoPathError as exc:
        return f"Error: {exc}"

    # The pattern is the model's text too, and `../*` walks out like a path does.
    if Path(pattern).is_absolute() or ".." in Path(pattern).parts:
        return f"Error: Pattern '{pattern}' must stay inside the repository."

    if not base.exists():
        return f"Error: Directory not found: {path or '.'}"

    matches = sorted(
        (m for m in base.glob(pattern) if _in_repo(repo_root, m)),
        key=lambda p: p.stat().st_mtime if p.exists() else 0,
        reverse=True,
    )
    if not matches:
        return f"No files matching pattern: {pattern}"

    results = []
    for m in matches[:500]:
        results.append(str(m.relative_to(repo_root)))

    output = '\n'.join(results)
    if len(matches) > 500:
        output += f"\n\n[Showing first 500 of {len(matches)} matches]"
    return output


def _in_repo(repo_root: Path, match: Path) -> bool:
    """False for a match that is, or is behind, a link leading out of the repository."""
    try:
        resolve_in_repo(repo_root, str(match.relative_to(repo_root)))
        return True
    except (ValueError, OSError, RuntimeError):
        return False
