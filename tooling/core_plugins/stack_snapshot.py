#!/usr/bin/env python3
"""What a running RedAmon consists of, to show that a Core plugin leaves nothing behind.

    python3 tooling/core_plugins/stack_snapshot.py take > before.json
    ... install the plugin, use it, remove it ...
    python3 tooling/core_plugins/stack_snapshot.py take > after.json
    python3 tooling/core_plugins/stack_snapshot.py compare before.json after.json

`take` only reads. `compare` prints every difference and exits 1 when one is not explained. Only two
things explain one, and neither is an option, so a leftover cannot be waved through: the records a
removal keeps (RETENTION), and the data of a plugin that was removed without deleting it, which the
plugin's own `owns` list names. Take both on a server where nobody works in between. It counts and
names, and does not read values: that a setting went back to its default is not seen here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PROJECT_LABEL = "com.docker.compose.project"
PLUGIN_LABEL = "org.redamon.core-plugin"
RECORD_LABEL = "org.redamon.core-record"
BUILT_IN = "/opt/redamon/core-plugins/installed.json"

#: What a removal keeps on purpose, and why. A name ending in `*` stands for all that begin with it.
RETENTION = {
    ("tables", "core_plugin_installs"): "the history of the plugin on this server",
    ("tables", "audit_log"): "who installed and removed it",
    ("tables", "plugin_platform_state"): "the newest catalog seen, so that an older one stays refused",
    ("updater", "status/operations/*"): "the result of each operation",
    ("updater", "state/state.json"): "the newest catalog seen, so that an older one stays refused",
}

_TABLES = """SELECT table_name, (xpath('/row/n/text()', query_to_xml(
  format('SELECT count(*) AS n FROM public.%I', table_name), false, true, '')))[1]::text
  FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"""
_COLUMNS = """SELECT table_name || '.' || column_name, data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '')
  FROM information_schema.columns WHERE table_schema = 'public'"""
# As JSON, so that a database from before one of its columns answers too. Whether deleting its data was
# begun since it was installed stands only in the audit log when that did not end well.
_INSTALLS = """SELECT to_jsonb(i) ->> 'plugin_id', (to_jsonb(i) || jsonb_build_object('deletion_asked', EXISTS (
  SELECT 1 FROM audit_log a WHERE a.action = 'core_plugin.remove_and_delete_data' AND a.target_id = i.plugin_id
  AND a.created_at > i.installed_at)))::text FROM core_plugin_installs i"""
_LABELS = "MATCH (n) UNWIND labels(n) AS label WITH label, count(*) AS nodes RETURN label + '=' + nodes AS line"

_AGENT = """
import hashlib, json, sys
sys.path.insert(0, "/app")
import core_plugins
from navigator.wiki_index import wiki_index
from prompts.tool_registry import TOOL_REGISTRY
from state import KNOWN_ATTACK_PATHS
digest = lambda value: hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()
print("\\n" + json.dumps({
    "tools": {name: digest(entry) for name, entry in TOOL_REGISTRY.items()},
    "skills": {name: "" for name in {*KNOWN_ATTACK_PATHS, *core_plugins.skill_ids()}},
    "docs": {page: "" for page in wiki_index().pages},
}))
"""
# Each folder and the number of files and links in it: their names and contents are nobody's business here.
_COUNT_FILES = ('cd "$1" 2>/dev/null || exit 0; find . -mindepth 2 ! -type d -printf "%h\\n" | cut -c3- | sort | uniq -c; '
                'find . -mindepth 2 -type d -empty -printf "0 %P\\n"')
_HASH_FILES = 'cd / && for d in "$@"; do find "$d" -type f -exec sha256sum {} +; done'


class SnapshotError(Exception):
    pass


def docker(*args: str, stdin: str | None = None) -> str:
    done = subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, check=False, timeout=180)
    if done.returncode != 0:
        why = (done.stderr.strip().splitlines() or ["no message"])[-1]
        raise SnapshotError(f"docker {' '.join(args[:3])}: {why[:300]}")
    return done.stdout


def _table(text: str, separator: str = "\t") -> dict[str, str]:
    return dict(line.split(separator, 1) for line in text.splitlines() if separator in line)


def _sql(run: Callable[..., str], query: str) -> dict[str, str]:
    script = 'PGOPTIONS="-c default_transaction_read_only=on" psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -AtF "$1" -c "$2"'
    return _table(run("exec", "redamon-postgres", "sh", "-c", script, "sh", "\t", query))


def _containers(run, repo):
    form = f'{{{{.Names}}}}\t{{{{.State}}}} {{{{.Label "{PLUGIN_LABEL}"}}}}'
    return {**_table(run("ps", "-a", "--filter", f"label={PROJECT_LABEL}=redamon", "--format", form)),
            **_table(run("ps", "-a", "--filter", f"label={PLUGIN_LABEL}", "--format", form))}


def _images(run, repo):
    """By name and by the plugins each says it was built with: a rebuild gives it a new id. An image
    without a name is counted, and one that was pulled by its digest is named by it."""
    named, unnamed = set(), 0
    for line in run("image", "ls", "--format", "{{.Repository}} {{.Tag}} {{.Digest}}").splitlines():
        repository, tag, digest = line.split(" ")
        if tag != "<none>":
            named.add(f"{repository}:{tag}")
        elif repository != "<none>" and digest != "<none>":
            named.add(f"{repository}@{digest}")
        else:
            unnamed += 1
    form = f'{{{{index .Config.Labels "{RECORD_LABEL}"}}}} {{{{index .Config.Labels "{PLUGIN_LABEL}"}}}}'
    shown = run("image", "inspect", "-f", form, *sorted(named)).splitlines() if named else []
    found = {name: labels.replace("<no value>", "").strip() for name, labels in zip(sorted(named), shown, strict=True)}
    return {**found, "(without a name)": str(unnamed)}


def _named(kind: str):
    form = f'{{{{.Name}}}}\t{{{{.Label "{PLUGIN_LABEL}"}}}}'
    return lambda run, repo: _table(run(kind, "ls", "--format", form))


def _compose(run, repo):
    files = run("inspect", "-f", '{{index .Config.Labels "com.docker.compose.project.config_files"}}', "redamon-webapp")
    return {f: "" for f in files.strip().split(",")}


def _built(run, repo):
    """The plugins inside each image RedAmon runs from. Recon has no service, only its image."""
    show = f"cat {BUILT_IN} 2>/dev/null || true"
    return {
        "agent": run("exec", "redamon-agent", "sh", "-c", show),
        # Without the label its image gives it: it is not one of RedAmon's containers.
        "recon": run("run", "--rm", "--network", "none", "--label", f"{PROJECT_LABEL}=", "--entrypoint", "sh", "redamon-recon:latest", "-c", show),
        "webapp": run("exec", "redamon-webapp", "sh", "-c", "ls core-plugin-docs 2>/dev/null || true"),
    }


def _routes(run, repo):
    return dict(json.loads(run("exec", "redamon-webapp", "cat", ".next/server/app-paths-manifest.json")))


def _checkout(run, repo):
    folder = repo / "core-plugins"
    return {str(p.relative_to(folder)): f"link to {p.readlink()}" if p.is_symlink() else hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.rglob("*")) if p.is_symlink() or p.is_file()}


def _updater(run, repo):
    listed = run("exec", "redamon-core-updater", "sh", "-c", _HASH_FILES, "sh", "state", "staging", "status")
    found = {path: digest for digest, _, path in (line.partition("  ") for line in listed.splitlines())}
    # The updater's sign of life, new every few seconds.
    found.pop("status/updater.json", None)
    return found


def _project_files(root: str):
    """The folders of every project: `<project>/<folder>`."""
    def count(run, repo):
        listed = run("exec", "redamon-agent", "sh", "-c", _COUNT_FILES, "sh", root)
        return {path: number for number, _, path in (line.strip().partition(" ") for line in listed.splitlines())}
    return count


def _graph(run, repo):
    script = 'cypher-shell -u neo4j -p "${NEO4J_AUTH#*/}" --access-mode read --format plain "$1"'
    lines = run("exec", "redamon-neo4j", "sh", "-c", script, "sh", _LABELS).splitlines()[1:]
    return _table("\n".join(json.loads(line) for line in lines if line.strip()), "=")


PARTS: dict[str, Callable] = {
    "containers": _containers, "images": _images, "volumes": _named("volume"), "networks": _named("network"),
    "compose": _compose, "built": _built, "routes": _routes, "checkout": _checkout, "updater": _updater,
    "tables": lambda run, repo: _sql(run, _TABLES), "columns": lambda run, repo: _sql(run, _COLUMNS),
    "graph": _graph, "workspace": _project_files("/workspace"), "logs": _project_files("/redamon-logs/projects"),
}


def _agent(run) -> dict[str, dict[str, str]]:
    return json.loads(run("exec", "-i", "redamon-agent", "python", "-", stdin=_AGENT).splitlines()[-1])


def take(run: Callable[..., str] = docker, repo: Path = REPO) -> dict:
    with ThreadPoolExecutor(8) as pool:
        parts = {name: pool.submit(read, run, repo) for name, read in PARTS.items()}
        agent, installs = pool.submit(_agent, run), pool.submit(_sql, run, _INSTALLS)
        taken = {name: part.result() for name, part in parts.items()}
        taken |= {f"agent {name}": part for name, part in agent.result().items()}
        plugins = {}
        for plugin_id, raw in installs.result().items():
            row = json.loads(raw)
            plugins[plugin_id] = {"removed": bool(row.get("removed_at")),
                                  "dataDeleted": bool(row.get("data_deleted_at") or row.get("deletion_asked")),
                                  "owns": row.get("owns") or {}, "accessKey": bool(row.get("access_key_id")),
                                  "operation": row.get("operation")}
    return {"parts": taken, "plugins": plugins}


def _tables_of(models: list[str], repo: Path) -> dict[str, str]:
    schema = (repo / "webapp/prisma/schema.prisma").read_text(encoding="utf-8")
    found = {}
    for model in models:
        body = re.search(rf"^model {re.escape(model)} \{{$(.*?)^\}}$", schema, re.M | re.S)
        mapped = re.search(r'@@map\("([^"]+)"\)', body[1]) if body else None
        found[mapped[1] if mapped else model] = model
    return found


def _kept(plugins: dict, repo: Path) -> Callable[[str, str], str | None]:
    """Whose data a difference is, among the plugins that were removed and kept it. Once deleting it was
    begun nothing is kept on purpose, whether that ended well or not."""
    of = {i: p for i, p in plugins.items() if p["removed"] and not p["dataDeleted"]}

    def owner(part: str, name: str) -> str | None:
        folder = f"{name.partition('/')[2]}/"
        for plugin_id, plugin in of.items():
            owns = plugin["owns"]
            theirs = {
                "graph": name in (owns.get("graphLabels") or []),
                "tables": name in _tables_of(owns.get("models") or [], repo) or name == "core_plugin_user_notices"
                or name == "plugin_access_keys" and plugin["accessKey"],
                "volumes": name.removeprefix("redamon_") in (owns.get("volumes") or []),
                "workspace": folder.startswith(tuple(f"{p.split('/{project}/')[1].rstrip('/')}/" for p in owns.get("paths") or [])),
                "logs": folder.split("/")[0] in (owns.get("logGroups") or []),
            }
            if theirs.get(part):
                return plugin_id
        return None
    return owner


def _retained(part: str, name: str) -> str | None:
    return next((why for (p, n), why in RETENTION.items()
                 if p == part and (n == name or n.endswith("*") and name.startswith(n[:-1]))), None)


def compare(before: dict, after: dict, repo: Path = REPO) -> tuple[list[str], list[str]]:
    """The differences that nothing explains, and those that are explained."""
    if set(before["parts"]) != set(after["parts"]):
        raise SnapshotError("the two were not taken by the same version of this tool")
    kept = _kept(after["plugins"], repo)
    # Until it ends, what is still there may be about to go.
    left = [f"the {p['operation']} of {i} has not ended" for i, p in after["plugins"].items() if p["operation"]]
    explained = []
    for part, was in before["parts"].items():
        now = after["parts"][part]
        for name in sorted({*was, *now}):
            old, new = was.get(name), now.get(name)
            if old == new:
                continue
            line = f"{part}: {name}: {'not there' if old is None else old or 'there'} -> {'not there' if new is None else new or 'there'}"
            why, whose = _retained(part, name), kept(part, name)
            if (part, name) == ("tables", "plugin_access_keys") and int(new or 0) != int(old or 0) + 1:
                whose = None
            # What is kept can only have grown: a loss is never explained, but that of a report the
            # updater forgets when its plugin is removed.
            if new is None and name.startswith("status/operations/") and part == "updater":
                explained.append(f"{line} (forgotten with its plugin, or older than those the updater keeps)")
            elif new is not None and why:
                explained.append(f"{line} ({why})")
            elif new is not None and whose and (old is None or old.isdigit() and new.isdigit() and int(old) < int(new)):
                explained.append(f"{line} (data of {whose}, which was removed without deleting it)")
            else:
                left.append(line)
    return left, explained


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("take", help="print what this RedAmon consists of, as JSON")
    two = sub.add_parser("compare", help="print the differences between two of them")
    two.add_argument("before", type=Path)
    two.add_argument("after", type=Path)
    args = ap.parse_args(argv)
    try:
        if args.command == "take":
            print(json.dumps(take(), indent=1, sort_keys=True))
            return 0
        left, explained = compare(*(json.loads(p.read_text(encoding="utf-8")) for p in (args.before, args.after)))
    except (SnapshotError, OSError, ValueError, KeyError) as e:
        print(f"stack_snapshot: {e}", file=sys.stderr)
        return 2
    for line in explained:
        print(f"kept      {line}")
    for line in left:
        print(f"LEFT OVER {line}")
    print(f"{len(left)} left over, {len(explained)} kept on purpose")
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main())
