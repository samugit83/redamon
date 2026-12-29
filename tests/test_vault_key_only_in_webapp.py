"""The vault's master key reaches the webapp and nothing else (session 64, D4, master plan Q14).

``secrets/vault/redamon_vault.key`` unwraps every key stored in the vault, so whoever reads it reads every
stored access key. It travels one way only: the folder ``secrets/vault/``, bound read-only into ``webapp``
at ``/run/secrets/redamon_vault``, with ``REDAMON_VAULT_KEY`` naming the file inside it, never holding
the key. The agent loads ``.env`` wholesale (its ``env_file``), so the key is never written there
either.

A folder, not a compose file secret: outside swarm a file secret is a bind of the file, and a missing
file stops ``docker compose up -d webapp`` from creating the webapp at all. Git creates the folder
(its tracked ``.gitkeep``) and Compose creates a short-syntax bind's missing source, so without the
key the webapp is created and starts, and only the vault refuses (``vault_key_missing``).

Static: every compose file the stack can merge (the base, its overlays and the single-host deploy's
production overlay), ``.gitignore``, ``redamon.sh`` and the code of every image. Each check is shown
to fail on a broken copy. A bind of another folder under ``secrets/`` (session 66's Neo4j pair) holds
no key and is shown to pass.
"""
from __future__ import annotations

import copy
import posixpath
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "docker-compose.yml"
COMPOSE_FILES = [COMPOSE] + sorted(p for p in REPO.glob("docker-compose*.yml") if p != COMPOSE) + sorted(
    (REPO / "tooling" / "deploy" / "single-host" / "compose").glob("*.yml"))
KEY_DIR = "secrets/vault"
KEY_NAME = "redamon_vault.key"
MOUNTED_DIR = "/run/secrets/redamon_vault"
MOUNTED_AT = f"{MOUNTED_DIR}/{KEY_NAME}"
THE_MOUNT = f"./{KEY_DIR}:{MOUNTED_DIR}:ro"
#: The updater of Core plugins reads the checkout, with an empty folder over secrets/.
THE_UPDATER = ("docker-compose.core-updater.yml", "core-updater")
THE_COVER = "${CORE_UPDATER_MASK_SECRETS:-/run/no-secrets}:size=4k,mode=0000"
THE_READER = "webapp/src/lib/vault/crypto.ts"
# The code of every image but the webapp's: none of it may name the key, its file, its folder or its variable.
OTHER_IMAGES = ("agentic", "recon", "recon_orchestrator", "graph_db", "mcp", "services", "scanners",
                "recon_settings")
KEY_NAMES = re.compile(r"REDAMON_VAULT_KEY|redamon_vault[._]key|/run/secrets/redamon_vault|secrets/vault")


class _ComposeLoader(yaml.SafeLoader):
    """Compose's own tags (`!reset`, `!override`) read as their plain value."""


def _plain(loader, _suffix, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _plain)


def _load(path: Path) -> dict:
    return yaml.load(path.read_text(), Loader=_ComposeLoader) or {}


def _environment(service: dict) -> dict[str, str]:
    raw = service.get("environment") or {}
    if isinstance(raw, list):
        return dict(item.split("=", 1) if "=" in item else (item, "") for item in raw)
    return {k: "" if v is None else str(v) for k, v in raw.items()}


def _mount_source(volume) -> str:
    if isinstance(volume, dict):
        return str(volume.get("source", ""))
    return str(volume).split(":", 1)[0]


def _reaches_the_key_folder(source: str) -> bool:
    """A bind of the repository or a folder above it, of ``secrets`` itself, or of ``secrets/vault``
    or anything below it. A sibling under ``secrets/`` holds no key: session 66 binds
    ``secrets/neo4j_tls/bolt`` and ``secrets/neo4j_tls/trust``."""
    path = source.strip()
    for pwd in ("${PWD}", "$PWD"):
        if path.startswith(pwd):
            path = "." + path[len(pwd):]
    if not path:
        return False
    normal = posixpath.normpath(path)
    if normal.startswith("/"):
        # The checkout's own absolute path is unknown here: the filesystem's root, any folder named
        # `secrets`, and any `secrets/vault` and below count.
        parts = normal.split("/")
        return normal == "/" or parts[-1] == "secrets" or any(
            outer == "secrets" and inner == "vault" for outer, inner in zip(parts, parts[1:]))
    # `..` or any path through it: the folder above, or the repository again under its own name.
    return normal in (".", "..", "secrets", KEY_DIR) or normal.startswith("../") \
        or normal.startswith(f"{KEY_DIR}/")


def _file_backed(doc: dict, top: str) -> dict[str, str]:
    """The compose file's top-level secrets or configs that are host files, by name."""
    return {name: str((spec or {}).get("file", "")) for name, spec in (doc.get(top) or {}).items()
            if (spec or {}).get("file")}


def compose_findings(docs: dict[str, dict]) -> list[str]:
    """What, across the compose files, lets the key reach anything but the webapp's read-only bind,
    or stops the webapp from being created while the key file is missing."""
    found = []
    base = docs.get("docker-compose.yml", {})
    for name, doc in docs.items():
        for top in ("secrets", "configs"):
            for entry, file in _file_backed(doc, top).items():
                if _reaches_the_key_folder(file):
                    found.append(f"{name}: the {top[:-1]} {entry} is the file {file}: a missing file stops "
                                 "every service that names it from being created, and it reaches the key folder")
        for service, spec in (doc.get("services") or {}).items():
            spec = spec or {}
            for volume in spec.get("volumes") or []:
                source = _mount_source(volume)
                if not _reaches_the_key_folder(source):
                    continue
                if name == "docker-compose.yml" and service == "webapp" and volume == THE_MOUNT:
                    continue
                if (name, service) == THE_UPDATER and isinstance(volume, dict) and volume.get("read_only") is True \
                        and THE_COVER in (spec.get("tmpfs") or []):
                    continue
                found.append(f"{name}: {service} binds {source!r}, which reaches the key folder")
            env = _environment(spec)
            for var, value in env.items():
                if var == "REDAMON_VAULT_KEY":
                    if service != "webapp" or value != MOUNTED_AT:
                        found.append(f"{name}: {service} sets REDAMON_VAULT_KEY={value!r}, not the file in the webapp's bind")
                elif KEY_NAMES.search(f"{var}={value}"):
                    found.append(f"{name}: {service}'s {var} names the vault key")
            env_files = [spec["env_file"]] if isinstance(spec.get("env_file"), (str, dict)) else spec.get("env_file") or []
            for env_file in env_files:
                path = env_file if isinstance(env_file, str) else env_file.get("path", "")
                if "secrets" in path:
                    found.append(f"{name}: {service} loads {path} as an env_file")
    webapp = (base.get("services") or {}).get("webapp") or {}
    if THE_MOUNT not in (webapp.get("volumes") or []):
        found.append(f"docker-compose.yml: the webapp does not bind {THE_MOUNT} (short syntax, read-only)")
    if _environment(webapp).get("REDAMON_VAULT_KEY") != MOUNTED_AT:
        found.append(f"docker-compose.yml: the webapp's REDAMON_VAULT_KEY is not {MOUNTED_AT}")
    return found


def _compose_docs() -> dict[str, dict]:
    return {str(p.relative_to(REPO)) if p.parent != REPO else p.name: _load(p) for p in COMPOSE_FILES}


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, check=False)


SOURCE_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".mjs", ".sh", ".yml", ".yaml", ".json", ".toml", ".conf", ""}


def _source_files(root: Path):
    # Tracked or about to be (not ignored): a checkout's scan output (recon/output and the like) is no
    # image's code, a file not yet added is.
    listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
                             str(root.relative_to(REPO))], cwd=REPO,
                            capture_output=True, check=False)
    if listed.returncode == 0 and listed.stdout:
        paths = (REPO / name for name in listed.stdout.decode().split("\0") if name)
    else:
        paths = (p for p in root.rglob("*") if "node_modules" not in p.parts and "__pycache__" not in p.parts)
    for path in paths:
        if path.suffix in SOURCE_SUFFIXES and path.is_file():
            yield path


class VaultKeyOnlyInWebapp(unittest.TestCase):
    def test_the_key_folder_is_bound_into_the_webapp_alone(self) -> None:
        self.assertEqual(compose_findings(_compose_docs()), [])

    def test_the_updater_passes_only_with_an_empty_folder_over_the_key(self) -> None:
        file, name = THE_UPDATER
        self.assertIn('[[ ! -d "$SCRIPT_DIR/secrets" ]] || export CORE_UPDATER_MASK_SECRETS="$SCRIPT_DIR/secrets"\n',
                      (REPO / "redamon.sh").read_text())

        def writable(service: dict) -> None:
            next(v for v in service["volumes"] if isinstance(v, dict) and v["source"] == ".")["read_only"] = False

        for what, edit in {"no cover": lambda s: s["tmpfs"].remove(THE_COVER), "writable": writable}.items():
            with self.subTest(what):
                docs = copy.deepcopy(_compose_docs())
                edit(docs[file]["services"][name])
                self.assertEqual(compose_findings(docs), [f"{file}: {name} binds '.', which reaches the key folder"])

    def test_each_compose_check_fails_on_a_broken_copy(self) -> None:
        docs = _compose_docs()
        base = "docker-compose.yml"

        def broken(edit) -> list[str]:
            copied = copy.deepcopy(docs)
            edit(copied[base])
            return compose_findings(copied)

        def bind(service: str, volume):
            return lambda d: d["services"][service].setdefault("volumes", []).append(volume)

        def webapp_bind(new):
            def edit(d):
                volumes = d["services"]["webapp"]["volumes"]
                volumes[volumes.index(THE_MOUNT)] = new
            return edit

        def file_secret(d):
            d["secrets"] = {"redamon_vault_key": {"file": f"./{KEY_DIR}/{KEY_NAME}"}}
            d["services"]["webapp"]["secrets"] = ["redamon_vault_key"]

        services = docs[base]["services"]
        self.assertIn("agent", services)
        cases = {
            "the agent binds the vault folder": bind("agent", THE_MOUNT),
            "the orchestrator binds secrets/": bind("recon-orchestrator", "./secrets:/s:ro"),
            "a service binds it through ${PWD}": bind("agent", "${PWD}/secrets/vault:/v:ro"),
            "a service binds it through ..": bind("agent", "./agentic/../secrets:/s:ro"),
            "a service binds the folder above the repository": bind("agent", "..:/up:ro"),
            "a service binds the repository (long syntax)": bind("agent", {"type": "bind", "source": ".", "target": "/repo"}),
            "a service binds an absolute path through secrets/": bind("agent", "/srv/redamon/secrets/vault:/v:ro"),
            "a service binds an absolute secrets/": bind("agent", "/srv/redamon/secrets:/s:ro"),
            "a service binds a folder below the vault folder": bind("agent", "./secrets/vault/sub:/x"),
            "a service binds an absolute folder below the vault folder": bind("agent", "/srv/redamon/secrets/vault/sub:/x"),
            "a service binds the vault folder through a sibling": bind("neo4j", "./secrets/neo4j_tls/../vault:/x:ro"),
            "a service binds secrets/ (no ./)": bind("agent", "secrets:/x"),
            "the webapp's bind is writable": webapp_bind(f"./{KEY_DIR}:{MOUNTED_DIR}"),
            "the webapp binds the file, which must then exist": webapp_bind(f"./{KEY_DIR}/{KEY_NAME}:{MOUNTED_AT}:ro"),
            "the webapp's bind turns long syntax (create_host_path can then be off)": webapp_bind(
                {"type": "bind", "source": f"./{KEY_DIR}", "target": MOUNTED_DIR, "read_only": True,
                 "bind": {"create_host_path": False}}),
            "the webapp loses the bind": lambda d: d["services"]["webapp"]["volumes"].remove(THE_MOUNT),
            "a compose file secret holds the key again": file_secret,
            "a config holds the key": lambda d: d.setdefault("configs", {}).update({"k": {"file": f"./{KEY_DIR}/{KEY_NAME}"}}),
            "the webapp's variable holds a key": lambda d: d["services"]["webapp"]["environment"].update(
                {"REDAMON_VAULT_KEY": "0" * 64}),
            "the webapp's variable points outside the bind": lambda d: d["services"]["webapp"]["environment"].update(
                {"REDAMON_VAULT_KEY": "/run/secrets/redamon_vault_key"}),
            "the agent gets the variable": lambda d: d["services"]["agent"].setdefault("environment", {}).update(
                {"REDAMON_VAULT_KEY": MOUNTED_AT}),
            "another variable names the file": lambda d: d["services"]["agent"]["environment"].update(
                {"SOME_PATH": f"/repo/{KEY_DIR}/{KEY_NAME}"}),
            "a service loads a file under secrets/ as its env_file": lambda d: d["services"]["agent"].update(
                {"env_file": ["./secrets/vault/env"]}),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                self.assertNotEqual(broken(edit), [])
        for overlay_name, service in (("docker-compose.plugins.yml", "plugin-runner"),
                                      ("tooling/deploy/single-host/compose/docker-compose.prod.yml", "webapp")):
            with self.subTest(f"an overlay binds the folder into {service}"):
                overlay = copy.deepcopy(docs)
                overlay[overlay_name] = {"services": {service: {"volumes": [THE_MOUNT]}}}
                self.assertTrue(any(overlay_name in f and service in f for f in compose_findings(overlay)))

    def test_a_sibling_under_secrets_is_not_the_key_folder(self) -> None:
        # Session 66's Neo4j pair: its bolt/ folder into neo4j alone, trust/ into the orchestrator.
        # Neither holds the key, so neither may turn this test red for 66.
        docs = _compose_docs()
        base = "docker-compose.yml"
        self.assertTrue({"neo4j", "recon-orchestrator", "agent"} <= set(docs[base]["services"]))
        cases = {
            "session 66's two binds": [("neo4j", "./secrets/neo4j_tls/bolt:/run/neo4j_tls/bolt:ro"),
                                       ("recon-orchestrator", "./secrets/neo4j_tls/trust:/run/neo4j_tls/trust:ro")],
            "a sibling folder": [("agent", "./secrets/other:/x:ro")],
            "a sibling through ${PWD}": [("agent", "${PWD}/secrets/other:/x:ro")],
            "an absolute sibling": [("agent", "/srv/redamon/secrets/other:/x:ro")],
        }
        for label, binds in cases.items():
            with self.subTest(label):
                copied = copy.deepcopy(docs)
                for service, volume in binds:
                    copied[base]["services"][service].setdefault("volumes", []).append(volume)
                self.assertEqual(compose_findings(copied), [])

    def test_the_webapp_is_created_without_the_key_file(self) -> None:
        # What `docker compose up -d webapp` needs on the host before it creates the webapp: the
        # bind's source, a folder git tracks a file in, never the key file itself. No compose file
        # names the key as a file secret or config (compose_findings), and the bind is short syntax,
        # whose missing source Docker creates.
        self.assertTrue(shutil.which("git"), "git is needed to prove the folder is in every checkout")
        tracked = _git("ls-files", "--error-unmatch", f"{KEY_DIR}/.gitkeep")
        self.assertEqual(tracked.returncode, 0, f"{KEY_DIR}/.gitkeep must be tracked, so git creates the folder")
        source, target, mode = THE_MOUNT.split(":")
        self.assertEqual((source, mode), (f"./{KEY_DIR}", "ro"))
        self.assertEqual(posixpath.dirname(MOUNTED_AT), target)
        webapp = _load(COMPOSE)["services"]["webapp"]
        self.assertNotIn("secrets", webapp, "a file secret stops the webapp from being created while the file is missing")
        self.assertNotIn("secrets", _load(COMPOSE), "no top-level file secret is left for a service to name")

    def test_the_mount_path_is_the_readers_default(self) -> None:
        reader = (REPO / THE_READER).read_text()
        self.assertIn(f"DEFAULT_VAULT_KEY_PATH = '{MOUNTED_AT}'", reader)

    def test_the_key_is_never_committed_and_its_folder_always_is(self) -> None:
        # The behaviour, not .gitignore's lines: whoever later narrows secrets/ for another folder
        # (session 66's neo4j_tls) keeps this green only if the key, its temp file and any other
        # file under secrets/ stay ignored, and the .gitkeep stays tracked.
        self.assertTrue(shutil.which("git"), "git is needed to check what .gitignore ignores")
        for path in (f"{KEY_DIR}/{KEY_NAME}", f"{KEY_DIR}/.{KEY_NAME}.Ab12Cd", f"{KEY_DIR}/backup.txt",
                     "secrets/redamon_vault.key", "secrets/other/file"):
            with self.subTest(path):
                self.assertEqual(_git("check-ignore", "-q", "--no-index", path).returncode, 0, f"{path} is not ignored")
        self.assertEqual(_git("check-ignore", "-q", "--no-index", f"{KEY_DIR}/.gitkeep").returncode, 1,
                         f"{KEY_DIR}/.gitkeep is ignored, so a fresh checkout would lack the folder")
        tracked = _git("ls-files", "-z", "--", "secrets").stdout.decode().split("\0")
        tracked = [name for name in tracked if name]
        self.assertIn(f"{KEY_DIR}/.gitkeep", tracked)
        self.assertEqual([name for name in tracked if posixpath.basename(name) != ".gitkeep"], [],
                         "under secrets/ only the folders' .gitkeep files are committed")

    def test_the_key_folder_is_in_no_build_context(self) -> None:
        # Most images build from the repository root (`context: .`): the key would reach the daemon
        # with every build, and an image whose Dockerfile copies the root would carry it.
        roots = [spec.get("build", {}).get("context") for spec in _load(COMPOSE)["services"].values()
                 if isinstance((spec or {}).get("build"), dict)]
        self.assertIn(".", roots)
        lines = {line.strip() for line in (REPO / ".dockerignore").read_text().splitlines()}
        self.assertTrue({"secrets/", "secrets", "/secrets/", "secrets/**"} & lines, ".dockerignore must exclude secrets/")

    def test_redamon_sh_never_writes_the_key_into_env(self) -> None:
        # .env reaches the agent through its env_file: a key appended there would be the agent's too.
        script = (REPO / "redamon.sh").read_text()
        self.assertNotRegex(script, r"REDAMON_VAULT_KEY=")
        for example in (REPO / ".env.example", REPO / "tooling/deploy/single-host/.env.example"):
            self.assertNotRegex(example.read_text(), KEY_NAMES, f"{example.name} names the vault key")

    def test_only_the_vault_module_reads_the_variable(self) -> None:
        webapp = REPO / "webapp"
        readers = sorted(
            str(p.relative_to(REPO)) for root in (webapp / "src", webapp / "scripts") for p in _source_files(root)
            if "REDAMON_VAULT_KEY" in p.read_text(errors="replace")
            and not re.search(r"\.test\.tsx?$", p.name) and "__testing__" not in p.parts)
        self.assertEqual(readers, [THE_READER])

    def test_no_other_image_names_the_key(self) -> None:
        named = sorted(
            str(p.relative_to(REPO)) for top in OTHER_IMAGES if (REPO / top).is_dir()
            for p in _source_files(REPO / top) if KEY_NAMES.search(p.read_text(errors="replace")))
        self.assertEqual(named, [])


if __name__ == "__main__":
    unittest.main()
