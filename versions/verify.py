#!/usr/bin/env python3
"""Check that what is in the code, and what is built and running, is what versions/pins.json says.

    ./versions/verify.py               every check below
    ./versions/verify.py --static      only the checks that need no Docker (the unit gate runs these)
    ./versions/verify.py --tag pinned  inspect redamon-*:pinned instead of :latest

Static:
  pins      every site of every pin carries the pinned value         (versions/sync.py --check)
  floating  no version is resolved at build or run time              (versions/floating.py)
  locks     every lock exists, is hashed, has no VCS line, and covers every
            requirement its intent files name; the npm locks match their pins
  plugins   an installed Core plugin's images float no version, and carry the values
            of its own pins.json
Docker:
  images    each built image's installed Python packages are exactly its locks
  kali      the Kali image's apt drift file is empty (Kali's archive cannot be pinned)
  baked     the files the recon and broker images bake, and the running broker's, are
            this checkout's: a scan runs the checkout's recon code on them
  pulled    the pinned service and tool images are present, and every running
            container of a pinned service runs its pinned digest

Exit status 1 when a check fails. An image that is not built, or a service image not
pulled yet, is reported and does not fail the run: install and update build and pull them.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import floating  # noqa: E402
import sync  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PINS = ROOT / "versions" / "pins.json"
CORE_PLUGINS = ROOT / "core-plugins"

_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_LOCK_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s\\;]+)", re.M)


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def lock_pins(text: str) -> dict[str, str]:
    return {norm(m.group(1)): m.group(2) for m in _LOCK_PIN.finditer(text)}


def intent_names(path: Path) -> set[str]:
    names = set()
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if " @ " in line:  # a VCS requirement: installed --no-deps by its Dockerfile, stripped from the lock
            continue
        m = _REQ_NAME.match(line)
        if m:
            names.add(norm(m.group(1)))
    return names


class Report:
    def __init__(self) -> None:
        self.failed = 0

    def ok(self, check: str, msg: str) -> None:
        print(f"  OK    {check:9} {msg}")

    def note(self, check: str, msg: str) -> None:
        print(f"  NOTE  {check:9} {msg}")

    def fail(self, check: str, msg: str) -> None:
        self.failed += 1
        print(f"  FAIL  {check:9} {msg}")


def check_static(r: Report) -> None:
    problems = sync.run(write=False)
    for p in problems:
        r.fail("pins", str(p))
    if not problems:
        r.ok("pins", f"all sites of {len(sync.load()['pins'])} pins match")

    findings = floating.scan()
    for f in findings:
        r.fail("floating", str(f))
    if not findings:
        r.ok("floating", "no floating version reference")

    doc = json.loads(PINS.read_text())
    bad = 0
    for name, spec in doc["locks"].items():
        path = ROOT / spec["out"]
        if not path.exists():
            r.fail("locks", f"{name}: {spec['out']} is missing (./versions/lock.py {name})")
            bad += 1
            continue
        text = path.read_text()
        if not text.startswith("# "):
            r.fail("locks", f"{name}: {spec['out']} has no header: it was not written by versions/lock.py")
            bad += 1
        if "--hash=sha256:" not in text:
            r.fail("locks", f"{name}: {spec['out']} has no hashes")
            bad += 1
        if re.search(r"^\S+ @ (git\+|https?://)", text, re.M):
            r.fail("locks", f"{name}: {spec['out']} has a VCS line, which --require-hashes refuses")
            bad += 1
        locked = lock_pins(text)
        for rel in spec.get("in", []):
            missing = sorted(intent_names(ROOT / rel) - set(locked))
            if missing:
                r.fail("locks", f"{name}: {rel} names {', '.join(missing)}, which {spec['out']} does not lock "
                                f"(./versions/lock.py {name})")
                bad += 1
    for pin_id, pkg_dir in (("npm:retire", "scanners/supply_chain_analyzer/retire"),
                            ("npm:promptfoo", "scanners/ai_attack_surface_scan/promptfoo")):
        want = doc["pins"][pin_id]["values"]["version"]
        pkg = pin_id.split(":", 1)[1]
        lock = json.loads((ROOT / pkg_dir / "package-lock.json").read_text())
        got = lock.get("packages", {}).get(f"node_modules/{pkg}", {}).get("version")
        if got != want:
            r.fail("locks", f"{pkg_dir}/package-lock.json has {pkg} {got}, pins.json says {want} "
                            f"(regenerate the lock: docs/readmes/README.VERSIONS.md)")
            bad += 1
    if not bad:
        r.ok("locks", f"{len(doc['locks'])} Python locks and 2 npm locks are complete and hashed")

    kali_lock = ROOT / "mcp/kali-sandbox/kali-packages.lock"
    if not [l for l in kali_lock.read_text().splitlines() if l and not l.startswith("#")]:
        r.note("locks", "mcp/kali-sandbox/kali-packages.lock lists no package yet (./versions/kali_packages.sh)")


def check_plugins(r: Report) -> None:
    """The plugins built into this checkout, by the same rules. Their pins stay in their own folder."""
    record = CORE_PLUGINS / "installed.json"
    for plugin in json.loads(record.read_text())["plugins"] if record.exists() else []:
        folder = CORE_PLUGINS / plugin["id"]
        found = [str(f) for path in sorted(folder.rglob("Dockerfile*"))
                 for f in floating.scan_dockerfile(path.relative_to(ROOT).as_posix(), path.read_text())]
        pins = folder / "pins.json"
        if pins.exists():
            found += [f"{plugin['id']}/pins.json: {p}" for p in sync.run(False, pins, folder)]
        for problem in found:
            r.fail("plugins", problem)
        if not found:
            r.ok("plugins", f"{plugin['id']} {plugin['version']} floats no version")


def _docker(*args: str, input: bytes | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, input=input, timeout=timeout)


def _image_exists(ref: str) -> bool:
    return _docker("image", "inspect", ref).returncode == 0


# Runs inside the image, so environment markers are evaluated by the image's own
# interpreter (pip's vendored `packaging`) and nothing is installed. Reads the lock
# on stdin, prints {"drift": [...], "torch": "<version>|null"}.
_IN_IMAGE = r"""
import json, re, sys
from importlib import metadata
from pip._vendor.packaging.markers import Marker
from pip._vendor.packaging.utils import canonicalize_name
drift = []
for line in sys.stdin.read().splitlines():
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s\\;]+)\s*(?:;\s*([^\\]+?))?\s*\\?$", line)
    if not m:
        continue
    name, ver, marker = m.groups()
    if marker and not Marker(marker).evaluate():
        continue
    try:
        got = metadata.version(name)
    except metadata.PackageNotFoundError:
        got = None
    if got is None or canonicalize_name(got) != canonicalize_name(ver) and got != ver:
        drift.append(f"{canonicalize_name(name)} {got or 'absent'} (lock {ver})")
try:
    torch = metadata.version("torch")
except metadata.PackageNotFoundError:
    torch = None
print(json.dumps({"drift": drift, "torch": torch}))
"""


def _compare(image: str, python: str, lock_text: str) -> dict | None:
    proc = _docker("run", "--rm", "-i", "--network", "none", "--entrypoint", python, image, "-c", _IN_IMAGE,
                   input=lock_text.encode())
    if proc.returncode != 0:
        return None
    return json.loads(proc.stdout.decode().strip().splitlines()[-1])


def check_images(r: Report, tag: str) -> None:
    doc = json.loads(PINS.read_text())
    for image, envs in doc["images"].items():
        ref = image.rsplit(":", 1)[0] + ":" + tag
        if not _image_exists(ref):
            r.note("images", f"{ref} is not built")
            continue
        for python, lock_names in envs:
            names, drift, i = list(lock_names), [], 0
            while i < len(names):
                lname = names[i]
                i += 1
                spec = doc["locks"].get(lname)
                if spec is None:
                    r.fail("images", f"{ref}: {python} would be checked against {lname}, which has no lock")
                    continue
                res = _compare(ref, python, (ROOT / spec["out"]).read_text())
                if res is None:
                    r.fail("images", f"{ref}: could not read the packages of {python}")
                    break
                drift += res["drift"]
                # The KB packages are optional (--kbase); when torch is there, its variant names the lock.
                if image.startswith("redamon-agent:") and lname == "agent" and res["torch"]:
                    names.append(f"agent-kb-{res['torch'].partition('+')[2] or 'cpu'}")
            if drift:
                r.fail("images", f"{ref} {python}: {len(drift)} packages differ from {', '.join(names)}: "
                                 + "; ".join(drift[:8]) + (" ..." if len(drift) > 8 else "")
                                 + "  -> rebuild the image")
            else:
                r.ok("images", f"{ref} {python} matches {', '.join(names)}")


def check_kali(r: Report, tag: str) -> None:
    ref = f"redamon-kali-sandbox:{tag}"
    if not _image_exists(ref):
        return
    proc = _docker("run", "--rm", "--network", "none", "--entrypoint", "cat", ref, "/etc/redamon/kali-apt-drift.txt")
    if proc.returncode != 0:
        r.note("kali", f"{ref} has no drift file: it was built before the pins")
        return
    lines = [l for l in proc.stdout.decode().splitlines() if l.strip() and not l.startswith("#")]
    if lines:
        r.note("kali", f"{ref}: {len(lines)} Kali packages differ from kali-packages.lock "
                       f"(Kali's archive moved; review with ./redamon.sh versions --kali-drift)")
    else:
        r.ok("kali", f"{ref} installs exactly kali-packages.lock")


# Files an image bakes that this checkout's code runs against. A scan runs the recon code
# mounted from the checkout on the recon image's entrypoint and packages, and the broker's
# broker.py decides which tool images that code may run; one built from other code fails
# scans (a refused tool image, a pull of a retired tag). The package check above sees
# neither: the entrypoint is no package, and the broker (stdlib only) has no lock.
# redamon.sh's _stale_baked_services reads the same files, for update and status.
BAKED = (
    ("redamon-recon", "/app/entrypoint.sh", "recon/entrypoint.sh"),
    ("redamon-recon", "/app/.image-inputs/requirements.lock", "recon/requirements.lock"),
    ("redamon-docker-broker", "/app/broker.py", "services/docker_broker/broker.py"),
)
BROKER_CONTAINER = "redamon-docker-broker"


def _read_out(source: str, path: str) -> bytes | None:
    """One file out of a container, created or running, or None when it has none."""
    proc = _docker("cp", f"{source}:{path}", "-")
    if proc.returncode != 0:
        return None
    try:
        with tarfile.open(fileobj=io.BytesIO(proc.stdout)) as tar:
            member = next((m for m in tar.getmembers() if m.isfile()), None)
            return tar.extractfile(member).read() if member else None
    except tarfile.TarError:
        return None


def _compare_baked(r: Report, label: str, source: str, files: list[tuple[str, str]]) -> None:
    for inside, rel in files:
        got = _read_out(source, inside)
        if got is None:
            r.note("baked", f"{label} has no {inside}: it was built before that file was baked in")
        elif got != (ROOT / rel).read_bytes():
            r.fail("baked", f"{label} was built from another {rel} than this checkout's "
                            f"-> ./redamon.sh update rebuilds it")
        else:
            r.ok("baked", f"{label} {inside} is this checkout's {rel}")


def check_baked(r: Report, tag: str) -> None:
    by_image: dict[str, list[tuple[str, str]]] = {}
    for image, inside, rel in BAKED:
        by_image.setdefault(image, []).append((inside, rel))
    for image, files in by_image.items():
        ref = f"{image}:{tag}"
        if not _image_exists(ref):
            r.note("baked", f"{ref} is not built")
            continue
        # --pull never: the image is built here, never looked up on a registry by its name.
        proc = _docker("create", "--pull", "never", ref)
        cid = proc.stdout.decode().strip()
        if proc.returncode != 0 or not cid:
            r.note("baked", f"{ref}: could not read its files (docker create failed)")
            continue
        try:
            _compare_baked(r, ref, cid, files)
        finally:
            _docker("rm", "-v", cid)
    # The running broker, not only its image: a rebuilt image changes nothing until
    # the container is recreated. Only for :latest, which is what the stack runs.
    if tag == "latest" and _docker("container", "inspect", BROKER_CONTAINER).returncode == 0:
        _compare_baked(r, f"the running {BROKER_CONTAINER} container", BROKER_CONTAINER,
                       [(inside, rel) for image, inside, rel in BAKED if image == "redamon-docker-broker"])


def check_pulled(r: Report) -> None:
    doc = json.loads(PINS.read_text())
    wanted: dict[str, str] = {}
    for pin_id, pin in doc["pins"].items():
        if pin["kind"] != "image":
            continue
        repo = pin["track"].split()[1].rsplit(":", 1)[0]
        wanted[repo] = pin["values"]["digest"]
    missing = [repo for repo, d in wanted.items() if not _image_exists(f"{repo}@{d}")]
    present = len(wanted) - len(missing)
    r.ok("pulled", f"{present}/{len(wanted)} pinned service and tool images are present")
    if missing:
        r.note("pulled", "not pulled yet (pulled on first use or by install/update): "
                         + ", ".join(m.rsplit("/", 1)[-1] for m in missing))
    project = _compose_project()
    proc = _docker("ps", "--filter", f"label=com.docker.compose.project={project}",
                   "--format", "{{.Names}}\t{{.Image}}\t{{.ID}}")
    if proc.returncode != 0:
        return
    checked = 0
    for line in proc.stdout.decode().splitlines():
        name, image, cid = line.split("\t")
        repo = image.split("@", 1)[0]
        if ":" in repo.rsplit("/", 1)[-1]:
            repo = repo.rsplit(":", 1)[0]
        if repo not in wanted:
            continue
        checked += 1
        if wanted[repo] in image:
            continue
        # Created from a tag before the pins: fine if that tag pulled the pinned bytes.
        image_id = _docker("inspect", "-f", "{{.Image}}", cid).stdout.decode().strip()
        digests = _docker("image", "inspect", "-f", "{{json .RepoDigests}}", image_id).stdout.decode()
        if wanted[repo] in digests:
            r.note("pulled", f"{name} was created from {image}, which is the pinned digest; "
                             f"the next ./redamon.sh up recreates it under the pinned name")
        else:
            r.fail("pulled", f"{name} runs {image}, not its pinned digest -> ./redamon.sh up recreates it")
    r.ok("pulled", f"{checked} running containers of pinned services checked (compose project {project})")


def _compose_project() -> str:
    """The compose project RedAmon's containers carry, resolved as redamon.sh's compose_project_name does."""
    import os
    if os.environ.get("COMPOSE_PROJECT_NAME"):
        return os.environ["COMPOSE_PROJECT_NAME"]
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            if line.startswith("COMPOSE_PROJECT_NAME="):
                value = line.split("=", 1)[1].strip().strip("'\"")
                if value:
                    return value
    return re.sub(r"[^a-z0-9_-]", "", ROOT.name.lower()) or "redamon"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--static", action="store_true", help="only the checks that need no Docker")
    ap.add_argument("--tag", default="latest", help="tag of the redamon-* images to inspect (default: latest)")
    a = ap.parse_args()
    r = Report()
    print("Static checks")
    check_static(r)
    check_plugins(r)
    if not a.static:
        if not shutil.which("docker") or _docker("info").returncode != 0:
            r.fail("docker", "Docker is not reachable: run with --static, or start Docker")
        else:
            print("Built images")
            check_images(r, a.tag)
            check_kali(r, a.tag)
            check_baked(r, a.tag)
            print("Pulled images and running containers")
            check_pulled(r)
    print(f"\n{'FAILED: ' + str(r.failed) + ' check(s)' if r.failed else 'All version checks passed.'}")
    return 1 if r.failed else 0


if __name__ == "__main__":
    sys.exit(main())
