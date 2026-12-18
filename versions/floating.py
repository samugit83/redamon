#!/usr/bin/env python3
"""Find a version RedAmon would resolve at build or run time instead of reading it from a pin.

    ./versions/floating.py          list every floating reference, exit 1 if there is one

The rules are the ways a version has floated in this repository before: a base image
by tag, a compose image by tag, a tool image `:latest` in code, `go install @latest`,
an unhashed `pip install`, an `npm install` without a lock, a `gem install` without
`-v`, a `releases/latest` download, a `git clone` built from a branch head, and a
Debian `apt-get install` that reads today's archive instead of the snapshot.

What is deliberately out of scope is listed in EXEMPT_PATHS and in ALLOWED (each with
its reason), and documented in docs/readmes/README.VERSIONS.md: the Kali archive,
which keeps no history, the apk index of the Alpine builder stages, the runtime data feeds,
and the GVM images, whose registry deletes an old digest.
"""
from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Not built or pulled by install/update: deliberately vulnerable test targets,
# the separate plugins repository, the wiki, and recorded fixtures of old releases.
EXEMPT_PATHS = ("testing/guinea_pigs/", "redamon-plugins/", "redamon.wiki/", "tests/fixtures/", "_local/")

# (path, substring of the line) -> why it may stay
ALLOWED: dict[tuple[str, str], str] = {
    ("mcp/kali-sandbox/Dockerfile", "apt-get"):
        "Kali's archive keeps no history; the installed set is recorded in kali-packages.lock and drift is "
        "reported at build time (/etc/redamon/kali-apt-drift.txt, STRICT_PINS=true makes it fatal)",
    ("mcp/kali-sandbox/Dockerfile", "pip install --no-cache-dir --no-deps -e ."):
        "GraphQLmap from its pinned clone; its dependencies come from venv.lock",
    ("services/plugin_runner/Dockerfile", "pip install"):
        "installs the plugin runner from its own source tree with no third-party dependencies",
    ("webapp/Dockerfile", "npm install --no-save"):
        "prisma and bcryptjs at the exact versions read from the webapp's package-lock.json",
    ("agentic/Dockerfile", "pip install --no-cache-dir torch --index-url"):
        "only for a TORCH_CUDA_INDEX_URL of the operator's own, which has no lock; the build warns",
    ("agentic/Dockerfile", "pip install --no-cache-dir -r requirements-kb.txt"):
        "the same custom-index fallback",
    ("webapp/src/lib/trufflehogSources.ts", "docker save myimage:latest"):
        "an example command shown to the user",
    **{(compose, "image: registry.community.greenbone.net/community/"):
        "Greenbone's registry publishes no version tags and deletes a digest once its tag moves on, "
        "within days for the daily feed images (#271); pins.json lists them as floating-image, so both "
        "compose files name the same tag"
       for compose in ("docker-compose.yml", "scanners/gvm_scan/docker-compose.yml")},
}


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    text: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.rule}: {self.text.strip()[:160]}"


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\n")
    return [p for p in out if p and not p.startswith(EXEMPT_PATHS) and (ROOT / p).is_file()]


def _allowed(path: str, line: str) -> bool:
    return any(path == p and s in line for (p, s) in ALLOWED)


def instructions(text: str) -> list[tuple[int, str]]:
    """Dockerfile instructions with their continuation lines joined, and their first line number."""
    out, buf, start = [], [], 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            start = n
        if line.lstrip().startswith("#"):
            continue
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        out.append((start, " ".join(buf)))
        buf = []
    if buf:
        out.append((start, " ".join(buf)))
    return out


_FROM = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.I)
_DIGEST = "@sha256:"
_GIT_COMMIT = re.compile(r"\b[0-9a-f]{40}\b")
_PIP_PINNED = ("--require-hashes", "--no-deps", "pip==", "--upgrade pip==")


def _shell_commands(instr: str) -> list[str]:
    return [c.strip() for c in re.split(r"&&|\|\||;", instr) if c.strip()]


def scan_dockerfile(path: str, text: str) -> list[Finding]:
    found: list[Finding] = []
    stages: set[str] = set()
    stage_has_snapshot = False
    stage_debian = False
    instrs = instructions(text)
    # The last FROM starts the stage that ships. Alpine's index drops old versions, so
    # an apk package cannot be pinned: apk is allowed only in a builder stage, whose
    # packages never reach the image (README.VERSIONS.md section 5).
    # A stage built FROM an earlier stage carries that stage's apk packages with it.
    final_from = max((n for n, i in instrs if _FROM.match(i)), default=0)
    ran_apk: dict[str, bool] = {}
    current, current_apk = "", False
    for n, instr in instrs:
        m = _FROM.match(instr)
        if m:
            ref, alias = m.group(1), m.group(2)
            if ref not in stages and ref != "scratch" and _DIGEST not in ref:
                found.append(Finding(path, n, "base image by tag", instr))
            if current:
                ran_apk[current] = current_apk
            current, current_apk = alias or "", ref in stages and ran_apk.get(ref, False)
            if n == final_from and current_apk:
                found.append(Finding(path, n, "apk in the stage that ships (Alpine packages cannot be pinned)", instr))
            if alias:
                stages.add(alias)
            stage_has_snapshot = False
            stage_debian = not any(k in ref for k in ("alpine", "kali"))
            continue
        if "DEBIAN_SNAPSHOT" in instr and "snapshot.debian.org" in instr:
            stage_has_snapshot = True
        if not instr.upper().startswith("RUN"):
            continue
        for cmd in _shell_commands(instr):
            if _allowed(path, cmd):
                continue
            if re.search(r"\bgo install\b.*@latest\b", cmd):
                found.append(Finding(path, n, "go install @latest", cmd))
            if re.search(r"\bpip3? install\b", cmd) and not any(k in cmd for k in _PIP_PINNED):
                found.append(Finding(path, n, "pip install without --require-hashes or --no-deps", cmd))
            if re.search(r"\bnpm (install|i)\b", cmd):
                pkgs = [w for w in cmd.split()[2:] if not w.startswith("-")]
                if not pkgs or any("@" not in p.lstrip("@") for p in pkgs):
                    found.append(Finding(path, n, "npm install without a lock or exact versions (use npm ci)", cmd))
            if re.search(r"\bgem install\b", cmd) and " -v " not in f" {cmd} ":
                found.append(Finding(path, n, "gem install without -v", cmd))
            if "/releases/latest" in cmd or "/latest/download" in cmd:
                found.append(Finding(path, n, "download of the latest release", cmd))
            if re.search(r"\bapt-get install\b", cmd) and stage_debian and not stage_has_snapshot \
                    and not _allowed(path, "apt-get"):
                found.append(Finding(path, n, "Debian apt without the snapshot archive", cmd))
            if re.search(r"\bapk (add|upgrade)\b", cmd) and not _allowed(path, "apk"):
                current_apk = True
            if re.search(r"\bapk (add|upgrade)\b", cmd) and n > final_from and not _allowed(path, "apk"):
                found.append(Finding(path, n, "apk in the stage that ships (Alpine packages cannot be pinned)", cmd))
        if "git clone" in instr and not _allowed(path, "git clone"):
            if not _GIT_COMMIT.search(instr) and "${" not in instr.split("git clone", 1)[1]:
                found.append(Finding(path, n, "git clone built from a branch head (check out a commit)", instr))
    return found


_COMPOSE_IMAGE = re.compile(r"^\s*image:\s*[\"']?([^\"'\s#]+)")
_LOCAL_BUILD = re.compile(r"^(\$\{[A-Z_]+:-)?redamon-[a-z0-9-]+(:[a-z0-9._-]+)?\}?$")


def scan_compose(path: str, text: str) -> list[Finding]:
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        m = _COMPOSE_IMAGE.match(line)
        if not m:
            continue
        ref = m.group(1)
        if _LOCAL_BUILD.match(ref) or _DIGEST in ref or _allowed(path, line):
            continue
        found.append(Finding(path, n, "compose image by tag", line))
    return found


# A pulled image named by :latest (or by no tag at all after `docker pull|run`) in code.
# RedAmon's own images (redamon-*) are built from the pinned Dockerfiles, so their tag is local.
_LATEST_REF = re.compile(r"(?<![\w./-])(?!redamon-)[a-z0-9][a-z0-9.-]*(?:/[a-z0-9._-]+)*:latest\b")
_CODE_EXT = (".py", ".sh", ".ts", ".tsx", ".js", ".mjs", ".yaml", ".yml", ".json", ".toml")


def _is_test_or_doc(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return ("/tests/" in f"/{path}" or "/test/" in f"/{path}" or name.startswith("test_")
            or name.endswith(("_test.sh", ".test.ts", ".test.tsx", ".md", ".lock"))
            or name in ("package-lock.json", "pins.json") or path.startswith("docs/")
            or path == "versions/floating.py")


def scan_code(path: str, text: str) -> list[Finding]:
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith(("#", "//", "*")):
            continue
        for m in _LATEST_REF.finditer(line):
            if _allowed(path, line):
                continue
            found.append(Finding(path, n, f"image {m.group(0)} in code", line))
    return found


def scan(files: list[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for path in files if files is not None else tracked_files():
        name = path.rsplit("/", 1)[-1]
        try:
            text = (ROOT / path).read_text()
        except (UnicodeDecodeError, OSError):
            continue
        if name.startswith("Dockerfile"):
            findings += scan_dockerfile(path, text)
        elif re.match(r"docker-compose[^/]*\.ya?ml$", name):
            findings += scan_compose(path, text)
        if (name.endswith(_CODE_EXT) or name == "redamon.sh") and not _is_test_or_doc(path) \
                and "node_modules/" not in path:
            findings += scan_code(path, text)
    return findings


def main() -> int:
    findings = scan()
    for f in findings:
        print(f"FLOATING {f}")
    if not findings:
        print("floating: no floating version reference outside the documented exemptions")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
