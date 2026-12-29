"""The version pins: versions/pins.json and the tools that keep the code equal to it.

Every image, tool, download and lock that install or update uses is fixed in this
checkout (docs/readmes/README.VERSIONS.md). Covered here, hermetically:

  - every site of every pin carries the pinned value (versions/sync.py --check), and
    sync.py rewrites a site, and only a site, when a value moves;
  - nothing resolves a version at build or run time (versions/floating.py), with each
    rule proven on a planted violation so a scanner that matches nothing turns red;
  - every digest the build or the stack names is one pins.json owns, so a new base
    image or service cannot be added without a pin;
  - every lock exists, is hashed and covers its intent (versions/verify.py --static);
  - lock.py's pin references, VCS stripping and header handling.

Run (root-agent section, agent image):
  python -m pytest tests/test_versions_pins.py -q
"""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
VERSIONS = REPO / "versions"
PINS = json.loads((VERSIONS / "pins.json").read_text())


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"versions_{name}", VERSIONS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # a @dataclass looks its module up while the class is built
    sys.path.insert(0, str(VERSIONS))
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(str(VERSIONS))
    return mod


sync = _load("sync")
floating = _load("floating")
lock = _load("lock")
verify = _load("verify")
report = _load("report")


# --------------------------------------------------------------------------- the tree


def test_every_site_carries_its_pinned_value():
    problems = sync.run(write=False)
    assert not problems, "\n".join(map(str, problems)) + "\n-> ./versions/sync.py writes pins.json's values"


def test_nothing_floats():
    findings = floating.scan()
    assert not findings, "\n".join(map(str, findings))


def test_the_static_verification_passes(capsys):
    r = verify.Report()
    verify.check_static(r)
    assert r.failed == 0, capsys.readouterr().out


def test_every_pin_is_described():
    groups = set(report.GROUP_ORDER)
    for pin_id, pin in PINS["pins"].items():
        for key in ("kind", "group", "what", "track", "values", "sites"):
            assert key in pin, f"{pin_id}: no {key}"
        assert pin["group"] in groups, f"{pin_id}: group {pin['group']!r} is not one report.py prints"
        assert pin["values"], f"{pin_id}: no values"
        assert pin["what"].strip() and pin["track"].strip(), pin_id
        for name in sync._PLACEHOLDER.findall(" ".join(s["match"] for s in pin["sites"])):
            assert name in pin["values"], f"{pin_id}: a site names {{{name}}}, which has no value"


# Pins with no site: their value is read by lock.py (a lock's `extra`), not written into a file.
_VALUE_ONLY = {"pip:torch-cpu", "pip:torch-cu124"}


def test_a_pin_without_a_site_is_read_by_a_lock():
    used = " ".join(" ".join(spec.get("extra", [])) for spec in PINS["locks"].values())
    for pin_id, pin in PINS["pins"].items():
        if pin["sites"]:
            continue
        assert pin_id in _VALUE_ONLY, f"{pin_id} has no site and is not a known value-only pin"
        assert "{" + pin_id + "." in used, f"{pin_id} is value-only but no lock reads it"


def _owned_digests() -> set[str]:
    return {v for pin in PINS["pins"].values() for k, v in pin["values"].items() if k == "digest"}


def test_every_digest_the_build_and_the_stack_name_is_owned_by_a_pin():
    owned = _owned_digests()
    unowned = []
    for path in floating.tracked_files():
        name = path.rsplit("/", 1)[-1]
        if not (name.startswith("Dockerfile") or re.match(r"docker-compose[^/]*\.ya?ml$", name)
                or path in {"recon/project_settings.py", "services/docker_broker/broker.py", "redamon.sh",
                            "recon/helpers/docker_helpers.py", "recon_orchestrator/local_llm_manager.py"}):
            continue
        text = (REPO / path).read_text()
        for m in re.finditer(r"[a-z0-9./_-]+@(sha256:[0-9a-f]{64})", text):
            if m.group(1) not in owned:
                unowned.append(f"{path}: {m.group(0)}")
    assert not unowned, "add a pin to versions/pins.json for:\n" + "\n".join(unowned)


GREENBONE = "registry.community.greenbone.net/community/"


def test_no_greenbone_image_is_pinned_by_digest():
    # Greenbone's registry has no version tags and deletes a digest once its tag moves
    # on: the digests pinned in 8.0.5 were gone within days and every GVM pull failed (#271).
    digests = []
    for path in floating.tracked_files():
        if re.match(r"docker-compose[^/]*\.ya?ml$", path.rsplit("/", 1)[-1]):
            digests += [f"{path}: {m.group(0)}" for m in
                        re.finditer(re.escape(GREENBONE) + r"[a-z0-9._-]+@sha256:", (REPO / path).read_text())]
    assert not digests, "pull Greenbone images by tag (README.VERSIONS.md section 5):\n" + "\n".join(digests)
    gvm = {k: p for k, p in PINS["pins"].items() if p["group"] == "gvm"}
    assert len(gvm) == 12
    for pin_id, pin in gvm.items():
        assert pin["kind"] == "floating-image", pin_id
        assert pin["track"].endswith(":" + pin["values"]["tag"]), f"{pin_id}: track and tag differ"
        assert all(s["match"].startswith(GREENBONE) and s["match"].endswith(":{tag}") for s in pin["sites"]), pin_id


def test_the_greenbone_allowance_covers_only_greenbone_images_in_the_two_compose_files():
    line = f"    image: {GREENBONE}gvmd:stable\n"
    for path in ("docker-compose.yml", "scanners/gvm_scan/docker-compose.yml"):
        assert floating.scan_compose(path, line) == []
        assert floating.scan_code(path, f"    image: {GREENBONE}scap-data:latest\n") == []
        assert [f.rule for f in floating.scan_compose(path, "    image: postgres:16-alpine\n")] \
            == ["compose image by tag"]
    assert [f.rule for f in floating.scan_compose("docker-compose.dev.yml", line)] == ["compose image by tag"]


def test_the_report_marks_a_floating_image_as_not_pinned():
    assert report.short(PINS["pins"]["image:gvm:gvmd"]) == "gvmd:stable (not pinned)"


def test_every_debian_dockerfile_reads_the_snapshot_pin():
    pin = PINS["pins"]["apt:debian-snapshot"]
    listed = {s["file"]: s.get("count", 1) for s in pin["sites"]}
    found = {}
    for path in floating.tracked_files():
        if path.rsplit("/", 1)[-1].startswith("Dockerfile"):
            n = (REPO / path).read_text().count("ARG DEBIAN_SNAPSHOT=")
            if n:
                found[path] = n
    assert found == listed, "apt:debian-snapshot's sites must name every stage that declares it"


def test_the_images_section_names_real_locks_and_compose_images():
    compose = "".join((REPO / name).read_text() for name in ("docker-compose.yml", "docker-compose.core-updater.yml"))
    for image, envs in PINS["images"].items():
        assert image.split(":")[0] in compose, f"{image} is not an image our compose files build"
        for _python, names in envs:
            for name in names:
                assert name in PINS["locks"], f"{image}: no lock named {name}"


def test_the_in_image_check_is_valid_python():
    compile(verify._IN_IMAGE, "verify._IN_IMAGE", "exec")


# --------------------------------------------------------------------------- sync.py


def _mini_repo(tmp_path: Path, pins: dict, files: dict[str, str]) -> Path:
    (tmp_path / "versions").mkdir()
    shutil.copy(VERSIONS / "sync.py", tmp_path / "versions" / "sync.py")
    (tmp_path / "versions" / "pins.json").write_text(json.dumps({"pins": pins}))
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    spec = importlib.util.spec_from_file_location(f"mini_sync_{tmp_path.name}", tmp_path / "versions" / "sync.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64


def test_sync_rewrites_only_the_sites(tmp_path):
    pins = {
        "image:x": {"values": {"digest": D2}, "sites": [{"file": "Dockerfile", "match": "FROM x:1@{digest}", "count": 2}]},
        "dl:tool": {"values": {"version": "1.5.0", "sha256_amd64": "b" * 64},
                    "sites": [{"file": "Dockerfile", "match": "tool-{version}-${ARCH}.tgz"},
                              {"file": "Dockerfile", "match": "amd64) sha={sha256_amd64}"}]},
    }
    df = (f"FROM x:1@{D1} AS a\nFROM x:1@{D1}\nRUN curl tool-1.4.0-${{ARCH}}.tgz \\\n"
          f"    && case $a in amd64) sha={'a' * 64} ;; esac\n# FROM y:1@{D1} stays\n")
    mod = _mini_repo(tmp_path, pins, {"Dockerfile": df})
    problems = mod.run(write=False)
    assert len(problems) == 4 and all("pins.json says" in str(p) for p in problems)
    assert (tmp_path / "Dockerfile").read_text() == df, "--check changes nothing"
    assert mod.run(write=True) == []
    out = (tmp_path / "Dockerfile").read_text()
    assert out.count(f"FROM x:1@{D2}") == 2 and "tool-1.5.0-${ARCH}.tgz" in out and f"sha={'b' * 64}" in out
    assert f"# FROM y:1@{D1} stays" in out, "a line no site matches is left alone"
    assert mod.run(write=False) == []


def test_sync_reports_a_missing_site_and_a_wrong_count(tmp_path):
    pins = {"a": {"values": {"version": "2"}, "sites": [{"file": "f.txt", "match": "a=={version}", "count": 2},
                                                         {"file": "f.txt", "match": "b=={version}"},
                                                         {"file": "gone.txt", "match": "a=={version}"}]}}
    mod = _mini_repo(tmp_path, pins, {"f.txt": "a==2\n"})
    msgs = " | ".join(map(str, mod.run(write=False)))
    assert "1 matches" in msgs and "expected 2" in msgs
    assert "no line matches 'b=={version}'" in msgs
    assert "gone.txt: file not found" in msgs


def test_a_shell_variable_is_never_a_placeholder():
    regex, names = sync.compile_match("go{version}.linux-${arch}.tar.gz")
    assert names == ["version"]
    assert regex.search("go1.25.7.linux-${arch}.tar.gz").group("version") == "1.25.7"


# --------------------------------------------------------------------------- lock.py


def test_lock_extra_reads_its_values_from_the_pins():
    pins = {"git:x": {"values": {"commit": "c" * 40}}}
    assert lock.expand("x @ git+https://h/x.git@{git:x.commit}", pins) == f"x @ git+https://h/x.git@{'c' * 40}"
    with pytest.raises(SystemExit):
        lock.expand("{git:x.version}", pins)


def test_lock_strips_vcs_lines_with_their_comments():
    text = ("a==1 \\\n    --hash=sha256:" + "a" * 64 + "\n    # via -r req.txt\n"
            "b @ git+https://h/b.git@" + "b" * 40 + "\n    # via -r req.txt\n"
            "c==3 \\\n    --hash=sha256:" + "c" * 64 + "\n")
    out = lock.strip_vcs(text)
    assert "git+" not in out and out.count("==") == 2 and "c==3" in out


def test_lock_reads_a_lock_without_its_header():
    assert lock.body_of("# Locked by x\n# change the intent\na==1\n") == "a==1\n"


def test_lock_adds_pypi_hashes_to_a_package_mirrored_on_the_extra_index():
    mac, linux, cpu = "1" * 64, "2" * 64, "3" * 64
    body = ("markupsafe==3.0.3 \\\n    --hash=sha256:" + mac + "\n    # via jinja2\n"
            "torch==2.15.0+cpu \\\n    --hash=sha256:" + cpu + "\n    # via garak\n")
    asked = []

    def fetch(name, version):
        asked.append((name, version))
        return {mac, linux}

    out = lock.complete_hashes(body, fetch=fetch)
    assert out == ("markupsafe==3.0.3 \\\n    --hash=sha256:" + mac + " \\\n    --hash=sha256:" + linux
                   + "\n    # via jinja2\n"
                   "torch==2.15.0+cpu \\\n    --hash=sha256:" + cpu + "\n    # via garak\n")
    # a local version exists only on the extra index: PyPI is not asked
    assert asked == [("markupsafe", "3.0.3")]


def test_every_pytorch_index_lock_hashes_the_linux_markupsafe_wheel():
    # PyPI's markupsafe-3.0.3-cp312-cp312-manylinux2014_x86_64 wheel; the locks once held
    # only the macOS arm64 hash, and pip refused the Linux wheel the image installs.
    linux_cp312 = "d6dd0be5b5b189d31db7cda48b91d7e0a9795f31430b7f271219ab30f1d3ac9d"
    for name in ("ai-attack-garak", "ai-attack-pyrit", "ai-attack-giskard"):
        assert linux_cp312 in (REPO / PINS["locks"][name]["out"]).read_text(), name


def test_every_lock_carries_the_header_lock_py_writes():
    for name, spec in PINS["locks"].items():
        first = (REPO / spec["out"]).read_text().splitlines()[0]
        want = "# Frozen by versions/lock.py" if spec.get("frozen") else "# Locked by versions/lock.py"
        assert first.startswith(want + f" ({name}, Python {spec['python']})"), f"{spec['out']}: {first}"


# --------------------------------------------------------------------------- floating.py: each rule catches


def _df(text: str):
    return [f.rule for f in floating.scan_dockerfile("Dockerfile", text)]


DEB = 'ARG DEBIAN_SNAPSHOT=20260101T000000Z\nRUN sed -i "s|deb.debian.org|snapshot.debian.org/${DEBIAN_SNAPSHOT}|" /x\n'


@pytest.mark.parametrize("text, rule", [
    ("FROM python:3.11-slim\n", "base image by tag"),
    (f"FROM golang:1@{D1} AS b\nRUN go install github.com/x/y@latest\n", "go install @latest"),
    (f"FROM python:3@{D1}\n{DEB}RUN pip install requests\n", "pip install without --require-hashes or --no-deps"),
    (f"FROM node:22@{D1}\n{DEB}RUN npm install -g promptfoo\n", "npm install without a lock or exact versions (use npm ci)"),
    (f"FROM ruby:3@{D1}\n{DEB}RUN gem install bundler\n", "gem install without -v"),
    (f"FROM debian:12@{D1}\n{DEB}RUN curl -L https://github.com/x/y/releases/latest/download/y\n", "download of the latest release"),
    (f"FROM debian:12@{D1}\nRUN apt-get update && apt-get install -y curl\n", "Debian apt without the snapshot archive"),
    (f"FROM debian:12@{D1}\n{DEB}RUN git clone https://github.com/x/y /y && make -C /y\n",
     "git clone built from a branch head (check out a commit)"),
    (f"FROM golang:1@{D1} AS b\nRUN apk add --no-cache gcc\nFROM alpine:3@{D1}\nRUN apk add --no-cache curl\n",
     "apk in the stage that ships (Alpine packages cannot be pinned)"),
    (f"FROM alpine:3@{D1} AS base\nRUN apk add --no-cache curl\nFROM base\n",
     "apk in the stage that ships (Alpine packages cannot be pinned)"),
])
def test_each_dockerfile_rule_catches_its_violation(text, rule):
    assert rule in _df(text)


def test_the_pinned_forms_pass():
    # apk in a builder stage is allowed: only the binary it builds ships
    text = (f"FROM alpine:3@{D1} AS tools\nRUN apk add --no-cache git\n"
            f"FROM golang:1@{D1} AS build\nRUN go install github.com/x/y@v1.2.3\n"
            f"FROM build\nFROM python:3@{D1}\n{DEB}"
            "RUN apt-get update && apt-get install -y curl\n"
            "RUN pip install --no-cache-dir --require-hashes -r /tmp/r.lock && pip install --no-deps x==1\n"
            "RUN npm ci --omit=dev && npm install -g yarn@1.22.22\n"
            "RUN gem install bundler -v 4.1.1\n"
            f"RUN git clone https://github.com/x/y /y && git -C /y checkout {'a' * 40}\n")
    assert _df(text) == []


def test_compose_and_code_rules():
    assert [f.rule for f in floating.scan_compose("docker-compose.yml", "    image: postgres:16-alpine\n")] \
        == ["compose image by tag"]
    assert floating.scan_compose("docker-compose.yml",
                                 f"    image: postgres:16@{D1}\n    image: redamon-agent:latest\n"
                                 f"    image: ${{X:-redamon-recon:latest}}\n") == []
    code = 'IMG = "projectdiscovery/nuclei:latest"\nOK = "redamon-agent:latest"\n# "alpine:latest" in a comment\n'
    assert [f.text.strip() for f in floating.scan_code("x.py", code)] == ['IMG = "projectdiscovery/nuclei:latest"']


# --------------------------------------------------------------------------- baked files
# verify's `baked` check, with Docker faked: each image or container is a dict of the
# files it holds. The field report it covers: a broker and a recon image built from
# other code than the checkout, which the package check cannot see.


def _tar_of(name: str, data: bytes) -> bytes:
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _FakeDocker:
    def __init__(self, images: dict[str, dict[str, bytes]], containers: dict[str, dict[str, bytes]]):
        self.images, self.containers, self.calls, self.live = images, containers, [], set()

    def __call__(self, *args, input=None, timeout=300):
        import subprocess
        self.calls.append(args)
        out, rc = b"", 0
        if args[:2] == ("image", "inspect"):
            rc = 0 if args[2] in self.images else 1
        elif args[:2] == ("container", "inspect"):
            rc = 0 if args[2] in self.containers else 1
        elif args[0] == "create":
            ref = args[-1]
            cid = "cid-" + ref.split(":")[0]
            self.containers[cid] = self.images[ref]
            self.live.add(cid)
            out = cid.encode() + b"\n"
        elif args[0] == "cp":
            source, path = args[1].split(":", 1)
            files = self.containers.get(source, {})
            if path in files:
                out = _tar_of(path.rsplit("/", 1)[-1], files[path])
            else:
                rc = 1
        elif args[:2] == ("rm", "-v"):
            self.live.discard(args[2])
        return subprocess.CompletedProcess(args, rc, out, b"")


def _checkout(rel: str) -> bytes:
    return (REPO / rel).read_bytes()


def _current_images():
    recon = {"/app/entrypoint.sh": _checkout("recon/entrypoint.sh"),
             "/app/.image-inputs/requirements.lock": _checkout("recon/requirements.lock")}
    broker = {"/app/broker.py": _checkout("services/docker_broker/broker.py")}
    return ({"redamon-recon:latest": recon, "redamon-docker-broker:latest": broker},
            {"redamon-docker-broker": dict(broker)})


def _baked(monkeypatch, images, containers, tag="latest"):
    fake = _FakeDocker(images, containers)
    monkeypatch.setattr(verify, "_docker", fake)
    r = verify.Report()
    verify.check_baked(r, tag)
    return r, fake


def test_baked_files_of_this_checkout_pass(monkeypatch, capsys):
    r, fake = _baked(monkeypatch, *_current_images())
    out = capsys.readouterr().out
    assert r.failed == 0, out
    assert out.count("OK    baked") == 4, out
    assert not fake.live, "every container it created is removed"
    assert ("create", "--pull", "never", "redamon-recon:latest") in fake.calls


def test_a_recon_image_built_from_other_code_fails(monkeypatch, capsys):
    images, containers = _current_images()
    images["redamon-recon:latest"]["/app/entrypoint.sh"] += b"# older\n"
    r, fake = _baked(monkeypatch, images, containers)
    out = capsys.readouterr().out
    assert r.failed == 1, out
    assert "redamon-recon:latest was built from another recon/entrypoint.sh" in out
    assert "./redamon.sh update" in out
    assert not fake.live


def test_a_running_broker_from_other_code_fails_even_over_a_current_image(monkeypatch, capsys):
    images, containers = _current_images()
    containers["redamon-docker-broker"]["/app/broker.py"] = b"# the broker before the pins\n"
    r, _ = _baked(monkeypatch, images, containers)
    out = capsys.readouterr().out
    assert r.failed == 1, out
    assert "the running redamon-docker-broker container was built from another services/docker_broker/broker.py" in out


def test_an_image_from_before_the_lock_was_baked_is_a_note(monkeypatch, capsys):
    images, containers = _current_images()
    del images["redamon-recon:latest"]["/app/.image-inputs/requirements.lock"]
    r, _ = _baked(monkeypatch, images, containers)
    out = capsys.readouterr().out
    assert r.failed == 0, out
    assert "NOTE  baked     redamon-recon:latest has no /app/.image-inputs/requirements.lock" in out


def test_an_unbuilt_image_is_a_note_and_another_tag_skips_the_container(monkeypatch, capsys):
    images, containers = _current_images()
    containers["redamon-docker-broker"]["/app/broker.py"] = b"# other\n"
    r, fake = _baked(monkeypatch, {}, containers, tag="pinned")
    out = capsys.readouterr().out
    assert r.failed == 0, out
    assert "redamon-recon:pinned is not built" in out
    assert not any(c[:2] == ("container", "inspect") for c in fake.calls)
