"""A repository, a staging folder and a Docker of the test's own, for the updater's tests."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tooling/scripts"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

import gen_core_verify_vectors as vectors  # noqa: E402
from core_updater import install, overlay, verify  # noqa: E402
from core_updater.docker import DockerError  # noqa: E402
from core_updater.keys import Key, Keyring  # noqa: E402
from core_updater.state import State  # noqa: E402
from core_updater.status import Status  # noqa: E402
from core_updater.verify import Versions  # noqa: E402

# In the image they sit beside the code; here they are where the webapp's build writes them.
verify.SCHEMAS = REPO / "webapp/src/lib/corePlugins/schemas/json"

ID = vectors.ID
SOURCE = vectors.SOURCE
BASE_IMAGES = {"agent": "redamon-agent:latest", "recon": "redamon-recon:latest", "webapp": "redamon-webapp:latest"}


class Signer:
    def __init__(self, key_id: str) -> None:
        self.id = key_id
        self._key = Ed25519PrivateKey.generate()

    @property
    def public(self) -> bytes:
        return self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def sign(self, raw: bytes) -> bytes:
        return json.dumps({"keyId": self.id, "sig": vectors.b64(self._key.sign(raw))}).encode()


class FakeDocker:
    """Images by name, containers by service. The `fails_…` sets say what fails."""

    def __init__(self) -> None:
        self.images = {name: f"id-old-{service}" for service, name in BASE_IMAGES.items()}
        self.labels: dict[str, dict[str, str]] = {}
        self.services = {"recon-orchestrator", "agent", "webapp", "postgres"}
        self.plugin_containers: dict[str, str] = {}
        #: Networks and volumes by name, each with its plugin's id.
        self.networks: dict[str, str] = {}
        self.volumes: dict[str, str] = {}
        #: Volumes a container that is not the plugin's uses.
        self.volumes_in_use: set[str] = set()
        self.work: list[str] = []
        self.fails_to_build: set[str] = set()
        self.fails_to_start: set[str] = set()
        #: What `docker compose up` itself refuses, as for a mount or a user that is not there.
        self.fails_to_create: set[str] = set()
        self.fails_to_pull: set[str] = set()
        self.tag_fails = False
        self.fails_to_load = False
        #: How many times each of these still says that it runs.
        self.ends_after: dict[str, int] = {}
        #: As Docker's older image store: what is built again unchanged keeps its id.
        self.same_ids = False
        self.taken = {"agent", "recon-orchestrator", "webapp", "docker-broker", "core-staging", "redamon"}
        self.wrong_label = False
        self.ups: list[tuple[list[str], list[str], bool]] = []
        self.built_from: dict | None = None
        self._ids = 0
        self.removed_ids: set[str] = set()
        self.asked_to_remove: set[str] = set()

    def _new(self, name: str, labels: dict[str, str], content: bytes = b"") -> None:
        self._ids += 1
        made = hashlib.sha256(json.dumps(labels).encode() + content).hexdigest() if self.same_ids else self._ids
        self.images[name] = f"id-{made}"
        self.labels[self.images[name]] = labels

    def image_id(self, image: str) -> str | None:
        return self.images.get(image)

    def pull(self, image: str) -> bool:
        if image in self.fails_to_pull:
            return False
        self._new(image, {})
        return True

    def image_label(self, image: str, label: str) -> str:
        return self.labels.get(self.images[image], {}).get(label, "")

    def tag(self, image: str, name: str) -> None:
        if self.tag_fails:
            raise DockerError("docker tag failed")
        self.images[name] = self.images[image]

    def remove_image(self, image: str) -> None:
        left = {name: i for name, i in self.images.items() if image not in (name, i)}
        # Docker deletes an image with its last name.
        self.removed_ids |= set(self.images.values()) - set(left.values())
        self.images = left

    def remove_untagged(self, image_id: str) -> None:
        self.asked_to_remove.add(image_id)
        if image_id not in self.images.values():
            self.removed_ids.add(image_id)

    def images_named(self, prefix: str) -> list[str]:
        return [name for name in self.images if name.startswith(prefix)]

    def plugin_images(self, label: str) -> list[str]:
        key, _, value = label.partition("=")
        return [n for n, i in self.images.items() if self.labels.get(i, {}).get(key) == value]

    def build_image(self, tag: str, folder: Path, labels: dict[str, str]) -> bool:
        assert (folder / "Dockerfile").is_file()
        if folder.name in self.fails_to_build:
            return False
        self._new(tag, labels, (folder / "Dockerfile").read_bytes())
        return True

    def build_services(self, files: list[str], services: tuple[str, ...], record_sha256: str) -> bool:
        build = json.loads(Path(files[-1]).read_text())["services"]
        source = Path(build["agent"]["build"]["additional_contexts"]["core_plugins"])
        self.built_from = {str(p.relative_to(source)): p.read_bytes() for p in source.rglob("*") if p.is_file()}
        for service in services:
            if service in self.fails_to_build:
                return False
            label = "wrong" if self.wrong_label else record_sha256
            self._new(build[service]["image"], {install.RECORD_LABEL: label}, service.encode())
        return True

    def running_work(self) -> list[str]:
        return self.work

    def compose_files(self) -> list[str]:
        return ["docker-compose.yml"]

    def service_images(self, files: list[str], services: tuple[str, ...]) -> dict[str, str]:
        return {s: BASE_IMAGES[s] for s in services}

    def running_services(self, files: list[str]) -> set[str]:
        return set(self.services)

    def names(self, files: list[str]) -> set[str]:
        return self.taken

    def container_of(self, files: list[str], service: str) -> str:
        # Where a new one could not be created, the old one still runs.
        return service if service in self.services or service in self.plugin_containers else ""

    def health(self, container: str) -> str:
        if container in self.ends_after:
            self.ends_after[container] -= 1
            return "running" if self.ends_after[container] >= 0 else "exited"
        return "missing" if not container else "exited" if container in self.fails_to_start else "running"

    def check_files(self, files: list[str]) -> None:
        assert all(Path(f).is_file() for f in files[len(self.compose_files()):])
        if self.fails_to_load:
            raise DockerError("docker compose config failed")

    def up(self, files: list[str], services: list[str], recreate: bool) -> None:
        if self.fails_to_create & set(services):
            raise DockerError("docker compose up failed")
        self.ups.append((files, services, recreate))
        for name in services:
            if name not in self.services:
                data = next(d for d in (json.loads(Path(f).read_text()) for f in files if f.endswith(".json"))
                            if name in d["services"])
                plugin_id = data["services"][name]["labels"][overlay.LABEL]
                self.plugin_containers[name] = plugin_id
                self.networks |= {n: plugin_id for n in data["networks"]}
                self.volumes |= {v: plugin_id for v in data["volumes"]}

    def remove_containers(self, label: str, keep: set[str]) -> None:
        plugin_id = label.partition("=")[2]
        self.plugin_containers = {n: p for n, p in self.plugin_containers.items() if p != plugin_id or n in keep}

    def remove_networks(self, label: str) -> None:
        plugin_id = label.partition("=")[2]
        assert plugin_id not in self.plugin_containers.values()
        self.networks = {n: p for n, p in self.networks.items() if p != plugin_id}

    def remove_volumes(self, label: str) -> list[str]:
        plugin_id = label.partition("=")[2]
        self.volumes = {v: p for v, p in self.volumes.items() if p != plugin_id or v in self.volumes_in_use}
        return [v for v, p in self.volumes.items() if p == plugin_id]

    def normalize(self, data: dict, folder: Path) -> dict:
        return {"services": data["services"], "volumes": data.get("volumes", {}), "networks": {"default": {}}}


class World:
    def __init__(self, tmp_path: Path) -> None:
        self.core, self.dev = Signer("test-core"), Signer("test-dev")
        self.docker = FakeDocker()
        self.repo = tmp_path / "repo"
        self.staging, state, status = (tmp_path / n for n in ("staging", "state", "status"))
        for folder in (self.repo / "core-plugins", self.staging, state, status):
            folder.mkdir(parents=True)
        for path in ("webapp/prisma/schema.prisma", "webapp/src/lib/corePlugins/coreNames.json"):
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_bytes((REPO / path).read_bytes())
        # The generators find the checkout from their own place, so they read the real one.
        (self.repo / "tooling").symlink_to(REPO / "tooling")
        self.up = install.Updater(
            repo=self.repo, staging=self.staging, state=State(state), status=Status(status),
            ring=Keyring((Key(self.core.id, self.core.public),), frozenset(), (), ("redamon-dist",)),
            dev_keys=(Key(self.dev.id, self.dev.public, datetime.now(timezone.utc) + timedelta(days=1)),),
            versions=lambda: self.versions, docker=self.docker)
        self.versions = Versions("8.2.0", "1.0.0")
        self._operations = 0

    @property
    def plugins(self) -> Path:
        return self.up.plugins

    def stage(self, version: str = "1.0.0", files: dict[str, bytes] | None = None, *, serial: int = 1,
              signer: Signer | None = None, plugin_id: str = ID, source: str | None = None, request: dict | None = None,
              **manifest: object) -> str:
        self._operations += 1
        operation = f"{self._operations:032x}"
        archive = vectors.package_of({
            "core-plugin.json": vectors.manifest(id=plugin_id, version=version, **manifest), **(files or {})}, plugin_id)
        catalog = vectors.catalog([vectors.release(archive, version=version)], {"id": plugin_id}, serial=serial,
                                  pluginId=plugin_id, source=source or f"redamon-dist/redamon-dist-{plugin_id}")
        raw = json.dumps(catalog).encode()
        folder = self.staging / operation
        folder.mkdir()
        (folder / "catalog.json").write_bytes(raw)
        (folder / "catalog.json.sig").write_bytes((signer or self.core).sign(raw))
        (folder / "plugin.tar.gz").write_bytes(archive)
        (folder / "request.json").write_text(json.dumps(request or {"op": "install", "id": plugin_id, "version": version}))
        os.utime(folder / "request.json", (self._operations, self._operations))
        return operation

    def new_generators(self, text: str) -> None:
        """A RedAmon whose generators are quick, and write `text` and the plugins' inputs. They fail on
        an input that holds a word after `not with `."""
        script = self.repo / "tooling/scripts/build_edition.py"
        if (self.repo / "tooling").is_symlink():
            (self.repo / "tooling").unlink()
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(_QUICK_GENERATORS.replace("TEXT", repr(text)))

    @property
    def edition(self) -> str | None:
        """The hash the record names."""
        named = json.loads((self.plugins / "installed.json").read_text())["edition"]
        return named and named["sha256"]

    def install(self, *args: object, **kw: object) -> str:
        operation = self.stage(*args, **kw)
        assert install.run(self.up, operation), self.result(operation)
        return operation

    def ask_removal(self, plugin_id: str = ID, delete_data: bool = False) -> str:
        self._operations += 1
        operation = f"{self._operations:032x}"
        folder = self.staging / operation
        folder.mkdir()
        (folder / "request.json").write_text(json.dumps({"op": "remove", "id": plugin_id, "deleteData": delete_data}))
        return operation

    def result(self, operation: str) -> dict:
        return json.loads((self.up.status.operations / f"{operation}.json").read_text())

    def record(self) -> list[dict]:
        return json.loads((self.plugins / "installed.json").read_text())["plugins"]

    def snapshot(self) -> dict:
        """Everything an attempt could change: the files, the images, the running containers."""
        return {
            "files": {str(p.relative_to(self.plugins)): (p.stat().st_mode & 0o777, p.read_bytes())
                      for p in sorted(self.plugins.rglob("*")) if p.is_file()},
            "images": dict(self.docker.images), "containers": dict(self.docker.plugin_containers),
            "networks": dict(self.docker.networks), "volumes": dict(self.docker.volumes),
        }


_QUICK_GENERATORS = '''
import hashlib, json, sys
from pathlib import Path

folder, plugins = Path(sys.argv[2]), [Path(p) for p in sys.argv[4::2]]
made = [(p / path).read_text() for p in plugins
        for path in json.loads((p / "core-plugin.json").read_text()).get("generatorInputs", {}).values()]
if made:
    folder.mkdir()
    if TEXT.startswith("not with ") and any(bad in "".join(made) for bad in TEXT.split()[2:]):
        sys.exit("an entry RedAmon has too")
    (folder / "made.txt").write_text(TEXT + "".join(made))
    sha256 = hashlib.sha256((folder / "made.txt").read_bytes()).hexdigest()
    (folder / "EDITION.json").write_text(json.dumps({"editionVersion": 1, "files": {"made.txt": sha256}, "replaces": {}}))
'''

OVERLAY = {
    "compose": "compose.yml", "images": ["images/scanner"],
    "files": {"compose.yml": json.dumps({"services": {f"{ID}-scanner": {
        "image": f"redamon-core-{ID}-scanner:latest"}}}).encode(), "images/scanner/Dockerfile": b"FROM x\n"},
}
LABEL = overlay.LABEL
