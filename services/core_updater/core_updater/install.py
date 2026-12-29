"""Installs or updates one Core plugin.

Everything that can fail comes first and touches nothing that runs: the checks, the new folder,
the images under names of their own. Only then does the swap change what RedAmon uses, in steps
that can each run twice, so a host that restarts in the middle finishes the same swap.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from core_hooks._runtime.loader import MANIFEST
from core_hooks._runtime.record import (RECORD_NAME, BuildRecord, RecordedPlugin, RecordError, read_record, read_tree,
                                        tree_sha256)

from . import overlay
from .docker import STAGING_PREFIX, Docker, DockerError
from .errors import Refused
from .files import write_atomic, write_json
from .keys import Key, Keyring
from .request import Request, parse_request
from .staged import OPERATION_ID, read_package, read_staged
from .state import DOWNGRADE, State, check_replaces
from .status import Progress, Status
from .verify import Package, Versions, check_owner, verify_archive, verify_catalog

#: The images a plugin is built into. The orchestrator reads it from a mount.
IMAGES = ("agent", "recon", "webapp")
# The orchestrator first: it starts scans, and must not do so from the old plugin's code.
SERVICES = ("recon-orchestrator", "agent", "webapp")
RECORD_LABEL = "org.redamon.core-record"
COMPOSE_FOLDER = ".compose"
_WORK_PREFIX = ".work-"
_START_SECONDS = 300
# States a container does not leave by itself.
_ENDED = {"missing", "created", "exited", "dead"}


@dataclass(frozen=True)
class Updater:
    repo: Path
    staging: Path
    state: State
    status: Status
    ring: Keyring
    dev_keys: tuple[Key, ...]
    #: Asked at each operation: an update of RedAmon can change them while this runs.
    versions: Callable[[], Versions]
    docker: Docker

    @property
    def plugins(self) -> Path:
        return self.repo / "core-plugins"


@dataclass(frozen=True)
class Swap:
    """What is left to do once everything is built. Kept on disk until it is done."""
    operation: str
    plugin_id: str
    record: str
    #: The name it was built under, and the name RedAmon uses.
    images: dict[str, str]
    #: The id each name must have in the end.
    built: dict[str, str]
    old_images: list[str]
    overlay: bool
    #: RedAmon's services that ran when it began: after a crash some of them may not.
    services: list[str]


def run(up: Updater, operation: str, *, package: Path | None = None, allow_downgrade: bool = False) -> bool:
    """One operation, from its request to its result in the status folder.

    `package` is a folder a maintainer named on the command line, read in place of what the webapp
    staged: the only one a development key may have signed. Raises Busy, and leaves the operation
    staged, while another one runs.
    """
    with up.state.lock():
        progress = up.status.begin(operation)
        try:
            _resume(up)
            before = up.state.outcome(operation)
            if before is not None and not (allow_downgrade and before == DOWNGRADE):
                raise Refused("this operation was already carried out")
            staged = read_package(package) if package else read_staged(up.staging, operation)
            request = parse_request(staged.request)
            progress.about(op=request.op, id=request.id, version=request.version)
            with progress.beating():
                _install(up, operation, request, staged, progress, package is not None, allow_downgrade)
        except Exception as e:  # noqa: BLE001 - whatever happened, the webapp must learn that it ended
            code = _end(up, operation, progress, e)
            up.state.mark_done(operation, code)
            return False
        progress.done()
        up.state.mark_done(operation, "done")
        return True


def _end(up: Updater, operation: str, progress: Progress, error: Exception) -> str:
    if isinstance(error, Refused):
        reason, code = str(error), error.code
    else:
        reason, code = f"an unexpected {type(error).__name__}; see: docker logs redamon-core-updater", None
        print(f"[core-updater] {type(error).__name__}: {error}", flush=True)
    swap = _journal(up)
    if swap is not None and swap.operation == operation:
        reason += ". The switch had begun: ./redamon.sh core-plugin apply finishes it"
    progress.failed(reason, code)
    return code or "failed"


def _install(up: Updater, operation: str, request: Request, staged, progress: Progress, dev: bool,
             allow_downgrade: bool) -> None:
    package = _check(up, request, staged, dev, allow_downgrade)
    progress.about(archiveSha256=package.archive_sha256, signer=package.catalog.signer)
    _refuse_running_work(up)
    work = up.plugins / f"{_WORK_PREFIX}{operation}"
    try:
        swap = _build(up, operation, package, work, progress)
        # Again: the build took minutes, and a start already on its way when it began got through.
        _refuse_running_work(up)
    except BaseException:
        _clean(up, work)
        raise
    write_json(up.state.journal, asdict(swap), 0o600)
    finish(up, swap, progress)


def _refuse_running_work(up: Updater) -> None:
    busy = up.docker.running_work()
    if busy:
        raise Refused(f"work is running ({', '.join(busy)}): stop it first, then try again. Nothing was changed")


def _check(up: Updater, request: Request, staged, dev: bool, allow_downgrade: bool) -> Package:
    now = datetime.now(timezone.utc)
    # A development key opens only what a maintainer staged from the command line.
    catalog = verify_catalog(staged.catalog, staged.signature, up.ring, list(up.dev_keys) if dev else [], now)
    if catalog.plugin_id != request.id:
        raise Refused(f"the catalog is of {catalog.plugin_id}, not of {request.id}")
    if catalog.signer == "core":
        check_owner(catalog.source, up.ring)
    up.state.accept_serial(catalog)
    package = verify_archive(staged.archive, catalog, request.version, up.versions())
    check_replaces(_installed(_record(up), request.id), catalog, request.version, allow_downgrade)
    return package


def _record(up: Updater) -> BuildRecord:
    try:
        return read_record(up.plugins)
    except RecordError as e:
        raise Refused(f"core-plugins/{RECORD_NAME} {e}") from None


def _installed(record: BuildRecord, plugin_id: str) -> RecordedPlugin | None:
    return next((p for p in record.plugins if p.id == plugin_id), None)


def _refuse_links(up: Updater, plugin_id: str) -> None:
    for path in (up.plugins, up.plugins / plugin_id, up.plugins / COMPOSE_FOLDER):
        if path.is_symlink():
            raise Refused(f"{path.relative_to(up.repo)} is a link: remove it, then try again")


def _unpack(package: Package, folder: Path) -> None:
    executables = set(package.manifest.get("executables", []))
    for path, data in package.files.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(target, 0o755 if path in executables else 0o644)


def _render_record(plugins: list[RecordedPlugin]) -> str:
    return json.dumps({"recordVersion": 1, "edition": None, "plugins": [
        {"id": p.id, "version": p.version, "archiveSha256": p.archive_sha256, "signer": p.signer,
         "treeSha256": p.tree_sha256, "source": p.source} for p in sorted(plugins, key=lambda p: p.id)
    ]}, indent=2) + "\n"


def _build(up: Updater, operation: str, package: Package, work: Path, progress: Progress) -> Swap:
    plugin_id = package.catalog.plugin_id
    _refuse_links(up, plugin_id)
    progress.step("unpacking")
    # The next state of core-plugins/, whole: the images are built from it, not from what runs now.
    after = work / "next"
    after.mkdir(parents=True)
    _unpack(package, after / plugin_id)
    others = [p for p in _record(up).plugins if p.id != plugin_id]
    for other in others:
        shutil.copytree(up.plugins / other.id, after / other.id, symlinks=True)
        if tree_sha256(after / other.id) != other.tree_sha256:
            raise Refused(f"the files of {other.id} are not the ones that were installed: install it again first")
    signer = package.catalog.signer
    record = _render_record([*others, RecordedPlugin(
        plugin_id, package.version, package.archive_sha256, signer, tree_sha256(after / plugin_id),
        package.catalog.source if signer == "core" else None)])
    (after / RECORD_NAME).write_text(record, encoding="utf-8")

    files = up.docker.compose_files()
    compose = package.manifest.get("compose")
    if compose:
        written = overlay.build(package.files[compose], package.manifest, after / plugin_id, up.docker.normalize,
                                up.docker.names(files) | _names_of(up, others))
        write_json(work / "compose.json", written)
        up.docker.check_files([*files, str(work / "compose.json")])
        for image in overlay.pinned_images(written):
            if up.docker.image_id(image) is None:
                progress.step(f"downloading {image.partition('@')[0]}")
                if not up.docker.pull(image):
                    raise Refused(f"the image {image} could not be downloaded. Nothing was changed")
    images = _build_images(up, operation, package, after, files, record, progress)
    old = {up.docker.image_id(name) for name in images.values()} - {None}
    running = up.docker.running_services(files)
    built = {name: up.docker.image_id(staged) for staged, name in images.items()}
    return Swap(operation, plugin_id, record, images, built, sorted(old), compose is not None,
                [s for s in SERVICES if s in running])


def _names_of(up: Updater, plugins: list[RecordedPlugin]) -> set[str]:
    written = [up.plugins / COMPOSE_FOLDER / f"{p.id}.json" for p in plugins]
    return {name for f in written if f.is_file() for name in overlay.names(json.loads(f.read_text()))}


def missing_images(up: Updater) -> list[str]:
    """Builds the installed plugins' own images that are gone, as after `./redamon.sh clean`.
    RedAmon's own build makes every other image, with the plugins in it."""
    built = []
    with up.state.lock():
        for plugin in _record(up).plugins:
            folder = up.plugins / plugin.id
            digest, files = read_tree(folder, MANIFEST.__eq__)
            if digest != plugin.tree_sha256:
                raise Refused(f"the files of {plugin.id} are not the ones that were installed: install it again")
            for path in json.loads(files[MANIFEST]).get("images", []):
                name = _own_image(plugin.id, path)
                if up.docker.image_id(name) is None:
                    if not up.docker.build_image(name, folder / path, {overlay.LABEL: plugin.id}):
                        raise Refused(f"the image {name} did not build")
                    built.append(name)
    return built


def _own_image(plugin_id: str, path: str) -> str:
    return f"redamon-core-{plugin_id}-{path.partition('/')[2]}:latest"


def _build_images(up: Updater, operation: str, package: Package, after: Path, files: list[str], record: str,
                  progress: Progress) -> dict[str, str]:
    plugin_id = package.catalog.plugin_id
    staging = f"{STAGING_PREFIX}{operation}-"
    images = {}
    for path in package.manifest.get("images", []):
        name = path.partition("/")[2]
        progress.step(f"building {name}")
        tag = f"{staging}own-{name}:latest"
        if not up.docker.build_image(tag, after / plugin_id / path, {overlay.LABEL: plugin_id}):
            raise Refused(f"the plugin's image {name} did not build. Nothing was changed")
        images[tag] = _own_image(plugin_id, path)

    real = up.docker.service_images(files, IMAGES)
    names = {service: f"{staging}{service}:latest" for service in IMAGES}
    build = after.parent / "build.json"
    write_json(build, {"services": {service: {
        "image": names[service], "build": {"additional_contexts": {"core_plugins": str(after)}},
    } for service in IMAGES}})
    progress.step("building RedAmon's images")
    sha256 = hashlib.sha256(record.encode("utf-8")).hexdigest()
    built = up.docker.build_services([*files, str(build)], IMAGES, sha256)
    missing = [service for service in IMAGES if up.docker.image_id(names[service]) is None]
    if missing or not built:
        # One that fails stops the others, so which one it was stands only in the build's own output.
        raise Refused(f"RedAmon's images did not build with {plugin_id} in them. Nothing was changed. "
                      "The output of the build says why: docker logs redamon-core-updater")
    # Recon has no service to ask later: its image says which record it was built and loaded with.
    if up.docker.image_label(names["recon"], RECORD_LABEL) != sha256:
        raise Refused("the recon image was not built with this plugin. Nothing was changed")
    return {**images, **{names[service]: real[service] for service in IMAGES}}


def finish(up: Updater, swap: Swap, progress: Progress) -> None:
    # From here on it is the installed one, whatever the end of this operation says.
    progress.about(switched=True)
    progress.step("switching over")
    work = up.plugins / f"{_WORK_PREFIX}{swap.operation}"
    fresh, current, previous = work / "next" / swap.plugin_id, up.plugins / swap.plugin_id, work / "previous"
    if fresh.exists():
        if current.exists():
            os.rename(current, previous)
        os.rename(fresh, current)
    composed = up.plugins / COMPOSE_FOLDER / f"{swap.plugin_id}.json"
    if not swap.overlay:
        composed.unlink(missing_ok=True)
    elif (work / "compose.json").exists():
        composed.parent.mkdir(exist_ok=True)
        os.replace(work / "compose.json", composed)
    write_atomic(up.plugins / RECORD_NAME, swap.record.encode("utf-8"))
    for staged, name in swap.images.items():
        if up.docker.image_id(staged):
            up.docker.tag(staged, name)
            up.docker.remove_image(staged)
    lost = sorted(name for name, image in swap.built.items() if up.docker.image_id(name) != image)

    progress.step("restarting RedAmon")
    failed = _restart(up, swap)
    left = [name for name in up.docker.plugin_images(f"{overlay.LABEL}={swap.plugin_id}")
            if name not in swap.images.values()]
    for name in left:
        up.docker.remove_image(name)
    for image in swap.old_images:
        up.docker.remove_untagged(image)
    _clean(up, work)
    up.state.journal.unlink(missing_ok=True)
    if lost:
        raise Refused(f"{swap.plugin_id} is installed, but its new {', '.join(lost)} was deleted before it could be "
                      "used. Build it again: ./redamon.sh install")
    if failed:
        raise Refused(f"{swap.plugin_id} is installed, but {', '.join(failed)} did not start again. "
                      f"See: docker logs redamon-core-updater, and docker compose logs {failed[0]}")


def plugin_overlays(up: Updater) -> dict[str, Path]:
    written = {p.id: up.plugins / COMPOSE_FOLDER / f"{p.id}.json" for p in _record(up).plugins}
    return {plugin_id: path for plugin_id, path in written.items() if path.is_file()}


def _start(up: Updater, files: list[str], services: list[str], recreate: bool) -> set[str]:
    """Returns the services it could not start. That stops nothing: what is installed is already
    switched, and an operation that never ended would refuse every later one, a repair included.
    Asked of Docker later, such a service can look well: its old container still runs."""
    try:
        if services:
            up.docker.up(files, services, recreate=recreate)
    except DockerError as e:
        if len(services) > 1:
            # Which one it was, and the others started all the same.
            return {name for service in services for name in _start(up, files, [service], recreate)}
        print(f"[core-updater] {services[0]}: {e}", flush=True)
        return set(services)
    return set()


def _restart(up: Updater, swap: Swap) -> list[str]:
    """Recreates what ran. Returns the services of RedAmon and of this plugin that did not come back."""
    overlays = plugin_overlays(up)
    files = [*up.docker.compose_files(), *map(str, overlays.values())]
    own: list[str] = []
    failed = _start(up, files, swap.services[:1], recreate=True) | _start(up, files, swap.services[1:], recreate=True)
    # One plugin at a time, and only this one's count: another's may have been broken for weeks.
    for plugin_id, path in overlays.items() if swap.services else ():
        services = sorted(json.loads(path.read_text())["services"])
        late = _start(up, files, services, recreate=False)
        if plugin_id == swap.plugin_id:
            own, failed = services, failed | late
    # A service the plugin no longer has: compose would leave it running.
    up.docker.remove_containers(f"{overlay.LABEL}={swap.plugin_id}", set(own))
    containers = {s: up.docker.container_of(files, s) for s in [*swap.services, *own] if s not in failed}
    return sorted(failed | _wait(up, containers))


def _wait(up: Updater, containers: dict[str, str]) -> set[str]:
    """Those that do not run. Each is asked every time: without a health check, one that ends a
    second after its start has looked well once."""
    deadline = time.monotonic() + _START_SECONDS
    well_before = False
    while True:
        states = {s: up.docker.health(c) for s, c in containers.items()}
        wrong = {s for s, state in states.items() if state != "running"}
        decided = all(states[s] in _ENDED for s in wrong)
        if (decided and well_before) or time.monotonic() >= deadline:
            return wrong
        well_before = decided
        time.sleep(2)


def _clean(up: Updater, work: Path) -> None:
    """Removes what a finished or failed attempt leaves: its folder and its staging images."""
    shutil.rmtree(work, ignore_errors=True)
    operation = work.name.removeprefix(_WORK_PREFIX)
    for image in up.docker.images_named(f"{STAGING_PREFIX}{operation}-"):
        up.docker.remove_image(image)


def _journal(up: Updater) -> Swap | None:
    try:
        return Swap(**json.loads(up.state.journal.read_text(encoding="utf-8")))
    except FileNotFoundError:
        return None


def _resume(up: Updater) -> bool:
    """Finishes a swap that had begun, and clears away what had not. True when there was one."""
    swap = _journal(up)
    if swap is not None:
        progress = up.status.begin(swap.operation)
        try:
            with progress.beating():
                finish(up, swap, progress)
            progress.done()
        except Exception as e:  # noqa: BLE001 - as in run()
            _end(up, swap.operation, progress, e)
            # Its folder holds what is still to be switched to, and the next swap would leave it half done.
            if up.state.journal.exists():
                raise Refused(f"the installation of {swap.plugin_id} stopped halfway and could not be finished. "
                              "Its own message says why") from e
        up.state.mark_done(swap.operation, "done")
    for folder in up.plugins.glob(f"{_WORK_PREFIX}*"):
        operation = folder.name.removeprefix(_WORK_PREFIX)
        if folder.is_dir() and not folder.is_symlink() and OPERATION_ID.fullmatch(operation):
            _clean(up, folder)
            up.status.begin(operation).failed("the server restarted before it was done. Nothing was changed")
            up.state.mark_done(operation, "failed")
    return swap is not None


def recover(up: Updater) -> bool:
    """After a restart. True when an operation was waiting to be finished."""
    with up.state.lock():
        return _resume(up)
