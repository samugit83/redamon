"""Installs, updates or removes one Core plugin.

Everything that can fail comes first and touches nothing that runs: the checks, the new folder,
the images under names of their own. Only then does the swap change what RedAmon uses, in steps
that can each run twice, so a host that restarts in the middle finishes the same swap.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from core_hooks._runtime.edition import EDITION_FILE, EDITION_FOLDER, EditionError, checked_files
from core_hooks._runtime.loader import MANIFEST
from core_hooks._runtime.record import (RECORD_NAME, BuildRecord, RecordedPlugin, RecordError, read_record, read_tree,
                                        tree_sha256)

from . import overlay
from .docker import STAGING_PREFIX, Docker, DockerError
from .errors import Refused
from .files import write_atomic, write_json
from .keys import Key, Keyring
from .owns import owns_problem
from .request import Request, parse_request
from .staged import OPERATION_ID, Staged, read_package, read_request, read_staged, waiting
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
#: Not under that prefix: what a cut refresh leaves is no operation that failed.
_EDITION_WORK = ".edition-work"
#: What the record names between two placed plugins that RedAmon can only be built with together. No
#: edition has this hash, so whoever reads one stops until refresh_edition has made the right one.
_EDITION_TO_COME = "0" * 64
_START_SECONDS = 300
_EDITION_SECONDS = 300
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
    #: The build record to come, or nothing when no plugin is left.
    record: str
    #: The name it was built under, and the name RedAmon uses.
    images: dict[str, str]
    #: The id each name must have in the end.
    built: dict[str, str]
    old_images: list[str]
    overlay: bool
    #: RedAmon's services that ran when it began: after a crash some of them may not.
    services: list[str]
    removes: bool = False
    #: Only of a removal: the plugin's volumes go too.
    delete_data: bool = False
    #: RedAmon's own update builds the images and starts the services after this.
    placed: bool = False

    @property
    def now(self) -> str:
        return f"{self.plugin_id} is {'removed' if self.removes else 'installed'}"


def run(up: Updater, operation: str, *, package: Path | None = None, request: Request | None = None,
        allow_downgrade: bool = False, place: bool = False) -> bool:
    """One operation, from its request to its result in the status folder.

    `package` is a folder a maintainer named on the command line, read in place of what the webapp
    staged: the only one a development key may have signed. `request` is one the command line makes
    itself. With `place` only core-plugins/ and the plugin's own images change: RedAmon's update, which
    asks for it, builds RedAmon's images from there and restarts everything itself. Raises Busy, and
    leaves the operation staged, while another one runs.
    """
    with up.state.lock():
        progress = up.status.begin(operation)
        try:
            _resume(up)
            before = up.state.outcome(operation)
            if before is not None and not (allow_downgrade and before == DOWNGRADE):
                raise Refused("this operation was already carried out")
            staged = None
            if package:
                raw, staged = read_package(package)
                request = parse_request(raw)
            elif request is None:
                request = parse_request(read_request(up.staging, operation))
            progress.about(op=request.op, id=request.id, **({"version": request.version} if request.version else {}))
            if request.redamon not in (None, up.versions().redamon):
                raise Refused(f"it was staged for the update to RedAmon {request.redamon}, which stopped before that "
                              "version was here. Run ./redamon.sh update again")
            with progress.beating():
                if request.op == "remove":
                    _remove(up, operation, request, progress, place)
                else:
                    _install(up, operation, request, staged or read_staged(up.staging, operation), progress,
                             package is not None, allow_downgrade, place)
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


def _install(up: Updater, operation: str, request: Request, staged: Staged, progress: Progress, dev: bool,
             allow_downgrade: bool, place: bool) -> None:
    package = _check(up, request, staged, dev, allow_downgrade)
    progress.about(archiveSha256=package.archive_sha256, signer=package.catalog.signer)
    _switch(up, operation, progress, lambda work: _build(up, operation, package, work, progress, place), place)


def _remove(up: Updater, operation: str, request: Request, progress: Progress, place: bool) -> None:
    """Nothing of the plugin is checked: one whose files were changed or lost must be removable too."""
    installed = _installed(_record(up), request.id)
    if installed is None:
        if not request.delete_data:
            raise Refused(f"{request.id} is not installed")
        # It was removed before, and what it stored was kept until now.
        if not place:
            _refuse_running_work(up)
        progress.step("deleting its volumes")
        left = _sweep(up, request.id, True)
        if left:
            raise Refused(_still_used(left))
        return
    progress.about(version=installed.version)
    _switch(up, operation, progress, lambda work: _build_without(up, operation, request, work, progress, place), place)


def _switch(up: Updater, operation: str, progress: Progress, build: Callable[[Path], Swap], place: bool) -> None:
    # An update of RedAmon has merged its code by now, and stops what runs by itself: refusing here
    # would only leave it half done.
    if not place:
        _refuse_running_work(up)
    work = up.plugins / f"{_WORK_PREFIX}{operation}"
    try:
        swap = build(work)
        # Again: the build took minutes, and a start already on its way when it began got through.
        if not place:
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


def _check(up: Updater, request: Request, staged: Staged, dev: bool, allow_downgrade: bool) -> Package:
    now = datetime.now(timezone.utc)
    # A development key opens only what a maintainer staged from the command line.
    catalog = verify_catalog(staged.catalog, staged.signature, up.ring, list(up.dev_keys) if dev else [], now)
    if catalog.plugin_id != request.id:
        raise Refused(f"the catalog is of {catalog.plugin_id}, not of {request.id}")
    if catalog.signer == "core":
        check_owner(catalog.source, up.ring)
    up.state.accept_serial(catalog)
    package = verify_archive(staged.archive, catalog, request.version, up.versions())
    record = _record(up)
    check_replaces(_installed(record, request.id), catalog, request.version, allow_downgrade)
    problem = owns_problem(
        request.id, package.manifest, (up.repo / "webapp/prisma/schema.prisma").read_text(encoding="utf-8"),
        json.loads((up.repo / "webapp/src/lib/corePlugins/coreNames.json").read_text(encoding="utf-8")),
        {p.id: _owns_of(up, p.id) for p in record.plugins if p.id != request.id})
    if problem:
        raise Refused(problem)
    return package


def _owns_of(up: Updater, plugin_id: str) -> dict:
    try:
        return json.loads((up.plugins / plugin_id / MANIFEST).read_text(encoding="utf-8")).get("owns") or {}
    except (OSError, ValueError):
        # Its files are checked where they are used, and named there.
        return {}


def _record(up: Updater) -> BuildRecord:
    try:
        return read_record(up.plugins)
    except RecordError as e:
        raise Refused(f"core-plugins/{RECORD_NAME} {e}") from None


def _installed(record: BuildRecord, plugin_id: str) -> RecordedPlugin | None:
    return next((p for p in record.plugins if p.id == plugin_id), None)


def _refuse_link(up: Updater, path: Path) -> None:
    if path.is_symlink():
        raise Refused(f"{path.relative_to(up.repo)} is a link: remove it, then try again")


def _refuse_links(up: Updater, plugin_id: str) -> None:
    for path in (up.plugins, up.plugins / plugin_id, up.plugins / COMPOSE_FOLDER):
        _refuse_link(up, path)


def _unpack(package: Package, folder: Path) -> None:
    executables = set(package.manifest.get("executables", []))
    for path, data in package.files.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(target, 0o755 if path in executables else 0o644)


def _render_record(plugins: list[RecordedPlugin], edition: str | None) -> str:
    return json.dumps({"recordVersion": 1, "edition": {"sha256": edition} if edition else None, "plugins": [
        {"id": p.id, "version": p.version, "archiveSha256": p.archive_sha256, "signer": p.signer,
         "treeSha256": p.tree_sha256, "source": p.source} for p in sorted(plugins, key=lambda p: p.id)
    ]}, indent=2) + "\n"


class _NoEdition(Refused):
    """RedAmon's generated files cannot be made with these plugins. `because` names those at fault."""

    def __init__(self, because: list[str], why: str) -> None:
        self.because, self.why = because, why[-250:]
        super().__init__(f"RedAmon's settings and schema could not be built with {' and '.join(because)}. "
                         f"Nothing was changed. {self.why}")


def _generate(up: Updater, plugins: list[str], after: Path, folder: Path) -> str | None:
    """What stopped the checkout's own generators, on its own files, or None."""
    command = [sys.executable, str(up.repo / "tooling/scripts/build_edition.py"), "--edition", str(folder)]
    for plugin_id in sorted(plugins):
        command += ["--plugin", str(after / plugin_id)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=_EDITION_SECONDS)
    return (done.stderr.strip() or "it does not say why") if done.returncode else None


def _build_edition(up: Updater, plugins: list[RecordedPlugin], after: Path) -> str | None:
    """RedAmon's generated files with these plugins' entries, into `after`. Returns the hash the record
    names, or None when none of them adds to one."""
    folder, ids = after / EDITION_FOLDER, [p.id for p in plugins]
    why = _generate(up, ids, after, folder)
    if why:
        shutil.rmtree(folder, ignore_errors=True)
        alone = after.parent / "alone"
        alone.mkdir()
        wrong = [i for i in ids if len(ids) > 1 and _generate(up, [i], after, alone / i)]
        shutil.rmtree(alone, ignore_errors=True)
        raise _NoEdition(wrong or ids, why)
    sealed = folder / EDITION_FILE
    return hashlib.sha256(sealed.read_bytes()).hexdigest() if sealed.is_file() else None


def _edition_with(up: Updater, plugins: list[RecordedPlugin], after: Path, plugin_id: str, place: bool) -> str | None:
    """The edition of an operation on one plugin. A placed one does not fail for another plugin, which may
    be the next to be replaced or removed: its own is then left to refresh_edition, after the last."""
    try:
        return _build_edition(up, plugins, after)
    except _NoEdition as e:
        if place and plugin_id not in e.because:
            return _EDITION_TO_COME
        raise


def _copy_others(up: Updater, plugin_id: str, after: Path) -> list[RecordedPlugin]:
    others = [p for p in _record(up).plugins if p.id != plugin_id]
    for other in others:
        shutil.copytree(up.plugins / other.id, after / other.id, symlinks=True)
        if tree_sha256(after / other.id) != other.tree_sha256:
            raise Refused(f"the files of {other.id} are not the ones that were installed: install it again first")
    return others


def _build_without(up: Updater, operation: str, request: Request, work: Path, progress: Progress,
                   place: bool) -> Swap:
    for path in (up.plugins, up.plugins / COMPOSE_FOLDER):
        _refuse_link(up, path)
    after = work / "next"
    after.mkdir(parents=True)
    others = _copy_others(up, request.id, after)
    try:
        record = _render_record(others, _edition_with(up, others, after, request.id, place)) if others else ""
    except _NoEdition as e:
        raise Refused(f"RedAmon's settings and schema cannot be built with {' and '.join(e.because)} either. Nothing was "
                      f"changed. To remove them together: ./redamon.sh core-plugin remove {' '.join([request.id, *e.because])}. "
                      f"{e.why}") from None
    if others:
        (after / RECORD_NAME).write_text(record, encoding="utf-8")
    elif (up.plugins / "README.md").is_file():
        # As in a checkout that never had a plugin, so that the images are the same ones too.
        shutil.copyfile(up.plugins / "README.md", after / "README.md")
    files = up.docker.compose_files()
    images = {} if place else _redamon_images(up, operation, after, files, record, f"without {request.id}", progress)
    old = {up.docker.image_id(name) for name in images.values()} | _pinned(up, request.id, others)
    running = up.docker.running_services(files)
    built = {name: up.docker.image_id(staged) for staged, name in images.items()}
    return Swap(operation, request.id, record, images, built, sorted(old - {None}), False,
                [] if place else [s for s in SERVICES if s in running], removes=True,
                delete_data=request.delete_data, placed=place)


def _pinned(up: Updater, plugin_id: str, others: list[RecordedPlugin], now: dict | None = None) -> set[str | None]:
    """The images from a registry that only this plugin's current services use, and `now` no longer does."""
    def of(ids: list[str]) -> set[str]:
        files = [up.plugins / COMPOSE_FOLDER / f"{i}.json" for i in ids]
        return {image for f in files if f.is_file() for image in overlay.pinned_images(json.loads(f.read_text()))}

    kept = of([p.id for p in others]) | set(overlay.pinned_images(now) if now else [])
    return {up.docker.image_id(image) for image in of([plugin_id]) - kept}


def _build(up: Updater, operation: str, package: Package, work: Path, progress: Progress, place: bool) -> Swap:
    plugin_id = package.catalog.plugin_id
    _refuse_links(up, plugin_id)
    progress.step("unpacking")
    # The next state of core-plugins/, whole: the images are built from it, not from what runs now.
    after = work / "next"
    after.mkdir(parents=True)
    _unpack(package, after / plugin_id)
    others = _copy_others(up, plugin_id, after)
    signer = package.catalog.signer
    plugins = [*others, RecordedPlugin(
        plugin_id, package.version, package.archive_sha256, signer, tree_sha256(after / plugin_id),
        package.catalog.source if signer == "core" else None)]
    record = _render_record(plugins, _edition_with(up, plugins, after, plugin_id, place))
    (after / RECORD_NAME).write_text(record, encoding="utf-8")

    files = up.docker.compose_files()
    compose = package.manifest.get("compose")
    written = None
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
    images = _own_images(up, operation, package, after, progress)
    if not place:
        images |= _redamon_images(up, operation, after, files, record, f"with {plugin_id} in them", progress)
    old = {up.docker.image_id(name) for name in images.values()} | _pinned(up, plugin_id, others, written)
    running = up.docker.running_services(files)
    built = {name: up.docker.image_id(staged) for staged, name in images.items()}
    return Swap(operation, plugin_id, record, images, built, sorted(old - {None}), compose is not None,
                [] if place else [s for s in SERVICES if s in running], placed=place)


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


def _own_images(up: Updater, operation: str, package: Package, after: Path, progress: Progress) -> dict[str, str]:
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
    return images


def _redamon_images(up: Updater, operation: str, after: Path, files: list[str], record: str, how: str,
                    progress: Progress) -> dict[str, str]:
    staging = f"{STAGING_PREFIX}{operation}-"
    real = up.docker.service_images(files, IMAGES)
    names = {service: f"{staging}{service}:latest" for service in IMAGES}
    build = after.parent / "build.json"
    write_json(build, {"services": {service: {
        "image": names[service], "build": {"additional_contexts": {"core_plugins": str(after)}},
    } for service in IMAGES}})
    progress.step("building RedAmon's images")
    # As redamon.sh, which gives a build without a record an empty one.
    sha256 = hashlib.sha256(record.encode("utf-8")).hexdigest() if record else ""
    built = up.docker.build_services([*files, str(build)], IMAGES, sha256)
    missing = [service for service in IMAGES if up.docker.image_id(names[service]) is None]
    if missing or not built:
        # One that fails stops the others, so which one it was stands only in the build's own output.
        raise Refused(f"RedAmon's images did not build {how}. Nothing was changed. "
                      "The output of the build says why: docker logs redamon-core-updater")
    # Recon has no service to ask later: its image says which record it was built and loaded with.
    if up.docker.image_label(names["recon"], RECORD_LABEL) != sha256:
        raise Refused(f"the recon image was not built {how}. Nothing was changed")
    return {names[service]: real[service] for service in IMAGES}


def _sweep(up: Updater, plugin_id: str, delete_data: bool) -> list[str]:
    """Removes what Docker still holds of a plugin that is not installed, by its label and never by a
    name. Returns the volumes that something else still uses."""
    label = f"{overlay.LABEL}={plugin_id}"
    up.docker.remove_containers(label, set())
    up.docker.remove_networks(label)
    for image in up.docker.plugin_images(label):
        up.docker.remove_image(image)
    return up.docker.remove_volumes(label) if delete_data else []


def _still_used(volumes: list[str]) -> str:
    return (f"its {'volume' if len(volumes) == 1 else 'volumes'} {', '.join(volumes)} could not be deleted: "
            "a container that is not the plugin's uses it. Remove that container, then delete the data again")


def finish(up: Updater, swap: Swap, progress: Progress) -> None:
    # From here on it is the state in use, whatever the end of this operation says.
    progress.about(switched=True, **({"placed": True} if swap.placed else {}))
    progress.step("switching over")
    work = up.plugins / f"{_WORK_PREFIX}{swap.operation}"
    fresh, current, previous = work / "next" / swap.plugin_id, up.plugins / swap.plugin_id, work / "previous"
    if swap.removes:
        # Also a link in its place: it is moved and unlinked itself, and nothing behind it is read.
        if os.path.lexists(current):
            os.rename(current, previous)
    elif fresh.exists():
        if current.exists():
            os.rename(current, previous)
        os.rename(fresh, current)
    _switch_edition(up, work / "next" / EDITION_FOLDER, work / "previous-edition",
                    bool(swap.record) and json.loads(swap.record)["edition"] is not None)
    composed = up.plugins / COMPOSE_FOLDER / f"{swap.plugin_id}.json"
    if not swap.overlay:
        composed.unlink(missing_ok=True)
    elif (work / "compose.json").exists():
        composed.parent.mkdir(exist_ok=True)
        os.replace(work / "compose.json", composed)
    if swap.record:
        write_atomic(up.plugins / RECORD_NAME, swap.record.encode("utf-8"))
    else:
        (up.plugins / RECORD_NAME).unlink(missing_ok=True)
        if composed.parent.is_dir() and not any(composed.parent.iterdir()):
            composed.parent.rmdir()
    for staged, name in swap.images.items():
        if up.docker.image_id(staged):
            up.docker.tag(staged, name)
            up.docker.remove_image(staged)
    lost = sorted(name for name, image in swap.built.items() if up.docker.image_id(name) != image)

    if not swap.placed:
        progress.step("restarting RedAmon")
    failed = _restart(up, swap)
    kept: list[str] = []
    if swap.removes:
        progress.step("cleaning up")
        kept = _sweep(up, swap.plugin_id, swap.delete_data)
        # What is still staged has a report that the webapp may not have read, and it waits for that.
        up.status.forget(swap.plugin_id, {swap.operation, *waiting(up.staging)})
    for name in up.docker.plugin_images(f"{overlay.LABEL}={swap.plugin_id}"):
        if name not in swap.images.values():
            up.docker.remove_image(name)
    for image in swap.old_images:
        up.docker.remove_untagged(image)
    _clean(up, work)
    up.state.journal.unlink(missing_ok=True)
    if lost:
        raise Refused(f"{swap.now}, but the new {', '.join(lost)} was deleted before it could be "
                      "used. Build it again: ./redamon.sh install")
    if failed:
        raise Refused(f"{swap.now}, but {', '.join(failed)} did not start again. "
                      f"See: docker logs redamon-core-updater, and docker compose logs {failed[0]}")
    if kept:
        raise Refused(f"{swap.now}, but {_still_used(kept)}")


def _switch_edition(up: Updater, fresh: Path, previous: Path, wanted: bool) -> None:
    current = up.plugins / EDITION_FOLDER
    if os.path.lexists(current) and (fresh.exists() or not wanted):
        os.rename(current, previous)
    if fresh.exists():
        os.rename(fresh, current)


def refresh_edition(up: Updater) -> bool:
    """Builds the edition again when RedAmon's own files are no longer the ones it was made from. The
    images must be built after it. True when it changed."""
    with up.state.lock():
        record = _record(up)
        if not record.plugins:
            return False
        work = up.plugins / _EDITION_WORK
        shutil.rmtree(work, ignore_errors=True)
        after = work / "next"
        try:
            after.mkdir(parents=True)
            plugins = _copy_others(up, "", after)
            edition = _build_edition(up, plugins, after)
            if edition == record.edition_sha256 and _whole(up, record):
                return False
            _switch_edition(up, after / EDITION_FOLDER, work / "previous-edition", edition is not None)
            write_atomic(up.plugins / RECORD_NAME, _render_record(plugins, edition).encode("utf-8"))
            return True
        finally:
            shutil.rmtree(work, ignore_errors=True)


def _whole(up: Updater, record: BuildRecord) -> bool:
    try:
        checked_files(up.plugins, record)
        return True
    except EditionError:
        return False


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
    # A service the plugin no longer has: compose would leave it running. After a placed one
    # ./redamon.sh does this, once the person has let it restart anything.
    if not swap.placed:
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
                raise Refused(f"the last operation on {swap.plugin_id} stopped halfway and could not be finished. "
                              "Its own message says why") from e
        up.state.mark_done(swap.operation, "done")
    for folder in up.plugins.glob(f"{_WORK_PREFIX}*"):
        operation = folder.name.removeprefix(_WORK_PREFIX)
        if folder.is_dir() and not folder.is_symlink() and OPERATION_ID.fullmatch(operation):
            _clean(up, folder)
            up.status.begin(operation).failed("the server restarted before it was done. Nothing was changed")
            up.state.mark_done(operation, "failed")
    return swap is not None


def check_removals(up: Updater, plugin_ids: list[str]) -> None:
    """Before the first of several: one that is refused later would leave the others half done."""
    installed = {p.id for p in _record(up).plugins}
    for plugin_id in plugin_ids:
        if plugin_id not in installed:
            raise Refused(f"{plugin_id} is not installed. Nothing was changed")
    _refuse_running_work(up)


def recover(up: Updater) -> bool:
    """After a restart. True when an operation was waiting to be finished."""
    with up.state.lock():
        return _resume(up)
