"""Checks a plugin's compose file and writes the one compose loads in its place.

Lists what a service may use, instead of what it may not: compose has many ways to reach the
host (a volume with a bind option, `extends`, `configs`, `credential_spec`), and it gains more.
Compose never reads the plugin's own file: it reads the one written here, from what was checked.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Set
from pathlib import Path, PurePosixPath

import yaml

from .errors import Refused

LABEL = "org.redamon.core-plugin"
MAX_BYTES = 64 * 1024

#: Taken as they are. A `$` in one of these is compose's own, resolved from .env when it runs.
_MAY_INTERPOLATE = {"environment", "command", "entrypoint", "healthcheck"}
_PLAIN = {"cap_drop", "cpus", "depends_on", "expose", "init", "mem_limit", "mem_reservation",
          "pids_limit", "read_only", "restart", "shm_size", "stop_grace_period", "stop_signal", "tmpfs", "ulimits",
          "user", "working_dir"}
# Forms compose can always resolve. `${X:?...}`, or a `$` it cannot read, stops every command of the
# stack, `down` and the removal of this plugin included.
_RESOLVES = re.compile(r"\$\$|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*(?::?[-+][^${}]*)?\}")
_CHECKED = {"cap_add", "image", "labels", "logging", "networks", "security_opt", "volumes"}
_PINNED_IMAGE = re.compile(r"[a-z0-9][a-z0-9._/:-]{0,200}@sha256:[0-9a-f]{64}")
_NAME = re.compile(r"[a-z][a-z0-9-]{1,100}")
# The other drivers send the log over the network, from the host itself.
_LOG_DRIVERS = {"json-file", "local"}
_LOG_OPTIONS = {"max-size", "max-file"}


def parse(raw: bytes) -> dict:
    if len(raw) > MAX_BYTES:
        raise Refused("the plugin's compose file is too large")
    try:
        data = yaml.safe_load(raw)
    except (yaml.YAMLError, RecursionError, ValueError):
        raise Refused("the plugin's compose file is not valid YAML") from None
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict) or not data["services"]:
        raise Refused("the plugin's compose file has no services")
    _only(data, {"services", "volumes"}, "the plugin's compose file")
    for name, service in data["services"].items():
        if not isinstance(service, dict):
            raise Refused(f"service {name} is not a mapping")
        # Read before compose does: it resolves some keys away (`extends`, `env_file`), and what
        # they named would then look like the plugin's own words.
        _only(service, _MAY_INTERPOLATE | _PLAIN | _CHECKED, f"service {name}")
    volumes = data.get("volumes") or {}
    if not isinstance(volumes, dict) or not all(v is None or isinstance(v, dict) for v in volumes.values()):
        raise Refused("the plugin's compose file has volumes that are not a mapping")
    for name, volume in volumes.items():
        # `driver_opts` can turn a volume into any folder of the host, `external` and `name` into any volume.
        _only(volume or {}, set(), f"volume {name}")
    return data


def _only(data: dict, allowed: set[str], who: str) -> None:
    extra = sorted(str(k) for k in data if k not in allowed)
    if extra:
        raise Refused(f"{who} uses {', '.join(extra)}, which a plugin may not")


def _own(name: object, plugin_id: str, what: str) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name) or not name.startswith(f"{plugin_id}-"):
        raise Refused(f"{what} {name} does not start with {plugin_id}-")
    return name


def _texts(value: object) -> Iterator[str]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _texts(k)
            yield from _texts(v)
    elif isinstance(value, list):
        for v in value:
            yield from _texts(v)
    elif isinstance(value, str):
        yield value


def _dollars(key: str, value: object, service: str) -> None:
    if key not in _MAY_INTERPOLATE:
        if any("$" in text for text in _texts(value)):
            raise Refused(f"{key} of service {service} holds a $: a variable may stand only in "
                          f"{', '.join(sorted(_MAY_INTERPOLATE))}")
    elif any("$" in _RESOLVES.sub("", text) for text in _texts(value)):
        raise Refused(f"{key} of service {service} holds a $ that is not $$, ${{NAME}} or ${{NAME:-default}}")


def _volume(mount: dict, service: str, volumes: set[str], plugin_id: str, folder: Path) -> dict:
    where = f"a volume of service {service}"
    kind = mount.get("type")
    _only(mount, {"type", "source", "target", "read_only", "volume", "bind", "tmpfs"}, where)
    if not isinstance(mount.get("target"), str):
        raise Refused(f"{where} has no target")
    out = {"type": kind, "target": mount["target"]}
    if kind == "volume":
        if mount.get("source") not in volumes:
            raise Refused(f"{where} is not one of the plugin's own volumes")
        return {**out, "source": mount["source"], "read_only": bool(mount.get("read_only"))}
    if kind == "bind":
        source = PurePosixPath(str(mount.get("source")))
        if ".." in source.parts or not source.is_relative_to(PurePosixPath(folder)):
            raise Refused(f"{where} is outside the plugin's folder")
        # Read-only whatever it says: a file written there would no longer match the build record.
        inside = source.relative_to(PurePosixPath(folder))
        if not (folder / inside).exists():
            raise Refused(f"{where} is {inside}, which the plugin does not have")
        return {**out, "source": f"./core-plugins/{plugin_id}/{inside}", "read_only": True,
                "bind": {"create_host_path": False}}
    if kind == "tmpfs":
        return out
    raise Refused(f"{where} is of a type a plugin may not use")


def _logging(value: object, where: str) -> None:
    if not isinstance(value, dict) or value.get("driver", "json-file") not in _LOG_DRIVERS:
        raise Refused(f"{where} may log only with {' or '.join(sorted(_LOG_DRIVERS))}")
    _only(value, {"driver", "options"}, f"logging of {where}")
    _only(value.get("options") or {}, _LOG_OPTIONS, f"logging of {where}")


def network(plugin_id: str) -> str:
    """The one its services are on, and nothing else: the project's default network also holds
    services of RedAmon."""
    return f"core-{plugin_id}"


def names(data: dict) -> set[str]:
    return {name for part in ("services", "volumes", "networks") for name in data.get(part) or {}}


def pinned_images(data: dict) -> list[str]:
    return sorted({s["image"] for s in data["services"].values() if _PINNED_IMAGE.fullmatch(s["image"])})


def build(raw: bytes, manifest: dict, folder: Path, normalize: Callable[[dict, Path], dict],
          taken: Set[str] = frozenset()) -> dict:
    """The overlay to load. `normalize` runs `docker compose config` on what `parse` accepted.

    `taken` are the names of RedAmon and of the other plugins. Compose merges two services of one
    name into one, so a plugin that repeats a name would put its image in the other's place, with
    the other's mounts.
    """
    plugin_id = manifest["id"]
    config = normalize(parse(raw), folder)
    volumes = {_own(name, plugin_id, "volume") for name in config.get("volumes") or {}}
    # The one compose gives a file that names none.
    _only(config.get("networks") or {}, {"default"}, "the plugin's compose file as networks")
    if set(manifest.get("owns", {}).get("volumes", [])) - volumes:
        raise Refused("owns.volumes names a volume the plugin's compose file does not have")

    images = {f"redamon-core-{plugin_id}-{path.partition('/')[2]}:latest" for path in manifest.get("images", [])}
    asked = {(c["service"], c["capability"]) for c in manifest.get("capabilities", [])}
    services = {}
    for name, service in config["services"].items():
        _own(name, plugin_id, "service")
        _only(service, _MAY_INTERPOLATE | _PLAIN | _CHECKED, f"service {name}")
        for key, value in service.items():
            _dollars(key, value, name)
        image = service.get("image")
        if image not in images and not (isinstance(image, str) and _PINNED_IMAGE.fullmatch(image)):
            raise Refused(f"the image of service {name} is neither one of the plugin's own nor pinned by digest")
        if set(service.get("networks") or {}) - {"default"}:
            raise Refused(f"service {name} joins a network that is not its own")
        added = {(name, str(cap).removeprefix("CAP_")) for cap in service.get("cap_add") or []}
        if added - asked:
            raise Refused(f"service {name} adds a capability that {plugin_id} gives no reason for: "
                          f"{', '.join(sorted(cap for _, cap in added - asked))}")
        if "logging" in service:
            _logging(service["logging"], f"service {name}")
        if set(service.get("security_opt") or []) - {"no-new-privileges:true"}:
            raise Refused(f"service {name} sets a security_opt a plugin may not")
        if set(service.get("depends_on") or {}) - set(config["services"]):
            raise Refused(f"service {name} depends on a service that is not the plugin's")
        kept = {k: v for k, v in service.items() if k not in ("labels", "networks", "volumes")}
        services[name] = {**kept, "labels": {LABEL: plugin_id}, "networks": [network(plugin_id)],
                          "volumes": [_volume(m, name, volumes, plugin_id, folder)
                                      for m in service.get("volumes") or []]}
    out = {"services": services, "volumes": {name: {"labels": {LABEL: plugin_id}} for name in sorted(volumes)},
           "networks": {network(plugin_id): {"labels": {LABEL: plugin_id}}}}
    repeated = sorted(names(out) & taken)
    if repeated:
        raise Refused(f"{repeated[0]} is a name RedAmon or another plugin already uses")
    return out
