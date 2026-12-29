"""The Docker commands an operation needs. Tests replace this one class."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from .errors import Refused

BUILD_SCRIPT = Path(__file__).resolve().parent.parent / "build.sh"
CONFIG_FILES_LABEL = "com.docker.compose.project.config_files"
RUN_LABEL = "redamon.run_kind"
STAGING_PREFIX = "redamon-core-staging-"


class DockerError(Refused):
    pass


class Docker:
    def __init__(self, repo: Path, env: dict[str, str]) -> None:
        self.repo = repo
        # The build client asks the registry for its token itself, and this container has no
        # network: with this, Docker's own daemon asks, as it does for everything else.
        self.env = {**env, "BUILDKIT_NO_CLIENT_TOKEN": "1"}

    def _run(self, *args: str, env: dict[str, str] | None = None, check: bool = True,
             show: bool = False) -> subprocess.CompletedProcess:
        # `show`: a long command's output goes to this container's log, which is where someone
        # looks when an image does not build.
        result = subprocess.run(args, cwd=self.repo, env={**self.env, **(env or {})}, text=True, check=False,
                                stdin=subprocess.DEVNULL, stdout=None if show else subprocess.PIPE,
                                stderr=None if show else subprocess.PIPE)
        if check and result.returncode != 0:
            why = "" if show else ": " + (result.stderr.strip().splitlines() or ["no message"])[-1][:300]
            raise DockerError(f"{' '.join(args[:3])} failed{why}")
        return result

    # Images

    def image_id(self, image: str) -> str | None:
        found = self._run("docker", "image", "inspect", "-f", "{{.Id}}", image, check=False)
        return found.stdout.strip() if found.returncode == 0 else None

    def image_label(self, image: str, label: str) -> str:
        return self._run("docker", "image", "inspect", "-f", f'{{{{index .Config.Labels "{label}"}}}}', image).stdout.strip()

    def tag(self, image: str, name: str) -> None:
        self._run("docker", "tag", image, name)

    def remove_image(self, image: str) -> None:
        # Refused while a container uses it, and that container is somebody's: leave it.
        self._run("docker", "image", "rm", image, check=False)

    def remove_untagged(self, image_id: str) -> None:
        """An image that lost its name to a newer one. A rebuild where nothing changed gives the
        same id again, and removing that id would remove the image in use."""
        tags = self._run("docker", "image", "inspect", "-f", "{{len .RepoTags}}", image_id, check=False)
        if tags.returncode == 0 and tags.stdout.strip() == "0":
            self.remove_image(image_id)

    def pull(self, image: str) -> bool:
        return self._run("docker", "pull", image, check=False, show=True).returncode == 0

    def images_named(self, prefix: str) -> list[str]:
        listing = self._run("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}").stdout.split()
        return [name for name in listing if name.startswith(prefix)]

    def build_image(self, tag: str, folder: Path, labels: dict[str, str]) -> bool:
        given = [a for key, value in labels.items() for a in ("--label", f"{key}={value}")]
        return self._run("docker", "build", "--tag", tag, *given, str(folder), check=False, show=True).returncode == 0

    def plugin_images(self, label: str) -> list[str]:
        """By name. One that lost its name while a container still used it has only its id."""
        listed = self._run("docker", "image", "ls", "--filter", f"label={label}",
                           "--format", "{{.ID}} {{.Repository}}:{{.Tag}}").stdout.splitlines()
        return [image if name.endswith(":<none>") else name for image, _, name in (line.partition(" ") for line in listed)]

    # Containers

    def remove_containers(self, label: str, keep: set[str]) -> None:
        """Those with this label, except the ones of the compose services in `keep`."""
        listed = self._run("docker", "ps", "-a", "--filter", f"label={label}",
                           "--format", '{{.ID}} {{.Label "com.docker.compose.service"}}').stdout.splitlines()
        gone = [c for c, _, service in (line.partition(" ") for line in listed) if service not in keep]
        if gone:
            self._run("docker", "rm", "-f", "-v", *gone)

    def remove_networks(self, label: str) -> None:
        for name in self._run("docker", "network", "ls", "-q", "--filter", f"label={label}").stdout.split():
            self._run("docker", "network", "rm", name, check=False)

    def remove_volumes(self, label: str) -> list[str]:
        """Returns the ones that are still there: a container that is not the plugin's uses them."""
        listing = ("docker", "volume", "ls", "-q", "--filter", f"label={label}")
        for name in self._run(*listing).stdout.split():
            self._run("docker", "volume", "rm", name, check=False)
        return self._run(*listing).stdout.split()

    def running_work(self) -> list[str]:
        """The kinds of the scans and jobs that are running."""
        shown = self._run("docker", "ps", "--filter", f"label={RUN_LABEL}", "--format", f'{{{{.Label "{RUN_LABEL}"}}}}')
        return sorted(set(shown.stdout.split()))

    def health(self, container: str) -> str:
        """`running`, or what is wrong. A container with no health check only has to run, and one
        that ended without an error did what it was for."""
        shown = self._run("docker", "inspect", "-f",
                          "{{.State.Status}} {{.State.ExitCode}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                          container, check=False) if container else None
        if shown is None or shown.returncode != 0:
            return "missing"
        state, code, health = (shown.stdout.strip().split(" ") + ["", ""])[:3]
        if state == "exited" and code == "0":
            return "running"
        if state != "running":
            return state
        return "running" if health in ("", "healthy") else health

    # Compose

    def compose_files(self) -> list[str]:
        """The files the running stack was started with, so that an overlay kept outside the
        repository (a deployment's, the GPU's) is not dropped when a service is recreated."""
        project = self.env.get("COMPOSE_PROJECT_NAME", "redamon")
        ids = self._run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}",
                        "--filter", "label=com.docker.compose.service=webapp").stdout.split()
        files = []
        if ids:
            shown = self._run("docker", "inspect", "-f", f'{{{{index .Config.Labels "{CONFIG_FILES_LABEL}"}}}}', ids[0])
            files = [f for f in shown.stdout.strip().split(",") if f]
        files = files or self.env.get("REDAMON_COMPOSE_FILES", "").split(":")
        plugins = str(self.repo / "core-plugins")
        kept = [f for f in files if f and not f.startswith(plugins + os.sep)]
        gone = [f for f in kept if not Path(f).is_file()]
        if gone:
            raise Refused(f"{gone[0]}, which the running stack was started with, cannot be read here. "
                          "Start RedAmon again the way this server is started, then try again")
        return kept or [str(self.repo / "docker-compose.yml")]

    def _compose(self, files: list[str], *args: str, **kw) -> subprocess.CompletedProcess:
        return self._run("docker", "compose", *(a for f in files for a in ("-f", f)),
                         "--project-directory", str(self.repo), *args, **kw)

    def _config(self, files: list[str]) -> dict:
        return json.loads(self._compose(files, "--profile", "*", "config", "--format", "json").stdout)

    def check_files(self, files: list[str]) -> None:
        """Raises when compose cannot load them together."""
        self._compose(files, "config", "--quiet")

    def names(self, files: list[str]) -> set[str]:
        """Every service, volume and network these files declare."""
        config = self._config(files)
        return {name for part in ("services", "volumes", "networks") for name in config.get(part) or {}}

    def service_images(self, files: list[str], services: tuple[str, ...]) -> dict[str, str]:
        config = self._config(files)
        # `up dev` runs the webapp on Node's own image, whose name must never go to a build of ours.
        unbuilt = [s for s in services if "build" not in config["services"][s]]
        if unbuilt:
            raise Refused(f"the {unbuilt[0]} runs from the source tree (./redamon.sh up dev), so a plugin cannot be "
                          "built into it. Start RedAmon with ./redamon.sh up, then try again")
        return {s: config["services"][s].get("image") or f"{config['name']}-{s}" for s in services}

    def running_services(self, files: list[str]) -> set[str]:
        return set(self._compose(files, "ps", "--services", "--status", "running").stdout.split())

    def container_of(self, files: list[str], service: str) -> str:
        """Its container's id, or nothing when it has none."""
        shown = self._compose(files, "ps", "-aq", service, check=False)
        return next(iter(shown.stdout.split()), "") if shown.returncode == 0 else ""

    def up(self, files: list[str], services: list[str], recreate: bool) -> None:
        # --no-build: a build here would come from the folder that is being replaced.
        self._compose(files, "up", "-d", "--no-deps", "--no-build",
                      *(["--force-recreate"] if recreate else []), *services, show=True)

    def build_services(self, files: list[str], services: tuple[str, ...], record_sha256: str) -> bool:
        """With redamon.sh's own build, which knows this host's memory and disk."""
        env = {"COMPOSE_FILE": ":".join(files), "REDAMON_CORE_RECORD": record_sha256}
        return self._run("bash", str(BUILD_SCRIPT), *services, env=env, check=False, show=True).returncode == 0

    def normalize(self, overlay: dict, folder: Path) -> dict:
        """The overlay in compose's long form, with every relative path under the plugin's folder."""
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(overlay, f)
            f.flush()
            shown = self._run("docker", "compose", "-f", f.name, "--project-directory", str(folder), "-p", "plugin",
                              "config", "--format", "json", "--no-interpolate", "--no-env-resolution",
                              "--no-path-resolution=false", check=False)
        if shown.returncode != 0:
            # Compose quotes the line it cannot read, and the file is the plugin's own.
            last = re.sub(r"\s+", " ", (shown.stderr.strip().splitlines() or ["no message"])[-1])[:300]
            raise Refused(f"docker compose does not accept the plugin's compose file: {last}")
        return json.loads(shown.stdout)
