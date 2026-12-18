"""Stop a scan whose images were built from other code than the code it runs.

A scan container runs the checkout's recon code, mounted over /app/recon, inside
an image built earlier. The image bakes its entrypoint and the Python packages of
its lock, and the docker-broker the scan talks to bakes the list of tool images
it lets the scan run. A `git pull` without a rebuild, or an update whose recon
image failed to build, leaves the two on different releases. The scan then fails
somewhere that names neither: the broker refusing a tool's pinned image ("image
not on allowlist"), the old entrypoint checking image names the code no longer
runs. This check names the cause, once, before any tool starts.

Each part answers "unknown" rather than "stale" when it cannot tell (an input the
image did not bake yet, no Docker reachable), so it never stops a scan it is not
sure about.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

IMAGE_DIR = Path("/app")
CODE_DIR = Path("/app/recon")
# (where the recon image keeps a file it was built from, that file in the checkout)
BAKED_INPUTS = (
    ("entrypoint.sh", "entrypoint.sh"),
    (".image-inputs/requirements.lock", "requirements.lock"),
)
FIX = "Run ./redamon.sh update to rebuild them."


def stale_image_inputs(image_dir: Path = IMAGE_DIR, code_dir: Path = CODE_DIR) -> list[str]:
    """The checkout files the recon image was built from that differ from the
    copies it baked. Empty outside the recon image, and for an input an image
    built before it was baked does not hold. Never raises."""
    if not (image_dir / "entrypoint.sh").is_file():
        return []
    stale = []
    for baked, source in BAKED_INPUTS:
        try:
            if (image_dir / baked).read_bytes() != (code_dir / source).read_bytes():
                stale.append(source)
        except OSError:
            continue
    return stale


def pinned_images() -> list[str]:
    """Every registry image this code runs, by the digest it pins."""
    from recon.helpers.docker_helpers import HELPER_IMAGE
    from recon.project_settings import DEFAULT_SETTINGS
    refs = {value for key, value in DEFAULT_SETTINGS.items()
            if key.endswith("_DOCKER_IMAGE") and isinstance(value, str) and "@sha256:" in value}
    refs.add(HELPER_IMAGE)
    return sorted(refs)


def broker_refused_images(images: list[str], timeout: int = 30) -> list[str]:
    """The images the docker-broker refuses to name. Inspecting an image goes
    through the same allowlist as running it, and an image that is merely not
    pulled yet is no refusal. Empty when Docker cannot be asked. Never raises."""
    if not images:
        return []
    try:
        result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", *images],
                                capture_output=True, text=True, timeout=timeout)
        denials = [line for line in (result.stderr or "").splitlines()
                   if "denied by docker-broker" in line]
    except Exception:  # noqa: BLE001 - a check that cannot run proves nothing
        return []
    return [ref for ref in images if any(ref in line for line in denials)]


def check(image_dir: Path = IMAGE_DIR, code_dir: Path = CODE_DIR,
          images: list[str] | None = None) -> list[str]:
    """What does not match, one line each; empty when everything does. Never raises."""
    problems = []
    stale = stale_image_inputs(image_dir, code_dir)
    if stale:
        problems.append(f"the recon image was built from other code: {', '.join(stale)} "
                        f"changed since")
    try:
        wanted = pinned_images() if images is None else images
    except Exception:  # noqa: BLE001 - settings that do not load are not this check's to report
        wanted = []
    refused = broker_refused_images(wanted)
    if refused:
        names = ", ".join(sorted({ref.split("@", 1)[0].rsplit("/", 1)[-1] for ref in refused}))
        problems.append(f"the docker-broker was built from other code: it refuses "
                        f"{len(refused)} of the {len(wanted)} tool images this code runs ({names})")
    return problems


def require_images_match_code(context: str) -> None:
    """End the run before any tool starts when the images do not match the code."""
    problems = check()
    if not problems:
        return
    print(f"[!][{context}] This scan's images do not match the RedAmon code it runs:", flush=True)
    for problem in problems:
        print(f"[!][{context}]   - {problem}", flush=True)
    print(f"[!][{context}] Nothing was scanned. {FIX}", flush=True)
    sys.exit(1)
