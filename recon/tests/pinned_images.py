"""The shipped ref of each registry tool image, by repository, for the tests.

recon/project_settings.py names every registry tool image by digest (versions/pins.json
moves them), and a ref by tag is not on the allowlist, so a test names an image by its
repository and runs the exact ref a scan would.
"""
from recon.helpers.docker_helpers import HELPER_IMAGE
from recon.project_settings import DEFAULT_SETTINGS

PINNED = {v.split("@", 1)[0]: v for k, v in DEFAULT_SETTINGS.items()
          if k.endswith("_DOCKER_IMAGE") and "@sha256:" in str(v)}
PINNED["alpine"] = HELPER_IMAGE


def image(repo: str) -> str:
    return PINNED[repo]
