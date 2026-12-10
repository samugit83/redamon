"""The allowlisted ref of each registry tool image, by repository, for the tests.

The broker allowlists registry images by digest only (versions/pins.json moves them),
so a test names an image by its repository and runs the exact ref the broker ships.
"""
import broker

PINNED = {ref.split("@", 1)[0]: ref for ref in broker._DEFAULT_ALLOWED_IMAGES if "@sha256:" in ref}


def image(repo: str) -> str:
    return PINNED[repo]


def digest(repo: str) -> str:
    """The `tag` a `docker pull <pinned ref>` sends: sha256:<hex>."""
    return PINNED[repo].split("@", 1)[1]
