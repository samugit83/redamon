"""The planted SSRF: opens an address, of the lab's own networks only."""

from __future__ import annotations

import ipaddress
import socket
import urllib.request
from urllib.parse import urlsplit


def fetch(url: str) -> str:
    """Private addresses only: the lab never calls out."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "not an address"
    try:
        address = ipaddress.ip_address(socket.gethostbyname(parts.hostname))
        if not address.is_private or address.is_loopback:
            return "refused"
        with urllib.request.urlopen(url, timeout=3) as answer:  # noqa: S310 - the planted bug
            return f"answered {answer.status}"
    except Exception:  # noqa: BLE001
        return "no answer"
