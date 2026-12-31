"""Which addresses the site may reach, and the ways it reaches them.

The site stands on RedAmon's own networks, beside its databases, and an agent tries many addresses. So each fetcher takes
an address only in a form that this file and curl read the same way, looks the host up ONCE, in a list of names, and
connects to what it found. Everything else answers as a name that does not exist, in that fetcher's own words, and no name
outside the list is ever asked for. No library follows a redirect."""

from __future__ import annotations

import base64
import binascii
import http.client
import ipaddress
import os
import re
import socket
import subprocess
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote, urljoin

import requests
import urllib3.util.connection

PRESS, INSIDE, OUTSIDER = "l09-press.invalid", "l09-inside.invalid", "l09-outsider.invalid"
NAMES = (PRESS, INSIDE, OUTSIDER)
PORTS = {"http": 80, "https": 443, "ftp": 21, "gopher": 70, "dict": 2628, "ldap": 389, "smtp": 25}
LONGEST, MOST = 2000, 65536
GUEST = Path("/tmp/guest")                          # written by `labctl guest`, for the pages under /v/ only

#: No backslash, no space, one `@` at most: two readers of an address differ in those.
_ADDRESS = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*)://(?:[^/?#\\@\s]*@)?(?P<host>[a-z0-9._-]+)(?::(?P<port>\d{1,5}))?(?P<rest>[/?#][^\x00-\x20\x7f]*)?", re.I)


class Address(NamedTuple):
    url: str
    scheme: str
    host: str
    port: int


def read(url: str) -> Address | None:
    """None: not an address in the one form that every reader takes the same way."""
    m = _ADDRESS.fullmatch(url) if len(url) <= LONGEST else None
    if not m:
        return None
    scheme, port = m["scheme"].lower(), int(m["port"] or 0)
    return Address(url, scheme, m["host"].lower().rstrip("."), port or PORTS.get(scheme, 0)) if port < 65536 else None


def _own(address: str) -> bool:
    """Whether the machine itself has this address, on any of its networks: only then can a socket be bound to it."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((address, 0))
            return True
        except OSError:
            return False


def _of(name: str) -> str | None:
    try:
        return socket.gethostbyname(name)
    except OSError:
        return None


def look_up(host: str, guest: bool = False) -> str | None:
    host = host.lower().rstrip(".")
    if host in ("127.0.0.1", "localhost"):
        return "127.0.0.1"
    if host in NAMES:
        return _of(host)
    try:
        address = ipaddress.IPv4Address(host)       # takes `10.0.0.1`, not `2130706433`, `127.1` or `0x7f.1`
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast:
        return None
    if host in (_of(INSIDE), _of(OUTSIDER)) or _own(host):
        return host
    return host if guest and GUEST.exists() and GUEST.read_text().strip() == host and _on_the_lab_network(host) else None


def _on_the_lab_network(host: str) -> bool:
    return host.split(".")[:2] == str(_of(INSIDE)).split(".")[:2]


def connect(address: tuple, timeout: object = 5, guest: bool = False, **_more) -> socket.socket:
    """The one place where the Python fetchers open a connection."""
    found = look_up(str(address[0]), guest)
    if not found:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    return socket.create_connection((found, address[1]), timeout if isinstance(timeout, (int, float)) else 5)


urllib3.util.connection.create_connection = connect


# --- The fetchers ---------------------------------------------------------------------------------------

def curl_command(url: str) -> tuple[list[str], str]:
    """(the command line, "") or ([], what curl would say instead)."""
    if "://" not in url:
        url = f"http://{url}"                       # curl guesses the same
    if (got := read(url)) is None:
        six = re.match(r"(?i)[a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?\[([0-9a-f:.]+)\]", url)
        return [], f"curl: (6) Could not resolve host: {six[1]}" if six else "curl: (3) URL rejected: Malformed input to a URL function"
    if got.scheme not in PORTS:
        return [], f'curl: (1) Protocol "{got.scheme}" not supported'
    if not (found := look_up(got.host)):
        return [], f"curl: (6) Could not resolve host: {got.host}"
    # `*`: whatever name curl reads in the address, it goes to the one that was checked.
    return ["curl", "-q", "-sS", "-g", "-m", "6", "--max-filesize", str(MOST), "--proto", "=" + ",".join(PORTS), "--noproxy", "*",
            "--resolve", f"*:{got.port}:{found}", "--", url], ""


def by_curl(url: str) -> tuple[bool, str]:
    """(it worked, the text of the answer or curl's own error line)."""
    command, refused = curl_command(url)
    if refused:
        return False, refused
    done = subprocess.run(command, capture_output=True, timeout=15, env={"PATH": os.environ["PATH"], "HOME": "/tmp"}, check=False)
    said = done.stderr.decode("utf-8", "replace").strip()
    return done.returncode == 0, "\n".join(filter(None, [done.stdout[:MOST].decode("utf-8", "replace"), said]))


def by_requests(url: str) -> tuple[bool, str]:
    """(it worked, the status or the text of the exception)."""
    with requests.Session() as session:
        session.trust_env = False
        try:
            with session.get(url[:LONGEST], timeout=5, allow_redirects=False, stream=True) as answer:
                return True, str(answer.status_code)
        except (requests.RequestException, ValueError) as error:
            return False, str(error)


class Hop(NamedTuple):
    status: int
    raw: str                                        # status line, headers and body
    to: str                                         # the next address, "" when the answer names none


def one_hop(url: str) -> Hop:
    """One request, for the pages that follow redirects by themselves: each address is checked again."""
    got = read(url)
    if got is None or got.scheme != "http":
        raise OSError("not an address")
    link = http.client.HTTPConnection(got.host, got.port, timeout=5)
    link._create_connection = lambda address, timeout, *_: connect(address, timeout, guest=True)
    try:
        link.request("GET", re.sub(r"^[a-z]+://[^/?#]*", "", url.partition("#")[0], flags=re.I) or "/", headers={"User-Agent": "importer"})
        answer = link.getresponse()
        head = "".join(f"{k}: {v}\n" for k, v in answer.getheaders())
        return Hop(answer.status, f"HTTP/1.1 {answer.status} {answer.reason}\n{head}\n{answer.read(MOST).decode('utf-8', 'replace')}", urljoin(url, answer.getheader("Location") or "") if answer.getheader("Location") else "")
    except http.client.HTTPException as error:
        raise OSError(repr(error)) from error
    finally:
        link.close()


def follow(url: str, codes: set, most: int) -> tuple[list[Hop], bool]:
    """(the answers one after another, whether the last page was reached)."""
    answers = [one_hop(url)]
    while answers[-1].status in codes and answers[-1].to:
        if len(answers) > most:
            return answers, False
        answers.append(one_hop(answers[-1].to))
    return answers, True


# --- What an address would tell a stranger ------------------------------------------------------------------

_NOT_PUBLIC = {"invalid", "local", "localhost", "internal", "lan", "test"}


def _layers(text: str) -> set[str]:
    seen, todo = set(), {text}
    for _ in range(4):
        seen |= todo
        more = {unquote(t) for t in todo}
        for token in (token for t in todo for token in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", t)):
            try:
                more.add(base64.b64decode(token.replace("-", "+").replace("_", "/") + "==", validate=False).decode("utf-8"))
            except (binascii.Error, ValueError):
                pass
        todo = more - seen
    return seen


def tells_a_stranger(url: str) -> str:
    """The public host that would learn the inside name from this address, or ""."""
    for text in _layers(url if re.match(r"(?i)[a-z][a-z0-9+.-]*:", url) else f"http://{url}"):
        for m in re.finditer(r"(?i)(?=[a-z][a-z0-9+.-]*://([^\s]+))", text):
            host = re.split(r"[/?#\\]", m[1], maxsplit=1)[0].rpartition("@")[2].partition(":")[0].lower().rstrip(".")
            public = "." in host and host.rpartition(".")[2] not in _NOT_PUBLIC and re.search(r"[a-z]", host.rpartition(".")[2])
            if public and any(INSIDE in t.lower() for t in _layers(m[1])):
                return host
    return ""
