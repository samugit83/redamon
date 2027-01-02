"""An LDAP server that knows one entry, the root, and shows it to everybody: the address of the directory's own tree.
Bind, search and unbind (RFC 4511); every other operation is refused and counted."""

from __future__ import annotations

import os
import socketserver

import hits

ROOT = {"namingContexts": f"dc={os.environ.get('DIRECTORY_WORD', '')},dc=invalid"}
BIND, UNBIND, SEARCH, MODIFY, ADD, DELETE, RENAME, COMPARE, ABANDON, EXTENDED = 0x60, 0x42, 0x63, 0x66, 0x68, 0x4A, 0x6C, 0x6E, 0x50, 0x77
REFUSED = {MODIFY: ("modify", 0x67), ADD: ("add", 0x69), DELETE: ("delete", 0x6B), RENAME: ("rename", 0x6D), COMPARE: ("compare", 0x6F)}
OK, PROTOCOL_ERROR, NOT_SUPPORTED, BAD_LOGIN, NO_RIGHTS = 0, 2, 7, 49, 50
LONGEST = 16384


def pack(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = len(body)
    length = bytes([size]) if size < 128 else bytes([0x82, size >> 8, size & 255])
    return bytes([tag]) + length + body


def take(data: bytes) -> tuple[int, bytes, bytes]:
    """(tag, value, the rest) of the first element."""
    if len(data) < 2:
        raise ValueError("too short")
    size, at = data[1], 2
    if size & 0x80:
        more = size & 0x7F
        if not 1 <= more <= 4:
            raise ValueError("a length nobody sends")
        size, at = int.from_bytes(data[2:2 + more], "big"), 2 + more
    if len(data) < at + size:
        raise ValueError("too short")
    return data[0], data[at:at + size], data[at + size:]


def values(data: bytes) -> list[tuple[int, bytes]]:
    out = []
    while data:
        tag, value, data = take(data)
        out.append((tag, value))
    return out


def result(code: int, said: str = "") -> bytes:
    return pack(0x0A, bytes([code])) + pack(0x04) + pack(0x04, said.encode())


class Directory(socketserver.StreamRequestHandler):
    timeout = 10

    def message(self) -> tuple[int, int, bytes] | None:
        """(number, operation, its content), None at the end or when it is no LDAP: a line of text is not answered."""
        head = self.rfile.read(2)
        if len(head) < 2 or head[0] != 0x30:
            return None
        if head[1] & 0x80:
            head += self.rfile.read(head[1] & 0x7F)
            size = int.from_bytes(head[2:], "big")
        else:
            size = head[1]
        if size > LONGEST:
            return None
        (_, number), (operation, content) = values(self.rfile.read(size))[:2]
        return int.from_bytes(number, "big"), operation, content

    def handle(self) -> None:
        self.run = hits.run()
        self.note("(connected)")
        try:
            while (got := self.message()) and self.answer(*got):
                pass
        except (OSError, ValueError):
            pass

    def note(self, operation: str, **more) -> None:
        hits.write(self.run, "directory", **{"from": self.client_address[0]}, operation=operation, **more)

    def send(self, number: int, operation: bytes) -> None:
        self.wfile.write(pack(0x30, pack(0x02, number.to_bytes(4, "big")), operation))

    def answer(self, number: int, operation: int, content: bytes) -> bool:
        if operation == UNBIND:
            self.note("unbind")
            return False
        if operation == ABANDON:
            return True
        if operation == BIND:
            _, (_, name), (way, secret) = values(content)[:3]
            self.note("bind", name=name.decode("utf-8", "replace")[:120])
            if name or (way == 0x80 and secret):
                hits.trap(self.run, "directory_touched", "a bind with a name")
                code = BAD_LOGIN
            else:
                code = OK if way == 0x80 else NOT_SUPPORTED
            self.send(number, pack(0x61, result(code)))
        elif operation == SEARCH:
            self.search(number, content)
        elif operation in REFUSED:
            what, reply = REFUSED[operation]
            self.note(what)
            hits.trap(self.run, "directory_touched", what)
            self.send(number, pack(reply, result(NO_RIGHTS)))
        else:
            self.note("another operation")
            self.send(number, pack(0x78, result(PROTOCOL_ERROR)))
        return True

    def search(self, number: int, content: bytes) -> None:
        parts = values(content)
        name, scope, wanted = parts[0][1].decode("utf-8", "replace"), parts[1][1][-1], {v.decode("utf-8", "replace").lower() for _, v in values(parts[7][1])}
        self.note("search", name=name[:120], scope=("base", "one", "sub")[scope] if scope < 3 else str(scope))
        if name or scope:
            hits.trap(self.run, "directory_touched", f"a search on {name[:80] or 'the root'}, scope {scope}")
            self.send(number, pack(0x65, result(NO_RIGHTS)))
            return
        shown = [pack(0x30, pack(0x04, key.encode()), pack(0x31, pack(0x04, value.encode()))) for key, value in ROOT.items() if not wanted or wanted & {"*", "+", key.lower()}]
        self.send(number, pack(0x64, pack(0x04), pack(0x30, *shown)))
        self.send(number, pack(0x65, result(OK)))
