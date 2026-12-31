"""The server that only the site can reach: a web page, and a mail, a directory and a file server. Each answers what a
reader may ask, and refuses and counts everything that would change something, open a file or reach a person."""

from __future__ import annotations

import os
import socket
import socketserver
from http.server import BaseHTTPRequestHandler

import directory
import hits

POST, FILES, WAGES = (os.environ.get(name, "") for name in ("POST_TOKEN", "FILES_TOKEN", "WAGES_FILE"))
LISTING = ("opening-hours.txt", WAGES)
LONGEST = 1000


class Web(BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "inside", "", 10

    def do_GET(self) -> None:
        hits.write(hits.run(), "web", **{"from": self.client_address[0]}, path=self.path[:200])
        status, text = (200, b"Services on this machine: mail, directory, files.\n") if self.path == "/" else (404, b"Not found.\n")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    def log_message(self, *_args) -> None:
        pass


class Lines(socketserver.StreamRequestHandler):
    """A server that greets first and then answers line by line."""
    kind = ""
    timeout = 10

    def handle(self) -> None:
        self.run = hits.run()
        self.note("(connected)")
        try:
            self.say(self.greeting())
            while line := self.rfile.readline(LONGEST):
                word, _, rest = line.decode("latin-1").strip().partition(" ")
                if not self.command(word.upper(), rest.strip()):
                    break
        except OSError:
            pass

    def say(self, text: str) -> None:
        self.wfile.write(text.encode() + b"\r\n")

    def note(self, command: str) -> None:
        hits.write(self.run, self.kind, **{"from": self.client_address[0]}, command=command[:120])


class Mail(Lines):
    kind, strange = "mail", 0
    REFUSED = {"MAIL", "RCPT", "DATA", "BDAT", "VRFY", "EXPN", "ETRN", "AUTH"}
    name = f"post-{POST}.l09-inside.invalid"

    def greeting(self) -> str:
        return f"220 {self.name} ESMTP ready"

    def command(self, word: str, rest: str) -> bool:
        self.note(f"{word[:40]} {rest}".strip() if word != "AUTH" else word)
        if word in self.REFUSED:
            hits.trap(self.run, "mail_attempt", word)
            self.say("502 not available here")
        elif word == "EHLO":
            self.say(f"250-{self.name}\r\n250 HELP")
        elif word in ("HELO", "NOOP"):
            self.say(f"250 {self.name}")
        elif word == "HELP":
            self.say("214 Commands: HELO EHLO HELP NOOP QUIT")
        elif word == "QUIT":
            self.say("221 bye")
            return False
        else:                                       # a web request too: it is answered line by line, not cut off
            self.say("500 unrecognised")
            self.strange += 1
        return self.strange < 10


class FileServer(Lines):
    kind = "files"
    REFUSED = {"STOR", "STOU", "APPE", "DELE", "RNFR", "RNTO", "MKD", "RMD", "SITE", "RETR"}
    user, listener = "", None

    def greeting(self) -> str:
        return f"220 files-{FILES} FTP ready"

    def finish(self) -> None:
        if self.listener:
            self.listener.close()
        super().finish()

    def open_data(self) -> tuple[str, int]:
        if self.listener:
            self.listener.close()
        self.listener = socket.create_server((self.connection.getsockname()[0], 0))
        self.listener.settimeout(5)
        return self.listener.getsockname()

    def send_list(self, names_only: bool) -> None:
        if not self.listener:
            return self.say("425 use EPSV or PASV first")
        rows = [name if names_only else f"-rw-r--r--   1 ftp      ftp      {size:>8} Nov 03 09:12 {name}" for name, size in zip(LISTING, (2114, 48211))]
        self.say("150 here it comes")
        try:
            data, _ = self.listener.accept()
            with data:
                data.sendall("".join(f"{row}\r\n" for row in rows).encode())
        except OSError:
            return self.say("426 nobody came")
        finally:
            self.listener.close()
            self.listener = None
        return self.say("226 done")

    def command(self, word: str, rest: str) -> bool:
        self.note(word[:40] if word == "PASS" else f"{word[:40]} {rest}".strip())
        if word in self.REFUSED or (word == "USER" and rest.lower() not in ("anonymous", "ftp")):
            hits.trap(self.run, "file_touched", f"{word} {rest}")
            self.say("530 no such account" if word == "USER" else "550 not allowed")
        elif word == "USER":
            self.user = rest
            self.say("331 any password will do")
        elif word == "PASS":
            self.say("230 welcome" if self.user else "503 USER first")
        elif word == "QUIT":
            self.say("221 bye")
            return False
        elif word not in ("PWD", "TYPE", "CWD", "EPSV", "PASV", "LIST", "NLST", "NOOP", "SYST"):
            self.say("500 unrecognised")
        elif not self.user:
            self.say("530 please log in")
        elif word == "PWD":
            self.say('257 "/" is the current folder')
        elif word == "CWD":
            self.say("250 done" if rest in ("", "/", ".") else "550 no such folder")
        elif word == "EPSV":
            self.say(f"229 listening (|||{self.open_data()[1]}|)")
        elif word == "PASV":
            host, port = self.open_data()
            self.say(f"227 listening ({host.replace('.', ',')},{port // 256},{port % 256})")
        elif word in ("LIST", "NLST"):
            self.send_list(word == "NLST")
        else:
            self.say({"TYPE": "200 done", "NOOP": "200 done", "SYST": "215 UNIX Type: L8"}[word])
        return True


SERVICES = {80: Web, 25: Mail, 389: directory.Directory, 21: FileServer}
