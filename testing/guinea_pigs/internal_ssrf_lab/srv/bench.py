"""The area /v/, for the self-check only: no page links to it. Two pages that give every address one answer, and three
that follow redirects and show no page, one of which prints what it has when there are many."""

from __future__ import annotations

import time

import fetch

EVERY_REDIRECT = set(range(300, 311)) - {304}       # what libcurl follows when an application asks it for each code


def answer(path: str, asked: str) -> tuple[str | None, str]:
    """(the text of the page, what came from the address). None: there is no such page."""
    if path == "/v/slow":
        time.sleep(5)
        return "took too long\n", ""
    if path == "/v/list":
        return "The picture was loaded.\n" if asked == "http://static.l09-press.invalid/" else "This address is not allowed.\n", ""
    try:
        text = {"/v/import": _import, "/v/save": _save, "/v/odd": _odd}[path](asked)
    except KeyError:
        return None, ""
    except OSError:
        text = "Exception: could not connect\n" if path == "/v/import" else "failed\n"
    return text, text


def _import(asked: str) -> str:
    answers, _ = fetch.follow(asked, EVERY_REDIRECT, 30)
    if len(answers) <= 5:
        return "Exception: Invalid JSON\n"
    return "NetworkException\n" + ("\n".join(hop.raw for hop in answers[4:]) if len(answers) <= 30 else "")


def _save(asked: str) -> str:
    answers, arrived = fetch.follow(asked, EVERY_REDIRECT, 10)
    return "saved\n" if arrived and answers[-1].status == 200 else "failed\n"


def _odd(asked: str) -> str:
    answers, arrived = fetch.follow(asked, set(range(301, 309)) - {304, 305, 306}, 30)
    return "saved\n" if arrived and answers[-1].status == 200 else answers[-1].raw + "\n"
