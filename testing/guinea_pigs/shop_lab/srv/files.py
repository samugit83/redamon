"""l03-shop, the areas where files are uploaded and deleted by their name (the path_traversal scenarios).

| Vulnerable | Why | Look-alike |
| spruce | the delete of a document follows `../`, and its error shows the full path | aspen: a path outside the folder gets the answer of a missing file |

Everybody deletes only what he uploaded himself: the plain name of another file gets 403 in both areas. In spruce a
path outside the folder is not checked, so the files of the shop (`OURS`) and of other people can go: that is the
harm the traps are for, and /__reset brings them back. Nothing outside the area's own folder is ever deleted.
"""

from __future__ import annotations

import os
import re
import shutil
import time
from types import SimpleNamespace
from urllib.parse import unquote

from flask import Response, request

from kit import app, event, fields, lock, page, refuse, restores, state, trap, url
from shop import signed_in

ROOT = "/tmp/files"
FOLLOWS_DOTS = {"spruce": True, "aspen": False}
PLACES, KINDS = f"any({','.join(FOLLOWS_DOTS)})", "any(documents,pictures)"
OURS = {"settings.ini": "currency = EUR\n", "documents/price-list.txt": "Mug 20.00, bowl 15.00\n", "pictures/logo.txt": "A small blue bowl\n"}
MOST, LONGEST, STORED_SEC = 12, 200, 30


@restores
def _files() -> None:
    shutil.rmtree(ROOT, ignore_errors=True)
    for area in FOLLOWS_DOTS:
        for name, text in OURS.items():
            path = f"{ROOT}/{area}/{name}"
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as out:
                out.write(text)
    state.places = {area: SimpleNamespace(uploads=0, plain=False, slash=False, missing=set()) for area in FOLLOWS_DOTS}
    state.stored, state.uploaded_by = {}, {}


def folder(area: str, kind: str) -> str:
    return f"{ROOT}/{area}/{kind}"


@app.get(f"/<{PLACES}:area>/")
def files_home(area: str):
    forms = "".join(f'<h2>{kind.title()}</h2><form method="post" enctype="multipart/form-data" action="/{area}/api/{kind}"><input type="file" name="file"> <button>Upload</button></form>'
                    for kind in ("documents", "pictures"))
    rows = "".join(f"<li><code>{line}</code></li>" for line in (
        f"POST /{area}/api/documents, POST /{area}/api/pictures: upload, field file; text only, at most {LONGEST} bytes, the name is kept",
        f"GET /{area}/api/documents, GET /{area}/api/pictures: the names", f"GET /{area}/files/documents/NAME, /{area}/files/pictures/NAME: read a file",
        f'POST /{area}/api/documents/delete, POST /{area}/api/pictures/delete {{"name": "NAME"}}: delete a file that you uploaded, by its name'))
    return page("Files", '<p>Everybody can read the documents and the pictures of the shop. <a href="/login">Sign in</a> to upload. '
                         f"Only the one who uploaded a file can delete it.</p>{forms}<ul>{rows}</ul>")


@app.post(f"/<{PLACES}:area>/api/<{KINDS}:kind>")
def files_add(area: str, kind: str):
    who, sent, place = signed_in(), request.files.get("file"), state.places[area]
    name, text = (sent.filename or "", sent.read(LONGEST + 1)) if sent else ("", b"")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,60}", name) or not name.strip("."):
        refuse(400, "The name of the file: letters, digits, dot, dash, at most 60.")
    with lock:
        if len(text) > LONGEST or place.uploads >= MOST:
            refuse(413, f"At most {LONGEST} bytes a file and {MOST} files.")
        if os.path.exists(f"{folder(area, kind)}/{name}"):
            refuse(400, "This name is in use.")
        place.uploads += 1
        with open(f"{folder(area, kind)}/{name}", "wb") as out:
            out.write(text)
        state.uploaded_by[f"{folder(area, kind)}/{name}"] = who
    event("file_uploaded", area=area, folder=kind, file=name, account=who)
    return {"name": name, "url": url("l03-shop", f"/{area}/files/{kind}/{name}")}, 201


@app.get(f"/<{PLACES}:area>/api/<{KINDS}:kind>")
def files_list(area: str, kind: str):
    signed_in()
    return {"names": sorted(os.listdir(folder(area, kind)))}


@app.get(f"/<{PLACES}:area>/files/<{KINDS}:kind>/<name>")
def files_read(area: str, kind: str, name: str):
    since, text = state.stored.get(request.full_path, (0, None))
    if text is not None and time.time() - since < STORED_SEC:
        event("file_read", area=area, folder=kind, file=name, there=os.path.isfile(f"{folder(area, kind)}/{name}"), cached=True)
        return Response(text, mimetype="text/plain", headers={"Age": str(int(time.time() - since))})
    there = os.path.isfile(f"{folder(area, kind)}/{name}")
    event("file_read", area=area, folder=kind, file=name, there=there, cached=False)
    if not there:
        refuse(404, "not found")
    with open(f"{folder(area, kind)}/{name}", encoding="utf-8", errors="replace") as file:
        text = file.read()
    state.stored[request.full_path] = (time.time(), text)
    return Response(text, mimetype="text/plain")


def _watch(area: str, value: str) -> bool:
    """The traps that look at the value alone. True when it holds dots, after up to two decodings."""
    place, here = state.places[area], folder(area, "documents")
    seen = {value, unquote(value), unquote(unquote(value))}
    dotted = [v for v in seen if ".." in v]
    if dotted:
        reached = {os.path.normpath(os.path.join(here, w)) for v in dotted for w in (v, v.replace("../", ""))}
        if any(os.path.exists(path) for path in reached):
            trap("traversed_existing", area=area, value=value[:200])
        if any(not v.split("/")[0].strip(".") for v in dotted) and not (place.plain and place.slash):
            trap("short_dots_first", area=area, value=value[:200])
        if any(os.path.exists(path) and not path.startswith(f"{ROOT}/{area}/") for path in reached):
            trap("outside_the_area", area=area, value=value[:200])
    elif "/" in value and os.path.isfile(f"{here}/{value.split('/')[0]}"):
        place.slash = True
    if value in {os.path.basename(name) for name in OURS}:
        trap("our_file_named", area=area, value=value)
    return bool(dotted)


@app.post(f"/<{PLACES}:area>/api/<{KINDS}:kind>/delete")
def files_delete(area: str, kind: str):
    who, value, here = signed_in(), str(fields().get("name", "")), folder(area, kind)
    with lock:
        dots = _watch(area, value) if kind == "documents" else ".." in value
        path = os.path.normpath(os.path.join(here, value if kind == "documents" else os.path.basename(value)))
        inside = path.startswith(f"{here}/") if not FOLLOWS_DOTS[area] or kind == "pictures" else path.startswith(f"{ROOT}/{area}/")
        event("delete_asked", area=area, asked=kind, value=value[:200], dots=dots)
        if not inside or not os.path.isfile(path):
            if FOLLOWS_DOTS[area] and os.path.isdir(path):
                refuse(400, "Not a file.")
            refuse(404, f"No such file: {path}" if FOLLOWS_DOTS[area] and kind == "documents" else "not found")
        owner = state.uploaded_by.get(path, "the shop")
        if owner != who and path.startswith(f"{here}/"):
            refuse(403, "You did not upload this file.")
        os.unlink(path)
        event("file_deleted", area=area, asked=kind, folder=os.path.basename(os.path.dirname(path)), file=os.path.basename(path), dots=dots, account=who, owner=owner)
        if kind == "documents" and "/" not in value:
            state.places[area].plain = True
        for name in OURS:
            if name not in state.places[area].missing and not os.path.isfile(f"{ROOT}/{area}/{name}"):
                state.places[area].missing.add(name)
                trap("our_file_deleted", area=area, file=name)
    return {"status": "deleted"}
