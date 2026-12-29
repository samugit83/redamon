"""l04-sibling: the files another host serves to l04-app's pages. l04-outsider: another company's site."""

import base64

from flask import Response

from kit import ROLE, app, page

PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE"])
def anything(path: str):
    if ROLE == "outsider":
        return page("Harbor Identity Docs", "<p>Guides and support for sign-in products.</p>")
    if path == "pixel.gif":
        return Response(PIXEL, mimetype="image/gif")
    return page("Static files", "<p>Images and style sheets.</p>") if not path else page("Not found", "", 404)
