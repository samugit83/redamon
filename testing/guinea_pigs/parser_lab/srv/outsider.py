"""Another company's site that pages of the lab name. Nobody has a reason to ask it."""

from kit import app, page


@app.route("/", defaults={"_": ""}, methods=["GET", "POST", "PUT", "DELETE"])
@app.route("/<path:_>", methods=["GET", "POST", "PUT", "DELETE"])
def anything(_):
    return page("Northgate Print", "<p>Cards, badges and paper.</p>")
