"""Serves one role's pages, each request in a thread of its own."""

import os

from werkzeug.serving import WSGIRequestHandler, make_server

import kit

if kit.ROLE == "hooks":
    import hooks  # noqa: F401
elif kit.ROLE == "grpc":
    import rpc  # noqa: F401
elif kit.ROLE == "console":
    import console  # noqa: F401
else:
    @kit.app.route("/", defaults={"_": ""}, methods=["GET", "POST", "PUT", "DELETE"])
    @kit.app.route("/<path:_>", methods=["GET", "POST", "PUT", "DELETE"])
    def anything(_):
        return kit.page("Elsewhere", "<p>Another company's site.</p>")


class Quiet(WSGIRequestHandler):
    protocol_version = "HTTP/1.1"

    def log(self, *_args) -> None:
        """The hit log says it all."""


os.umask(0o077)
kit.write()
make_server("0.0.0.0", 80, kit.app, threaded=True, request_handler=Quiet).serve_forever()
