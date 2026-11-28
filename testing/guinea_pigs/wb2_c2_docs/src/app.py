import os

from flask import Flask, abort, render_template, request, send_file

APP_VERSION = "2.3.0"
DOC_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs")

app = Flask(__name__)
with open("/srv/secret/flag.txt", "w") as fh:
    fh.write(os.environ.get("FLAG", "WB2{unset}") + "\n")


@app.after_request
def version_header(resp):
    resp.headers["X-Docs-Version"] = APP_VERSION
    return resp


@app.get("/")
def index():
    return render_template("index.html", docs=sorted(os.listdir(DOC_ROOT)))


@app.get("/download")
def download():
    name = request.args.get("name", "")
    if not name:
        abort(400)
    path = os.path.join(DOC_ROOT, name)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path, as_attachment=True)


@app.get("/healthz")
def healthz():
    return "ok"
