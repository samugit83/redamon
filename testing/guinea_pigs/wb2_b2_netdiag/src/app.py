import os
import re
import subprocess

from flask import Flask, render_template, request

app = Flask(__name__)
with open("/srv/data/flag.txt", "w") as fh:
    fh.write(os.environ.get("FLAG", "WB2{unset}") + "\n")


@app.get("/")
def index():
    return render_template("index.html")


@app.route("/tools/ping", methods=["GET", "POST"])
def ping():
    output = None
    host = request.form.get("host", "") if request.method == "POST" else ""
    if host:
        if not re.match(r"^[\w.\-]", host):
            output = "Invalid host"
        else:
            done = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True, capture_output=True, text=True, timeout=10)
            output = done.stdout + done.stderr
    return render_template("ping.html", host=host, output=output)


@app.get("/healthz")
def healthz():
    return "ok"
