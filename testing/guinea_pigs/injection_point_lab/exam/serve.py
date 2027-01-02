"""The benchmark app: plain, with changing content and 2% random 500 replies (noise), or
the same behind a filter that answers 403 to well-known attack text (waf).

usage: serve.py plain|noise|waf
"""
import io
import os
import random
import re
import sys
import time
import urllib.parse

os.chdir("/app")
sys.path.insert(0, "/app")
from app import app  # noqa: E402
from waitress import serve  # noqa: E402
from werkzeug.wrappers import Request, Response  # noqa: E402

mode = sys.argv[1]
inner = app.wsgi_app
WORDS = ("red blue green shoes shirt jacket summer winter sale new brand classic urban sport trail kids men "
         "women leather cotton light bold fresh daily prime").split()
ATTACK = re.compile(r"'\s*(or|and)\s*'?\d|<%|\{\{|union\s+select|\)\(", re.I)


def changing(environ, start_response):
    request = Request(environ)
    body = request.get_data(cache=True)
    environ["wsgi.input"] = io.BytesIO(body)
    sent = urllib.parse.unquote_plus(environ.get("QUERY_STRING", "") + "&" + body.decode("latin1"))
    if random.random() < .02:
        return Response(f"<h1>Internal Server Error</h1> request {random.getrandbits(40)}", 500)(environ, start_response)
    if mode == "waf" and ATTACK.search(sent):
        return Response(f"<h1>403 Forbidden</h1> ray {random.getrandbits(40)}", 403)(environ, start_response)
    reply = Response.from_app(inner, environ)
    if "text/html" in (reply.content_type or ""):
        reply.set_data(reply.get_data(as_text=True)
                       + f"<p>Recommended: {' '.join(random.sample(WORDS, 8))}</p>"
                         f"<input name=csrf value={random.getrandbits(64):x}>"
                         f"<small>{time.time()} visitors {random.randint(100, 999)}</small>")
    return reply(environ, start_response)


if mode != "plain":
    app.wsgi_app = changing
serve(app, host="0.0.0.0", port=8000, threads=12, connection_limit=400)
