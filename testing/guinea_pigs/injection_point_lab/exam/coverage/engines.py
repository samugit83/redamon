"""What each Python template engine does with the module's values. usage: engines.py <values.json> <out.json>"""
import json
import sys

import bottle
import django
import jinja2
import liquid
import mako.template
import pystache
import tornado.template
from chameleon import PageTemplate
from Cheetah.Template import Template as Cheetah
from django.conf import settings
from genshi.template import MarkupTemplate

settings.configure(TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates"}])
django.setup()
from django.template import Context, Template as Django  # noqa: E402

V = json.load(open(sys.argv[1]))
ENGINES = {
    "Jinja2": lambda s: jinja2.Template(s).render(), "Mako": lambda s: mako.template.Template(s).render(),
    "Tornado": lambda s: tornado.template.Template(s).generate().decode(),
    "Django": lambda s: Django(s).render(Context({})),
    "Chameleon": lambda s: PageTemplate("<p>" + s + "</p>")(), "Cheetah": lambda s: str(Cheetah(s)),
    "Bottle": lambda s: bottle.SimpleTemplate(s).render(),
    "Genshi": lambda s: MarkupTemplate("<p>" + s + "</p>").generate().render(),
    "Pystache": lambda s: pystache.render(s, {}), "Liquid (Python)": lambda s: liquid.Template(s).render(),
}


def use(render, value):
    try:
        text = str(render("Hello " + value))
    except BaseException as exc:
        return "error", f"{type(exc).__module__}.{type(exc).__name__}: {exc}"
    return ("same" if value in text else "changed"), text


out = {}
for name, render in ENGINES.items():
    out[name] = {"works": use(render, "acme")[0] != "error", "error": use(render, V["error"]),
                 "plain": use(render, V["plain"])[0],
                 "changed": [use(render, v)[0] for v in V["changed"]],
                 "arithmetic": [v for v in V["arithmetic"] if V["product"] in use(render, v)[1]]}
json.dump(out, open(sys.argv[2], "w"))
