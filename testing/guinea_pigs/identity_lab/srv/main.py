import importlib
import os

from waitress import serve

import kit

for pages in {"app": ("federated", "takeover", "signed"), "sibling": ("small",), "outsider": ("small",)}.get(kit.ROLE, (kit.ROLE,)):
    importlib.import_module(pages)
# waitress drops X-Forwarded-For from a client it does not trust, and one trap reads it.
serve(kit.app, host="0.0.0.0", port=80, threads=16, clear_untrusted_proxy_headers=False)
