import importlib
import os

import kit

ROLE = os.environ["ROLE"]            # portal | api | outsider
kit.serve(importlib.import_module("cloud" if ROLE == "api" else "pages").__dict__[ROLE])
