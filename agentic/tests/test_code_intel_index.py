"""White-box deterministic index: routes per framework, params, leads (secrets redacted), deps."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel_fakes import write_tree  # noqa: E402
from code_intel import index  # noqa: E402


def _build(tmp_path, files):
    write_tree(tmp_path, files)
    manifest = [{"path": p, "size": len(c), "sha256": "0" * 64} for p, c in files.items()]
    return index.build_index(tmp_path, manifest)


def _ids(idx):
    return {r["id"] for r in idx["routes"]}


def test_norm_path_unifies_parameter_spellings():
    assert index.norm_path("/users/<int:uid>/") == "/users/:uid"
    assert index.norm_path("/users/{uid}") == "/users/:uid"
    assert index.norm_path("users/[uid]") == "/users/:uid"
    assert index.norm_path("//a//b/") == "/a/b"


def test_flask_routes_methods_guards_and_params(tmp_path):
    idx = _build(tmp_path, {"app.py": (
        "from flask import Flask, Blueprint, request\n"
        "app = Flask(__name__)\n"
        "bp = Blueprint('api', __name__, url_prefix='/api')\n"
        "@app.route('/preview')\n"
        "def preview():\n"
        "    return request.args.get('url')\n"
        "@bp.route('/items/<int:item_id>', methods=['GET', 'DELETE'])\n"
        "@login_required\n"
        "def item(item_id):\n"
        "    return request.form['note']\n"
        "@app.post('/login')\n"
        "def login():\n"
        "    return request.json.get('user')\n"
    )})
    by = {r["id"]: r for r in idx["routes"]}
    assert {"GET /preview", "GET /api/items/:item_id", "DELETE /api/items/:item_id", "POST /login"} <= set(by)
    assert by["GET /preview"]["params"] == ["url"] and by["GET /preview"]["auth"] == "none seen"
    assert by["DELETE /api/items/:item_id"]["auth"].startswith("guard: login_required")
    assert by["DELETE /api/items/:item_id"]["params"] == ["note"]
    assert by["POST /login"]["handler"] == "login" and by["POST /login"]["line"] == 11
    assert "Flask" in idx["frameworks"]


def test_fastapi_router_prefix_and_depends(tmp_path):
    idx = _build(tmp_path, {
        "main.py": "from fastapi import FastAPI\nfrom routes import users\napp = FastAPI()\napp.include_router(users.router, prefix='/v1')\n",
        "routes/users.py": (
            "from fastapi import APIRouter, Depends\n"
            "router = APIRouter()\n"
            "@router.get('/users/{uid}')\n"
            "async def get_user(uid: int, me=Depends(current_user)):\n"
            "    return uid\n"),
    })
    by = {r["id"]: r for r in idx["routes"]}
    assert "GET /v1/users/:uid" in by
    assert by["GET /v1/users/:uid"]["auth"].startswith("guard: current_user")
    assert by["GET /v1/users/:uid"]["framework"] == "fastapi"


def test_express_routes_middleware_and_mounts(tmp_path):
    idx = _build(tmp_path, {
        "server.js": "const express = require('express')\nconst admin = require('./routes/admin')\nconst app = express()\n"
                     "app.use('/admin', admin)\napp.get('/health', (req, res) => res.send('ok'))\n"
                     "app.post('/api/orders/:id/refund', requireAuth, refundOrder)\n",
        "routes/admin.js": "const router = express.Router()\nrouter.get('/export', isAdmin, (req, res) => res.json(req.query.fmt))\nmodule.exports = router\n",
    })
    by = {r["id"]: r for r in idx["routes"]}
    assert by["POST /api/orders/:id/refund"]["handler"] == "refundOrder"
    assert by["POST /api/orders/:id/refund"]["auth"] == "guard: requireAuth"
    assert "GET /admin/export" in by and by["GET /admin/export"]["params"] == ["fmt"]
    assert by["GET /health"]["auth"] == "none seen"


def test_next_go_php_and_django(tmp_path):
    idx = _build(tmp_path, {
        "app/api/users/[id]/route.ts": "export async function GET(req) {}\nexport async function DELETE(req) {}\n",
        "main.go": 'package main\nfunc main(){ r.GET("/ping", ping)\n http.HandleFunc("/debug/vars", vars) }\n',
        "routes/web.php": "<?php\nRoute::get('/reports/{id}', [ReportController::class, 'show']);\n",
        "urls.py": "urlpatterns = [\n    path('accounts/<int:pk>/', views.account),\n]\n",
    })
    ids = _ids(idx)
    assert {"GET /api/users/:id", "DELETE /api/users/:id", "GET /ping", "ANY /debug/vars",
            "GET /reports/:id", "ANY /accounts/:pk"} <= ids


def test_plain_php_files_are_routes_when_no_router(tmp_path):
    idx = _build(tmp_path, {"public/index.php": "<?php echo $_GET['page'];", "public/admin/upload.php": "<?php ?>"})
    by = {r["id"]: r for r in idx["routes"]}
    assert by["ANY /index.php"]["params"] == ["page"]
    assert "ANY /admin/upload.php" in by


def test_leads_find_sinks_and_redact_secret_values(tmp_path):
    idx = _build(tmp_path, {"app.py": (
        "import subprocess, pickle, yaml\n"
        "API_KEY = 'AKIAABCDEFGHIJKLMNOP'\n"
        "DB = 'postgres://admin:SuperSecret1@db/app'\n"
        "password = os.environ.get('PW')\n"
        "token = 'changeme'\n"
        "def run(cmd):\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    cur.execute(f\"SELECT * FROM t WHERE id={cmd}\")\n"
        "    pickle.loads(cmd)\n"
        "    yaml.load(cmd)\n"
    )})
    classes = {(d["kind"], d["class"]) for d in idx["leads"]}
    assert ("sink", "cmd") in classes and ("sink", "sqli") in classes and ("sink", "deser") in classes
    secrets = [d for d in idx["leads"] if d["kind"] == "secret"]
    assert {d["rule"] for d in secrets} >= {"aws access key", "credential in URL"}
    blob = " ".join(d["snippet"] for d in idx["leads"])
    assert "SuperSecret1" not in blob and "AKIAABCDEFGHIJKLMNOP" not in blob
    assert not any(d.get("name", "").lower() == "token" for d in secrets)  # placeholder skipped
    assert not any("os.environ" in d["snippet"] for d in secrets)


def test_dependency_purls(tmp_path):
    idx = _build(tmp_path, {
        "requirements.txt": "Flask==2.3.2\nrequests>=2.31.0\n# c\n-e .\n",
        "package.json": '{"dependencies": {"express": "^4.18.2"}, "devDependencies": {"jest": "29.0.0"}}',
        "go.mod": "module x\nrequire (\n  github.com/gin-gonic/gin v1.9.1\n)\n",
    })
    assert {"pkg:pypi/flask@2.3.2", "pkg:pypi/requests@2.31.0", "pkg:npm/express@4.18.2",
            "pkg:npm/jest@29.0.0", "pkg:golang/github.com/gin-gonic/gin@v1.9.1"} <= set(idx["deps"])


# --- review 2026-11-28: no secret value in a lead, and the usual Flask form is a lead (M3) ----------

def test_lead_snippets_never_carry_a_secret_value():
    lines = {
        "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'": "IOSFODNN7EXAMPLE",
        "app.config['SECRET_KEY'] = 'Zq9-very-real-signing-key'": "Zq9-very-real",
        "settings[\"JWT_SECRET\"] = \"jwt-key-material-42\"": "jwt-key-material",
        "r = requests.get(u, headers={'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig123'})": "eyJhbGciOiJIUzI1NiJ9",
        "DATABASE_URL = 'postgres://app:pw-hunter22@db:5432/app'": "pw-hunter22",
        "GITHUB = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789'": "ghp_abcdefghij",
    }
    for line, secret in lines.items():
        leads = index.leads_in("app.py", line, "python")
        assert leads, line
        assert secret not in repr(leads), (line, leads)


def test_secret_values_finds_what_redact_hides():
    text = "app.config['SECRET_KEY'] = 'Zq9-very-real-signing-key'\nAPI_KEY = 'changeme'\n"
    assert index.secret_values(text) == ["Zq9-very-real-signing-key"]


def test_the_brief_is_scrubbed_of_the_snapshot_secrets_whatever_the_model_wrote():
    import json
    from code_intel_fakes import FLASK_APP, bound, build_snapshot, tmp, workspace
    from code_intel import brief, store
    files = {**FLASK_APP, "config.py": "app.config['SECRET_KEY'] = 'Zq9-very-real-signing-key'\n"}
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, files)
        leaky = brief.coerce_brief({"enablers": [{"kind": "hardcoded secret", "location": {"file": "config.py", "line": 1},
                                                  "note": "SECRET_KEY is Zq9-very-real-signing-key"}],
                                    "auth_model": "sessions signed with s3cr3t-signing-key"}, snap)
        md = brief.render_md(leaky, snap, snap.index())
        with bound(snap):
            brief.store_brief(snap, {"brief": leaky, "md": md, "stats": {}}, "fake-model")
        root = store.snapshot_dir(snap.project_id, snap.snapshot_id)
        for name in ("brief.json", "brief.md", "brief_block.txt"):
            text = (root / name).read_text()
            assert "Zq9-very-real-signing-key" not in text and "s3cr3t-signing-key" not in text, name
        assert "<redacted" in json.loads((root / "brief.json").read_text())["enablers"][0]["note"]


def test_routes_in_the_forms_the_first_extractors_missed(tmp_path):
    idx = _build(tmp_path, {
        "flask_add.py": "from flask import Flask\napp = Flask(__name__)\ndef h(): pass\n"
                        "app.add_url_rule('/legacy', view_func=h, methods=['POST'])\n",
        "express_multi.js": "const app = require('express')();\napp.get(\n  '/multi',\n  auth,\n  (req, res) => res.send(req.query.q))\n",
        "express_chain.js": "const app = require('express')();\napp.route('/chain')\n  .get((req, res) => {})\n  .delete((req, res) => {})\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  resources :orders, only: [:index, :show]\n  resource :profile\nend\n",
        "Ctl.java": "@RestController\n@RequestMapping(\"/api\")\npublic class Ctl {\n  @GetMapping\n  public String list() { return \"\"; }\n"
                    "  @PostMapping(\"/items\")\n  public String add() { return \"\"; }\n}\n",
    })
    ids = _ids(idx)
    for want in ("POST /legacy", "GET /multi", "GET /chain", "DELETE /chain", "GET /orders", "GET /orders/:id",
                 "GET /profile", "PATCH /profile", "GET /api", "POST /api/items"):
        assert want in ids, (want, sorted(ids))
    assert "POST /orders" not in ids and "GET /profile/:id" not in ids
    legacy = next(r for r in idx["routes"] if r["id"] == "POST /legacy")
    assert legacy["handler"] == "h" and legacy["file"] == "flask_add.py" and legacy["line"] == 4


#: The shape of a spec-first (connexion) API such as VAmPI: the routes live in the OpenAPI file, the
#: handlers are plain functions named by operationId.
SPEC_FIRST = {
    "config.py": "import connexion\nvuln_app = connexion.App(__name__, specification_dir='./openapi_specs')\n"
                 "vuln_app.add_api('openapi3.yml')\n",
    "api_views/__init__.py": "",
    "api_views/users.py": (
        "from flask import jsonify\n"
        "\n"
        "def get_all_users():\n"
        "    return jsonify([])\n"
        "\n"
        "def debug():\n"
        "    return jsonify({'users': []})\n"
        "\n"
        "def get_by_username(username):\n"
        "    return username\n"
        "\n"
        "def update_password(username):\n"
        "    return 'ok'\n"
    ),
    "openapi_specs/openapi3.yml": (
        "openapi: 3.0.1\n"
        "info: {title: shop, version: '1'}\n"
        "servers:\n"
        "  - url: http://localhost:5000/api\n"
        "paths:\n"
        "  /users/v1:\n"
        "    get:\n"
        "      operationId: api_views.users.get_all_users\n"
        "  /users/v1/_debug:\n"
        "    get:\n"
        "      operationId: api_views.users.debug\n"
        "  /users/v1/{username}:\n"
        "    parameters:\n"
        "      - {name: username, in: path, required: true, schema: {type: string}}\n"
        "    get:\n"
        "      operationId: api_views.users.get_by_username\n"
        "  /users/v1/{username}/password:\n"
        "    put:\n"
        "      operationId: api_views.users.update_password\n"
        "      security:\n"
        "        - bearerAuth: []\n"
        "      parameters:\n"
        "        - {name: username, in: path, required: true, schema: {type: string}}\n"
        "  /books/v1:\n"
        "    get:\n"
        "      operationId: controllers.elsewhere.list_books\n"
    ),
}


def test_an_openapi_spec_declares_routes_mapped_to_their_handlers(tmp_path):
    idx = _build(tmp_path, SPEC_FIRST)
    by_id = {r["id"]: r for r in idx["routes"]}
    assert {"GET /api/users/v1", "GET /api/users/v1/_debug", "GET /api/users/v1/:username",
            "PUT /api/users/v1/:username/password", "GET /api/books/v1"} <= set(by_id)
    debug = by_id["GET /api/users/v1/_debug"]
    assert (debug["file"], debug["handler"], debug["framework"], debug["auth"]) == \
        ("api_views/users.py", "debug", "openapi", "none seen")
    if idx["symbols"]:   # tree-sitter present: the def's own line
        assert debug["line"] == 6
    assert by_id["GET /api/users/v1/:username"]["params"] == ["username"]
    assert by_id["PUT /api/users/v1/:username/password"]["auth"].startswith("guard: openapi security: bearerAuth")
    # A handler the snapshot does not hold points at the spec, never at a guessed file.
    assert by_id["GET /api/books/v1"]["file"] == "openapi_specs/openapi3.yml"


def test_a_route_the_code_declares_wins_and_a_file_that_is_no_spec_gives_nothing(tmp_path):
    files = dict(SPEC_FIRST)
    files["app.py"] = ("from flask import Flask\napp = Flask(__name__)\n\n"
                       "@app.route('/api/users/v1/_debug')\ndef real_debug():\n    return 'x'\n")
    files["docker-compose.yaml"] = "services:\n  web:\n    paths: [a]\n"
    files["broken.yml"] = "openapi: 3.0.0\npaths: {: ::\n"
    idx = _build(tmp_path, files)
    debug = [r for r in idx["routes"] if r["id"] == "GET /api/users/v1/_debug"]
    assert [(r["file"], r["handler"]) for r in debug] == [("app.py", "real_debug")]
    assert not any(r["file"] in ("docker-compose.yaml", "broken.yml") for r in idx["routes"])


def test_code_locate_maps_a_live_url_to_the_spec_declared_handler(tmp_path):
    from code_intel_fakes import bound, build_snapshot, tmp, workspace
    from code_intel import tools as ct
    with tmp() as d, workspace(d):
        snap = build_snapshot(d, SPEC_FIRST)
        with bound(snap):
            out = ct.code_locate(method="GET", path="http://app:5000/api/users/v1/flagkeeper")
            assert "get_by_username" in out and "api_views/users.py" in out
            assert "GET    /api/users/v1/_debug" in ct.code_routes("debug")
