"""White-box code_* primitives: jailed to the bound snapshot, capped, fenced as untrusted, and
absent (an error, never another root) when the run has no snapshot."""
import asyncio
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from code_intel_fakes import FLASK_APP, bound, build_snapshot, tmp, workspace  # noqa: E402
from code_intel import tools as ct  # noqa: E402


@pytest.fixture()
def snap():
    with tmp() as d, workspace(d):
        s = build_snapshot(d, {**FLASK_APP, "big.py": "".join(f"x{i} = {i}\n" for i in range(1000))})
        with bound(s):
            yield s


def test_every_tool_refuses_without_a_bound_snapshot():
    for name, args in (("code_read", {"path": "app.py"}), ("code_grep", {"pattern": "x"}),
                       ("code_routes", {}), ("code_tree", {})):
        out = asyncio.run(ct.dispatch(name, args))
        assert out["success"] is False and "not active" in out["error"]


def test_paths_are_jailed_to_the_snapshot(snap):
    for bad in ("../../etc/passwd", "/../../etc/passwd", "../snapshot.json"):
        with pytest.raises(ct.CodeToolError):
            ct.code_read(bad)
    # A leading slash is read as snapshot-relative, never as the container's root.
    assert "app.py lines" in ct.code_read("/app.py")


def test_code_read_is_capped_numbered_and_fenced(snap):
    out = ct.code_read("big.py", 1, 5000)
    assert "big.py lines 1-300 of 1000" in out
    assert "<<<UNTRUSTED_SOURCE_CODE id=" in out and "<<<END_UNTRUSTED_SOURCE_CODE id=" in out
    assert "x299 = 299" in out and "x300 = 300" not in out


def test_code_grep_runs_ripgrep_without_following_links(snap):
    out = ct.code_grep("blocked", context=1)
    assert "app.py:6:" in out and "app.py:13:" in out
    assert "No matches" in ct.code_grep("zzz_not_there")


def test_grep_lists_files_in_path_order_every_time():
    files = {f"{d}/m{i}.py": "needle = 1\n" for d in ("zeta", "alpha", "mid") for i in range(30)}
    with tmp() as d, workspace(d):
        s = build_snapshot(d, files)
        with bound(s):
            runs = {re.sub(r"id=[0-9a-f]{16}", "id=N", ct.code_grep("needle")) for _ in range(5)}
            assert len(runs) == 1, "the same search gave different orders"
            listed = [ln.split(":", 1)[0] for ln in runs.pop().splitlines() if ":1:" in ln]
            assert listed == sorted(listed) and len(listed) == 90


def test_grep_asks_ripgrep_to_sort(snap, monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        raise FileNotFoundError

    monkeypatch.setattr(ct.subprocess, "run", fake_run)
    with pytest.raises(ct.CodeToolError):
        ct.code_grep("x")
    i = seen["cmd"].index("--sort")
    assert seen["cmd"][i + 1] == "path" and "--no-follow" in seen["cmd"]


def test_code_routes_and_locate_map_live_paths_to_handlers(snap):
    routes = ct.code_routes()
    assert "GET    /preview" in routes and "preview app.py:10" in routes
    loc = ct.code_locate(method="GET", path="https://t.example/api/search?q=1")
    assert "search app.py:18" in loc
    trace = ('Traceback (most recent call last):\n  File "/srv/app/app.py", line 21, in search\n'
             'sqlite3.OperationalError: unrecognized token')
    out = ct.code_locate(error_text=trace)
    assert "app.py:21" in out and "SELECT * FROM items" in out


def test_code_brief_falls_back_to_the_index_and_serves_leads_and_deps(snap):
    out = ct.code_brief()
    assert "not built yet" in out and "Routes: 4" in out
    leads = ct.code_brief("leads")
    assert "[sqli] app.py:22" in leads and "s3cr3t-signing-key" not in leads
    assert "pkg:pypi/flask@2.3.2" in ct.code_brief("deps")


def test_code_coverage_validates_its_status(snap):
    with pytest.raises(ct.CodeToolError):
        ct.code_coverage("GET /preview", "ssrf", "exploited")
    assert ct.code_coverage("GET /preview", "ssrf", "live_refuted", "WAF").startswith("[code_coverage] recorded")


def test_symbols_definition_and_references(snap):
    assert "blocked" in ct.code_symbols("app.py")
    d = ct.code_definition("blocked")
    assert "app.py:6" in d and "169.254.169.254" in d
    assert "app.py:13:" in ct.code_references("blocked")


def test_dispatch_turns_bad_arguments_into_an_error(snap):
    out = asyncio.run(ct.dispatch("code_read", {"path": "app.py", "nonsense": 1}))
    assert out["success"] is True  # unknown keys are dropped, not passed through
    out = asyncio.run(ct.dispatch("code_find", {}))
    assert out["success"] is False and "glob" in out["error"]


# --- review 2026-11-28 -----------------------------------------------------------------------------

def test_a_bad_argument_is_a_tool_error_never_an_exception_out_of_dispatch(snap):
    # The tool nodes catch only CancelledError: an exception here would end the agent's whole run.
    for name, args in (("code_read", {"path": "app.py", "start_line": "40-60"}),
                       ("code_read", {"path": "app.py", "end_line": "end"}),
                       ("code_tree", {"depth": "deep"}),
                       ("code_grep", {"pattern": "x", "context": "lots"}),
                       ("code_read", {"path": "a/" * 3000 + "x"}),
                       ("code_read", {"path": "app\x00.py"})):
        out = asyncio.run(ct.dispatch(name, args))
        assert out["success"] is False and out["error"], (name, args)
    # Numbers given as strings still work.
    out = asyncio.run(ct.dispatch("code_read", {"path": "app.py", "start_line": "6", "end_line": "8"}))
    assert out["success"] and "app.py lines 6-8" in out["output"]


def test_an_unexpected_error_inside_a_tool_is_reported_not_raised(snap, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("disk on fire")
    monkeypatch.setitem(ct._SYNC, "code_routes", boom)
    out = asyncio.run(ct.dispatch("code_routes", {}))
    assert out["success"] is False and "RuntimeError" in out["error"] and "disk on fire" not in out["error"]


def test_a_loop_model_error_still_ends_the_run(snap, monkeypatch):
    class LoopGone(Exception):
        no_retry = True

    async def gone(args):
        raise LoopGone("driver left")
    from code_intel import analyst
    monkeypatch.setattr(analyst, "run_tool", gone)
    with pytest.raises(LoopGone):
        asyncio.run(ct.dispatch("code_analyst", {"question": "q"}))


def test_grep_sees_dotfiles_and_ignores_ignore_files_planted_in_the_code():
    files = {**FLASK_APP, ".env": "DB_PASSWORD=hunter2hunter2\n", ".github/workflows/ci.yml": "token: zz-ci-marker\n",
             ".ignore": "hidden_route.py\n", ".rgignore": "*.js\n",
             "hidden_route.py": "@app.route('/zz-internal-debug')\ndef zz(): pass\n", "web/x.js": "zz_js_marker()\n"}
    with tmp() as d, workspace(d):
        s = build_snapshot(d, files)
        with bound(s):
            assert ".env:1:" in ct.code_grep("hunter2")
            assert "ci.yml:1:" in ct.code_grep("zz-ci-marker")
            assert "hidden_route.py:1:" in ct.code_grep("zz-internal-debug")
            assert "x.js:1:" in ct.code_grep("zz_js_marker")
            assert "hidden_route.py" in ct.code_references("zz")
            assert "hidden_route.py" in ct.code_locate(error_text="error near '/zz-internal-debug' handler")
