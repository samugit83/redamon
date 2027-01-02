"""An external tool's own rate flag lets more through than its number says.

Measured against a local server at a ceiling of 2, each tool told 2 per second:
Katana and nuclei sent 4 requests within one second, ffuf 3, Arjun 5, because
each counts in windows of its own. So a tool is told how long to wait between
two requests, one at a time, or half the number; and what nothing can hold,
hakrawler, graphql-cop and the browsers of ZAP and nuclei, does not run. A second without
requests is kept around each tool (test_request_pacer.py), so the end of one and
the start of the next never add up.

No tool is run. Hosts are under example.test.
"""
from __future__ import annotations

import http.server
import json
import math
import subprocess
import threading
from pathlib import Path
from unittest import mock

import pytest

from recon.graphql_scan import misconfig
from recon.helpers import circuit_breaker, docker_helpers, nuclei_helpers, request_pacer, subprocess_helpers
from recon.helpers.ai_planner import ffuf_extensions, nuclei_tags
from recon.helpers.resource_enum import (arjun_helpers, ffuf_helpers, gau_helpers, hakrawler_helpers,
                                         jsluice_helpers, katana_helpers, tool_health,
                                         zap_ajax_spider_helpers)
from recon.main_recon_modules import masscan_scan, nmap_scan, port_scan, subdomain_takeover, tls_scan, vuln_scan

SITE = "https://app.example.test"


@pytest.fixture(autouse=True)
def _pacer():
    request_pacer.reset()
    yield
    request_pacer.reset()


def _ceiling(rps):
    if rps:
        request_pacer.configure({"ROE_ENABLED": True, "ROE_GLOBAL_MAX_RPS": rps})


def _flag(cmd, name):
    return cmd[cmd.index(name) + 1] if name in cmd else None


def _launched(module, run, attr="Popen"):
    """The argv ``run`` starts; the start itself is refused."""
    seen = []

    def refuse(cmd, *_a, **_k):
        seen.append([str(part) for part in cmd])
        raise OSError("not in a test")

    with mock.patch.object(module.subprocess, attr, side_effect=refuse), \
            mock.patch.object(request_pacer.time, "sleep"):
        try:
            run()
        except OSError:
            pass
    return seen


# ---------------------------------------------------------------------------
# The flags
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("rps, rate, one_fetcher", [
    (0, "50", None), (10, "5", None), (5, "2", None), (2, "1", None), (1, "1", "2"), (0.5, "1", "4")])
def test_katana_gets_half_the_ceiling_and_one_fetcher_below_two(rps, rate, one_fetcher):
    _ceiling(rps)
    cmd, = _launched(katana_helpers, lambda: katana_helpers.run_katana_crawler(
        target_urls=[SITE], docker_image="katana", depth=2, max_urls=10, rate_limit=50, timeout=30,
        js_crawl=False, params_only=False, allowed_hosts={"app.example.test"}, custom_headers=[],
        exclude_patterns=[], parallelism=5, concurrency=10))
    assert _flag(cmd, "-rl") == rate
    assert _flag(cmd, "-rd") == one_fetcher
    assert (_flag(cmd, "-p"), _flag(cmd, "-c")) == (("1", "1") if one_fetcher else ("5", "10"))


@pytest.mark.parametrize("rps, rate, window", [
    (0, "100", None), (2, "1", "1100ms"), (3, "1", "550ms"), (5, "1", "275ms"), (1, "1", "1100ms"),
    (0.5, "1", "2200ms")])
def test_nuclei_gets_one_request_per_window(rps, rate, window):
    _ceiling(rps)
    cmd = nuclei_helpers.build_nuclei_command("/tmp/t", "/tmp/o", "nuclei", rate_limit=100)
    assert _flag(cmd, "-rate-limit") == rate
    assert _flag(cmd, "-rate-limit-duration") == window


def test_nuclei_with_no_rate_of_its_own_still_holds_the_ceiling():
    _ceiling(2)
    cmd = nuclei_helpers.build_nuclei_command("/tmp/t", "/tmp/o", "nuclei", rate_limit=0)
    assert (_flag(cmd, "-rate-limit"), _flag(cmd, "-rate-limit-duration")) == ("1", "1100ms")


@pytest.mark.parametrize("rps", [2, 3, 5, 10, 50])
def test_a_late_request_and_the_next_window_stay_under_the_ceiling(rps):
    """On the lab: one at the end of a 550 ms window, one 98 ms later, one 551 ms after it."""
    _ceiling(rps)
    window = request_pacer.window_per_request_s()
    sent = [window * 0.999] + [window * n for n in range(1, 3 * rps)]
    assert max(sum(start <= t <= start + 1 for t in sent) for start in sent) <= rps


@pytest.mark.parametrize("rps", [0, 2])
def test_graphql_cop_does_not_run_under_a_ceiling_and_its_findings_are_kept(rps):
    """On the lab: 9 requests in 3 seconds, between those of the native GraphQL checks."""
    _ceiling(rps)
    kept = []
    with mock.patch.object(docker_helpers, "run_tool_container", side_effect=OSError) as run, \
            mock.patch.object(circuit_breaker, "note_degraded", lambda *a, **k: kept.append(k)):
        assert misconfig.run_graphql_cop(SITE + "/graphql", {}, {"GRAPHQL_COP_ENABLED": True}) is None
        misconfig.run_graphql_cop(SITE + "/graphql", {}, {"GRAPHQL_COP_ENABLED": False})
    assert run.called is (rps == 0)
    assert len(kept) == 1 and kept[0]["hosts"] == ["app.example.test:443"] and kept[0]["host_source"] == "graphql_cop"
    assert ("2 rps" in kept[0]["reason"]) is (rps == 2)


def test_subjack_takes_as_many_names_at_a_time_as_one_second_may_hold(tmp_path):
    """It asks 12 names within 22 ms, with one thread too."""
    names, now, asked, kept = [f"s{n}.example.test" for n in range(7)], [0.0], [], []

    def run(group, _dir, _settings, budget_s=None):
        asked.append((len(group), budget_s))
        now[0] += 400
        return [{"subdomain": group[0]}]

    with mock.patch.object(subdomain_takeover, "_run_subjack_once", side_effect=run), \
            mock.patch.object(subdomain_takeover.time, "monotonic", side_effect=lambda: now[0]), \
            mock.patch.object(subdomain_takeover, "_note_layer_unchecked", lambda *a: kept.append(a)):
        assert len(subdomain_takeover._run_subjack(names, tmp_path, {})) == 1
        assert asked == [(7, None)] and not kept
        _ceiling(2.5)
        asked.clear()
        assert len(subdomain_takeover._run_subjack(names, tmp_path, {})) == 3
    assert asked == [(2, 900), (2, 500), (2, 100)]
    assert kept == [("Subjack", ["s6.example.test"], "timed out after 900s")]


def test_a_group_that_finds_nothing_does_not_repeat_the_rows_of_the_one_before(tmp_path):
    (tmp_path / "subjack_results.json").write_text('[{"subdomain": "old.example.test", "vulnerable": true}]')
    done = subprocess.CompletedProcess([], 0, "", "")
    with mock.patch.object(subdomain_takeover.shutil, "which", return_value="/usr/bin/subjack"), \
            mock.patch.object(subdomain_takeover.subprocess, "run", return_value=done):
        assert subdomain_takeover._run_subjack_once(["a.example.test"], tmp_path, {}, budget_s=5) == []


@pytest.mark.parametrize("rps, modules, asked, kept", [
    (0, "cname,ns,txt", ["cname", "ns", "txt"], 0), (2, "cname,ns,txt", ["ns"], 1), (2, "ns,mx", ["ns", "mx"], 0),
    (2, "cname", None, 1), (2, "", ["ns", "mx", "spf"], 1), (2, "nonsense", ["ns", "mx", "spf"], 1)])
def test_baddns_leaves_its_web_checks_out_under_a_ceiling(tmp_path, rps, modules, asked, kept):
    """They ask a name four times at once."""
    _ceiling(rps)
    notes, found = [], subprocess.CompletedProcess([], 0, "", "")
    with mock.patch.object(subdomain_takeover, "is_docker_installed", return_value=True), \
            mock.patch.object(subdomain_takeover, "is_docker_running", return_value=True), \
            mock.patch.object(subdomain_takeover.subprocess, "run", return_value=found), \
            mock.patch.object(subdomain_takeover, "_note_layer_unchecked", lambda *a: notes.append(a)), \
            mock.patch.object(subdomain_takeover, "run_tool_container", side_effect=FileNotFoundError), \
            mock.patch.object(subdomain_takeover, "build_baddns_command", return_value=[]) as build:
        subdomain_takeover._run_baddns(["a.example.test"], tmp_path, {"BADDNS_MODULES": modules})
    assert (build.call_args.kwargs["modules"] if build.called else None) == asked
    assert sum("web checks" in reason for _layer, _hosts, reason in notes) == kept


def _ffuf(targets):
    running, most, seen = [0], [0], []

    def fake(cmd, **_k):
        running[0] += 1
        most[0] = max(most[0], running[0])
        seen.append(list(cmd))
        running[0] -= 1
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with mock.patch.object(ffuf_helpers, "run_with_heartbeat", side_effect=fake), \
            mock.patch.object(ffuf_helpers, "ThreadPoolExecutor", wraps=ffuf_helpers.ThreadPoolExecutor) as pool:
        ffuf_helpers.run_ffuf_discovery(
            targets, "/tmp/words", threads=40, rate=2, timeout=10, max_time=60, match_codes=[200],
            filter_codes=[], filter_size="", extensions=[], recursion=False, recursion_depth=1,
            auto_calibrate=False, follow_redirects=False, custom_headers=[],
            allowed_hosts={"app.example.test", "api.example.test"}, parallelism=3)
    return seen, [call.kwargs["max_workers"] for call in pool.call_args_list]


def test_ffuf_waits_between_two_requests_one_target_at_a_time():
    _ceiling(2)
    commands, workers = _ffuf([SITE, "https://api.example.test"])
    assert len(commands) == 2 and workers == [1]
    for cmd in commands:
        assert (_flag(cmd, "-t"), _flag(cmd, "-p"), _flag(cmd, "-rate")) == ("1", "0.550", None)


def _ffuf_calibrated(answer, filter_size="", extensions=()):
    """The scan command after a calibration run whose names got ``answer(name)``."""
    commands = []

    def fake(cmd, **_k):
        commands.append(list(cmd))
        names = Path(_flag(cmd, "-w")).read_text().split() if "calibration" in _flag(cmd, "-w") else []
        rows = [{"input": {"FUZZ": n}, "url": SITE, **answer(n)} for n in names if answer(n)]
        Path(_flag(cmd, "-o")).write_text(json.dumps({"results": rows}))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with mock.patch.object(ffuf_helpers, "run_with_heartbeat", side_effect=fake):
        ffuf_helpers.run_ffuf_discovery(
            [SITE], "/tmp/words", threads=40, rate=2, timeout=10, max_time=60, match_codes=[200],
            filter_codes=[], filter_size=filter_size, extensions=list(extensions), recursion=False,
            recursion_depth=1, auto_calibrate=True, follow_redirects=False, custom_headers=["X-A: b"],
            allowed_hosts={"app.example.test"}, parallelism=1)
    return commands


def test_ffuf_calibrates_one_request_at_a_time_under_a_ceiling():
    """-ac sends its requests at once whatever -p says: 8 in one second on the lab."""
    _ceiling(2)
    first, scan = _ffuf_calibrated(lambda n: {"length": 512, "words": 40, "lines": 9}, extensions=[".bak"])
    assert "-ac" not in first + scan
    assert (_flag(first, "-t"), _flag(first, "-p"), _flag(first, "-H")) == ("1", "0.550", "X-A: b")
    assert "-e" not in first and _flag(scan, "-e") == ".bak"
    assert _flag(scan, "-w") == "/tmp/words"
    assert (_flag(scan, "-fs"), _flag(scan, "-fw"), _flag(scan, "-fl")) == ("512", None, None)


def test_ffuf_calibration_filters_by_words_when_the_size_changes_and_keeps_the_persons_size():
    _ceiling(2)
    sizes = iter(range(100, 200))
    _first, scan = _ffuf_calibrated(lambda n: {"length": next(sizes), "words": 7, "lines": 3}, filter_size="42")
    assert (_flag(scan, "-fs"), _flag(scan, "-fw")) == ("42", "7")
    _first, scan = _ffuf_calibrated(lambda n: {"length": 512, "words": 7, "lines": 3}, filter_size="42")
    assert _flag(scan, "-fs") == "42,512"


def test_ffuf_calibration_filters_nothing_on_a_site_with_a_real_404():
    _ceiling(2)
    _first, scan = _ffuf_calibrated(lambda n: None)
    assert [_flag(scan, f) for f in ("-fs", "-fw", "-fl")] == [None, None, None]


def test_ffuf_still_scans_when_its_calibration_fails():
    _ceiling(2)
    with mock.patch.object(ffuf_helpers.json, "load", side_effect=ValueError):
        commands = _ffuf_calibrated(lambda n: {"length": 1, "words": 1, "lines": 1})
    assert len(commands) == 2 and "-fs" not in commands[1]


def test_ffuf_calibrates_itself_without_a_ceiling():
    (scan,) = _ffuf_calibrated(lambda n: None)
    assert "-ac" in scan


def test_ffuf_without_a_ceiling_keeps_its_own_rate():
    commands, workers = _ffuf([SITE, "https://api.example.test"])
    assert workers == [2]
    assert all((_flag(cmd, "-rate"), _flag(cmd, "-p")) == ("2", None) and _flag(cmd, "-t") != "1"
               for cmd in commands)


def _arjun(methods, urls=(SITE + "/search",)):
    with mock.patch.object(arjun_helpers, "ThreadPoolExecutor", wraps=arjun_helpers.ThreadPoolExecutor) as pool:
        seen = _launched(arjun_helpers, lambda: arjun_helpers.run_arjun_discovery(
            list(urls), methods, threads=5, timeout=10, scan_timeout=60, chunk_size=250,
            rate_limit=2, stable=False, passive=False, disable_redirects=False, custom_headers=[],
            allowed_hosts={"app.example.test"}))
    return seen, [call.kwargs["max_workers"] for call in pool.call_args_list]


def test_arjun_waits_between_two_requests_one_method_at_a_time():
    _ceiling(2)
    commands, workers = _arjun(["GET", "POST"])
    assert [_flag(cmd, "-m") for cmd in commands] == ["GET", "POST"] and workers == [1]
    assert all((_flag(cmd, "-d"), _flag(cmd, "--rate-limit")) == ("0.550", None) for cmd in commands)


def test_arjun_runs_once_per_url_under_a_ceiling():
    """Its first request to a URL ignores -d: 3 in one second between two URLs of one run."""
    _ceiling(100)
    urls = [f"{SITE}/{n}" for n in range(3)]
    commands, _workers = _arjun(["GET"], urls)
    assert len(commands) == 3 and len({_flag(cmd, "-i") for cmd in commands}) == 3
    request_pacer.reset()
    assert len(_arjun(["GET"], urls)[0]) == 1


def test_arjun_shares_one_time_budget_among_its_urls_and_records_the_rest():
    _ceiling(100)
    now, budgets = [0.0], []

    def run(urls, *_a, budget_s=None):
        budgets.append(budget_s)
        now[0] += 50
        return [{"url": urls[0], "params": ["q"]}], []

    tool_health.drain()
    with mock.patch.object(arjun_helpers, "_run_arjun_single_method", side_effect=run), \
            mock.patch.object(arjun_helpers.time, "monotonic", side_effect=lambda: now[0]):
        found, _ext = arjun_helpers._run_arjun_method([f"{SITE}/{n}" for n in range(5)], "GET", 5, 10, 60,
                                                      250, 2, False, False, False, [], set())
    assert budgets == [120, 70, 20] and len(found) == 3
    assert [(r.tool, r.seeds) for r in tool_health.drain()] == [("arjun", 2)]


def test_arjun_without_a_ceiling_is_unchanged():
    commands, workers = _arjun(["GET", "POST"])
    assert workers == [2]
    assert all((_flag(cmd, "-d"), _flag(cmd, "--rate-limit")) == (None, "2") for cmd in commands)


@pytest.mark.parametrize("module, run", [
    (jsluice_helpers, lambda: jsluice_helpers.verify_jsluice_urls(
        [f"{SITE}/a{n}" for n in range(3)], "httpx", 50, 10, 50, [200])),
    (gau_helpers, lambda: gau_helpers.verify_gau_urls(
        [f"{SITE}/a{n}" for n in range(3)], "httpx", 50, 10, 50, [200])),
    (gau_helpers, lambda: gau_helpers.detect_gau_methods(
        [f"{SITE}/a{n}" for n in range(3)], "httpx", 50, 10, 50, True)),
], ids=["jsluice-verify", "gau-verify", "gau-methods"])
@pytest.mark.parametrize("rps, expected, budget", [
    (0, ("50", "50", None, None), 300), (2, ("1", "1", "0", "1000ms"), 303)])
def test_the_small_httpx_runs_are_paced_like_the_probe(module, run, rps, expected, budget):
    _ceiling(rps)
    calls = []

    def fake(cmd, **kwargs):
        calls.append((list(cmd), kwargs["timeout"]))
        raise OSError("not in a test")

    with mock.patch.object(module, "run_tool_container", side_effect=fake):
        run()
    assert calls
    for cmd, timeout in calls:
        assert tuple(_flag(cmd, name) for name in ("-t", "-rl", "-retries", "-delay")) == expected
        assert timeout == budget


# ---------------------------------------------------------------------------
# What nothing can hold does not run
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("rps, given", [(0, True), (2, False)])
def test_nuclei_gets_no_browser_under_a_ceiling(rps, given):
    _ceiling(rps)
    cmd = nuclei_helpers.build_nuclei_command("/tmp/t", "/tmp/o", "nuclei", rate_limit=5, headless=True)
    assert ("-headless" in cmd, "-system-chrome" in cmd) == (given, given)


def test_the_zap_browser_does_not_run_under_a_ceiling_and_says_so(capsys):
    circuit_breaker.reset_registry()
    _ceiling(2)
    with mock.patch.object(zap_ajax_spider_helpers, "run_tool_container") as started:
        urls, meta = zap_ajax_spider_helpers.run_zap_ajax_spider(
            [SITE, "https://api.example.test"], "zap", {"app.example.test", "api.example.test"}, [], [],
            100, 5, 3, 10, 1, "firefox-headless", 100, 100, True, True, False, True, "Strict")
    assert not started.called and urls == []
    assert (meta["seed_urls"], meta["seeds_attempted"]) == (2, 0)
    assert "[-][ZAP Ajax] Not run" in capsys.readouterr().out
    gap, = [g for g in circuit_breaker.coverage_report().gaps if g["source"] == "zap_ajax"]
    assert (gap["module"], gap["skipped"]) == ("resource_enum", 2)


def _hakrawler():
    out = {}

    def run():
        out["result"] = hakrawler_helpers.run_hakrawler_crawler(
            [SITE, "https://api.example.test", "not-a-url"], "hakrawler", 2, 5, 30, 100, False, False,
            {"app.example.test", "api.example.test"}, [], [])

    return _launched(hakrawler_helpers, run), out.get("result")


def test_hakrawler_does_not_run_under_a_ceiling_and_says_so(capsys):
    circuit_breaker.reset_registry()
    _ceiling(2)
    launched, (urls, meta) = _hakrawler()
    assert launched == [] and urls == []
    # "failed": what its pages gave the last run is not read as gone.
    assert (meta["failed"], meta["failed_seeds"]) == (True, 2)
    assert "[-][Hakrawler] Not run" in capsys.readouterr().out
    gap, = [g for g in circuit_breaker.coverage_report().gaps if g["source"] == "hakrawler"]
    assert (gap["module"], gap["skipped"]) == ("resource_enum", 2)
    assert "2 rps RoE ceiling" in gap["reason"]


def test_hakrawler_runs_without_a_ceiling():
    launched, _ = _hakrawler()
    assert len(launched) == 2


# ---------------------------------------------------------------------------
# The small requests recon sends for a tool
# ---------------------------------------------------------------------------

@pytest.fixture
def slots():
    """How many slots of the ceiling's clock are taken; nobody waits for one."""
    taken = []
    with mock.patch.object(request_pacer._PACER, "acquire", side_effect=lambda: taken.append(1)):
        yield taken


def test_each_script_jsluice_downloads_takes_a_slot_its_redirects_included(slots, tmp_path):
    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            moved = self.path == "/old.js"
            self.send_response(302 if moved else 200)
            if moved:
                self.send_header("Location", "/new.js")
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b"" if moved else b"var api = '/v1/items';")

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        got = jsluice_helpers._download_js_files([base + "/a.js", base + "/old.js"], tmp_path)
    finally:
        server.shutdown()
        server.server_close()
    assert len(got) == 2 and len(slots) == 3


@pytest.mark.parametrize("module, ask", [
    (ffuf_extensions, lambda: ffuf_extensions.get_ai_extensions(SITE + "/FUZZ", "model")),
    (nuclei_tags, lambda: nuclei_tags.get_ai_tags({}, [], "model", fallback_urls=[SITE])),
], ids=["ffuf-extensions", "nuclei-tags"])
def test_the_header_question_of_an_ai_helper_takes_a_slot(slots, module, ask):
    with mock.patch.object(module.requests, "head", side_effect=module.requests.ConnectionError("x")) as head, \
            mock.patch.object(module.requests, "post", side_effect=module.requests.ConnectionError("x")):
        ask()
    assert head.call_count == len(slots) == 1


# ---------------------------------------------------------------------------
# The turn is taken around every tool that reaches the target
# ---------------------------------------------------------------------------

def _takes_a_turn(run):
    """The end of a turn is the latest traffic the clock knows of."""
    request_pacer._PACER._last = -math.inf
    run()
    return request_pacer._PACER._last > -math.inf


def test_a_tool_container_takes_a_turn_and_housekeeping_does_not():
    _ceiling(2)
    done = subprocess.CompletedProcess([], 0, "", "")
    with mock.patch.object(docker_helpers.subprocess, "run", return_value=done):
        assert _takes_a_turn(lambda: docker_helpers.run_tool_container(
            ["docker", "run", "--rm", "httpx"], tool="httpx", timeout=5))
        assert not _takes_a_turn(lambda: docker_helpers.run_tool_container(
            ["docker", "run", "--rm", "alpine"], tool="chown", timeout=5, record=False))


def test_a_heartbeat_run_takes_a_turn():
    _ceiling(2)
    assert _takes_a_turn(lambda: subprocess_helpers.run_with_heartbeat(["true"], "x", timeout=5))


@pytest.mark.parametrize("run", [
    katana_helpers.run_katana_crawler, arjun_helpers._run_arjun_single_method, port_scan.run_port_scan,
    masscan_scan.run_masscan_scan, subdomain_takeover._run_subjack_once, vuln_scan._execute_nuclei_pass,
], ids=lambda f: f.__name__)
def test_the_runners_with_a_process_of_their_own_take_a_turn(run):
    """Called without arguments: the turn is taken before the body is entered."""
    _ceiling(2)

    def call():
        with pytest.raises(TypeError):
            run()

    assert _takes_a_turn(call)


def test_tlsx_takes_a_turn():
    _ceiling(2)
    assert _takes_a_turn(lambda: tls_scan.run_tlsx_enrichment({}, {}))
