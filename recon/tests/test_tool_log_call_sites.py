"""Every recon tool launch hands tool_log.record the argv it really ran (plan §5.2, App. C).

`run_tool_container` and `run_with_heartbeat` record in one place for all their
callers; each direct `subprocess.run` / `Popen` tool run records itself; the
supply-chain analyzer jobs get `tool_log.record` as their recorder. Each test
asserts the argv handed to `record` is the argv the subprocess call got, and
that a failing detail log changes nothing the scan sees.

Docker and every tool are fakes; reserved names and RFC 5737 addresses only.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest import mock
from unittest.mock import ANY, MagicMock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
for _p in (str(PROJECT_ROOT), str(PROJECT_ROOT / "recon"), str(PROJECT_ROOT / "scanners")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from recon.helpers import circuit_breaker as cb  # noqa: E402
from recon.helpers import docker_helpers, subprocess_helpers, tool_log  # noqa: E402

A, A_IP = "a.example.test", "192.0.2.10"


@pytest.fixture(autouse=True)
def _fresh_run(monkeypatch):
    monkeypatch.delenv("REDAMON_LOG_LEVEL", raising=False)
    monkeypatch.delenv("REDAMON_DETAIL_DIR", raising=False)
    cb.reset_registry()
    yield
    cb.reset_registry()


@pytest.fixture
def recorded():
    with mock.patch.object(tool_log, "record") as rec:
        yield rec


@pytest.fixture
def detail(tmp_path, monkeypatch):
    folder = tmp_path / "run-logs"
    folder.mkdir()
    monkeypatch.setenv("REDAMON_DETAIL_DIR", str(folder))
    monkeypatch.setenv("REDAMON_LOG_LEVEL", "debug")
    return folder


def _one(rec, tool):
    calls = [c for c in rec.call_args_list if c.args and c.args[0] == tool]
    assert len(calls) == 1, f"expected one {tool} record, got {rec.call_args_list}"
    return calls[0]


def _mount(cmd, inside):
    for flag, spec in zip(cmd, cmd[1:]):
        if flag == "-v" and spec.split(":")[1] == inside:
            return Path(spec.split(":")[0])
    raise AssertionError(f"no {inside} mount in {cmd}")


def _docker_cli(answer=None):
    """subprocess.run for the docker CLI: `docker kill` succeeds, the rest is ``answer``."""
    calls = []

    def run(cmd, **kw):
        cmd = list(cmd)
        calls.append(cmd)
        if cmd[:2] != ["docker", "kill"] and answer:
            return answer(cmd, kw)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    run.calls = calls
    return run


class _CliProc:
    """A Popen read with communicate(), finishing with ``out``."""

    def __init__(self, cmd, out=("tool-stdout", "tool-stderr"), returncode=0):
        self.cmd, self.out, self.returncode = list(cmd), out, returncode

    def communicate(self, input=None, timeout=None):
        return self.out

    def kill(self):
        pass

    def wait(self, timeout=None):
        return self.returncode

    def poll(self):
        return self.returncode


# ---------------------------------------------------------------------------
# run_tool_container: one record for its ~18 callers
# ---------------------------------------------------------------------------

class TestRunToolContainer:
    def test_it_records_the_named_argv_it_ran_and_its_result(self, recorded):
        run = _docker_cli(lambda cmd, kw: subprocess.CompletedProcess(cmd, 3, "out", "err"))
        with mock.patch.object(docker_helpers.subprocess, "run", side_effect=run):
            res = docker_helpers.run_tool_container(
                ["docker", "run", "--rm", "projectdiscovery/uncover:latest", "-q", "x"],
                tool="uncover", timeout=5)
        (ran,) = run.calls
        assert ran.count("--name") == 1
        (call,) = recorded.call_args_list
        assert call.args == ("uncover", ran)
        assert call.kwargs == {"rc": 3, "duration_s": ANY, "stdout": "out", "stderr": "err",
                               "timed_out": False}
        assert (res.returncode, res.stdout, res.stderr, res.timed_out) == (3, "out", "err", False)

    def test_a_timeout_is_recorded_with_what_it_printed_and_no_exit_code(self, recorded):
        def answer(cmd, kw):
            raise subprocess.TimeoutExpired(cmd, kw["timeout"], output=b"partial", stderr=b"slow")

        run = _docker_cli(answer)
        with mock.patch.object(docker_helpers.subprocess, "run", side_effect=run):
            res = docker_helpers.run_tool_container(["docker", "run", "--rm", "img"],
                                                    tool="gau", timeout=1)
        ran = run.calls[0]
        (call,) = recorded.call_args_list
        assert call.args == ("gau", ran)
        assert call.kwargs["rc"] is None and call.kwargs["timed_out"] is True
        assert (call.kwargs["stdout"], call.kwargs["stderr"]) == ("partial", "slow")
        assert res.timed_out and run.calls[1] == ["docker", "kill", res.name]

    def test_housekeeping_passes_record_false_and_is_not_recorded(self, recorded):
        run = _docker_cli(lambda cmd, kw: subprocess.CompletedProcess(cmd, 0, "5\n", ""))
        with mock.patch.object(docker_helpers.subprocess, "run", side_effect=run):
            docker_helpers.run_tool_container(["docker", "run", "--rm", "img"], tool="x",
                                              timeout=5, record=False)
            assert docker_helpers.ensure_templates_volume("projectdiscovery/nuclei:latest",
                                                          auto_update=True)
        assert any("-ut" in c for c in run.calls), "the template update ran"
        assert recorded.call_count == 0

    def test_a_failing_detail_log_changes_nothing(self, detail):
        run = _docker_cli(lambda cmd, kw: subprocess.CompletedProcess(cmd, 0, "out", "err"))
        with mock.patch.object(docker_helpers.subprocess, "run", side_effect=run), \
                mock.patch.object(tool_log, "_record", side_effect=RuntimeError("disk gone")):
            res = docker_helpers.run_tool_container(["docker", "run", "--rm", "img"],
                                                    tool="t", timeout=5, name="t-fixed")
        assert res == docker_helpers.ToolContainerRun("t-fixed", 0, "out", "err", False)

    def test_at_debug_the_line_carries_the_masked_argv(self, detail):
        run = _docker_cli(lambda cmd, kw: subprocess.CompletedProcess(cmd, 0, "found\n", ""))
        with mock.patch.object(docker_helpers.subprocess, "run", side_effect=run):
            docker_helpers.run_tool_container(
                ["docker", "run", "--rm", "img", "-H", "Authorization: Bearer PLACEHOLDER"],
                tool="graphql-cop", timeout=5, name="gql-1")
        (line,) = [json.loads(x) for x in (detail / "tools.jsonl").read_text().splitlines()]
        assert line["argv"] == ["docker", "run", "--rm", "--name", "gql-1", "img",
                                "-H", "Authorization: [REDACTED]"]
        assert "found" in (detail / "00001_graphql-cop.out").read_text()


# ---------------------------------------------------------------------------
# run_with_heartbeat: FFuf and Kiterunner
# ---------------------------------------------------------------------------

class TestRunWithHeartbeat:
    CMD = [sys.executable, "-c", "import sys; print('hello'); print('warn', file=sys.stderr)"]

    def test_it_records_the_argv_it_ran_its_output_and_its_files(self, recorded):
        res = subprocess_helpers.run_with_heartbeat(list(self.CMD), label="FFuf", interval=60,
                                                    timeout=30, files=["/tmp/redamon/o.json"])
        (call,) = recorded.call_args_list
        assert call.args == ("ffuf", self.CMD)
        assert call.kwargs == {"rc": 0, "duration_s": ANY, "stdout": "hello\n",
                               "stderr": "warn\n", "files": ["/tmp/redamon/o.json"]}
        assert res.returncode == 0 and res.stdout == "hello\n"

    def test_a_timeout_is_recorded_before_it_is_raised(self, recorded):
        cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
        with pytest.raises(subprocess.TimeoutExpired):
            subprocess_helpers.run_with_heartbeat(cmd, label="Kiterunner", interval=60, timeout=0.5)
        (call,) = recorded.call_args_list
        assert call.args == ("kiterunner", cmd)
        assert call.kwargs["rc"] is None and call.kwargs["timed_out"] is True

    def test_a_failing_detail_log_changes_nothing(self, detail):
        with mock.patch.object(tool_log, "_record", side_effect=RuntimeError("disk gone")):
            res = subprocess_helpers.run_with_heartbeat(list(self.CMD), label="FFuf", interval=60,
                                                        timeout=30)
        assert (res.returncode, res.stdout, res.stderr) == (0, "hello\n", "warn\n")

    def test_ffuf_hands_its_output_file_over(self, tmp_path):
        from recon.helpers.resource_enum import ffuf_helpers as ff
        seen = []

        def fake_run(cmd, **kwargs):
            seen.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(ff, "run_with_heartbeat", side_effect=fake_run), \
                mock.patch("helpers.proxy_routing.get_capture_routing", return_value=(None, None),
                           create=True):
            ff._fuzz_single_target(0, f"https://{A}/FUZZ", str(tmp_path), "/w.txt", 1, 5, 5, 1,
                                   [200], [], "", [], False, 1, False, [], False, {A})
        ((cmd, kwargs),) = seen
        assert kwargs["label"] == "FFuf"
        assert kwargs["files"] == [cmd[cmd.index("-o") + 1]]


# ---------------------------------------------------------------------------
# Direct subprocess sites: the argv handed to record is the argv that ran
# ---------------------------------------------------------------------------

class TestHttpx:
    def test_httpx_records_its_command_and_output_file(self, recorded):
        from recon.main_recon_modules import http_probe as hp
        started = []

        def popen(cmd, **_kw):
            cmd = list(cmd)
            (_mount(cmd, "/output") / "httpx_output.json").write_text(
                json.dumps({"url": f"https://{A}", "input": f"https://{A}", "status_code": 200,
                            "host": A_IP}) + "\n")
            started.append(_CliProc(cmd, out=("", "httpx-stderr")))
            return started[-1]

        recon = {"domain": "example.test", "metadata": {"include_root_domain": True},
                 "dns": {"domain": {"ips": {"ipv4": [], "ipv6": []}, "has_records": False},
                         "subdomains": {}},
                 "port_scan": {"by_host": {A: {"host": A, "ip": A_IP, "ports": [443],
                                               "port_details": [{"port": 443, "service": "https"}]}},
                               "by_ip": {}}}
        with mock.patch.object(hp, "is_docker_installed", return_value=True), \
                mock.patch.object(hp, "is_docker_running", return_value=True), \
                mock.patch.object(hp, "pull_httpx_docker_image", return_value=True), \
                mock.patch.object(subprocess, "Popen", side_effect=popen), \
                mock.patch.object(subprocess, "run", side_effect=_docker_cli()):
            hp.run_http_probe(recon, output_file=None,
                              settings={"BANNER_GRAB_ENABLED": False, "WAPPALYZER_ENABLED": False})
        (proc,) = started
        call = _one(recorded, "httpx")
        assert call.args[1] == proc.cmd
        assert call.kwargs["files"] == [str(_mount(proc.cmd, "/output") / "httpx_output.json")]
        assert call.kwargs["rc"] == 0 and call.kwargs["stderr"] == "httpx-stderr"


class TestNaabu:
    def test_naabu_records_each_attempt_with_its_output_file(self, recorded):
        from recon.main_recon_modules import port_scan as ps
        started = []

        def popen(cmd, **_kw):
            cmd = list(cmd)
            out = _mount(cmd, "/output") / Path(cmd[cmd.index("-o") + 1]).name
            out.write_text(json.dumps({"ip": A_IP, "port": 443}) + "\n")
            started.append(_CliProc(cmd, out=("naabu-out", "")))
            return started[-1]

        recon = {"domain": "example.test",
                 "dns": {"domain": {"ips": {"ipv4": [], "ipv6": []}, "has_records": False},
                         "subdomains": {A: {"has_records": True,
                                            "ips": {"ipv4": [A_IP], "ipv6": []}}}}}
        with mock.patch.object(ps, "is_docker_installed", return_value=True), \
                mock.patch.object(ps, "is_docker_running", return_value=True), \
                mock.patch.object(ps, "pull_naabu_docker_image", return_value=True), \
                mock.patch.object(subprocess, "Popen", side_effect=popen), \
                mock.patch.object(subprocess, "run", side_effect=_docker_cli()):
            ps.run_port_scan(recon, settings={"NAABU_SCAN_TYPE": "c"})
        (proc,) = started
        call = _one(recorded, "naabu")
        assert call.args[1] == proc.cmd
        assert call.kwargs["stdout"] == "naabu-out" and call.kwargs["rc"] == 0
        assert call.kwargs["files"] == [str(_mount(proc.cmd, "/output") / "naabu_output.json")]


class TestCurlProbe:
    def test_the_vhost_probe_records_the_curl_it_ran(self, recorded):
        from recon.main_recon_modules import vhost_sni_enum as vse
        body = b"<html>ok</html>" + vse._PROBE_META_SENTINEL + b"200\t15\t\ttext/html"
        with mock.patch.object(vse.subprocess, "run",
                               side_effect=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, body, b"")) as run:
            res = vse._curl_probe("http", f"vhost.{A}", None, A_IP, 80, 5)
        assert res["status"] == 200
        call = _one(recorded, "curl")
        assert call.args[1] == run.call_args.args[0]
        assert "Host: vhost.a.example.test" in call.args[1]
        assert call.kwargs["stdout"] == body and call.kwargs["rc"] == 0


class TestSubjack:
    def test_subjack_records_its_command_and_output_file(self, recorded, tmp_path):
        from recon.main_recon_modules import subdomain_takeover as st
        with mock.patch.object(st.shutil, "which", return_value="/usr/local/bin/subjack"), \
                mock.patch.object(st.subprocess, "run",
                                  side_effect=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "")) as run:
            st._run_subjack([A], tmp_path, {})
        call = _one(recorded, "subjack")
        assert call.args[1] == run.call_args.args[0]
        assert call.kwargs["files"] == [str(tmp_path / "subjack_results.json")]


class TestJsluice:
    def test_the_urls_run_records_its_command(self, recorded):
        from recon.helpers.resource_enum import jsluice_helpers as jh
        out = json.dumps({"url": "/api/x"}) + "\n"
        with mock.patch.object(jh.subprocess, "run",
                               side_effect=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, out, "")) as run:
            entries = jh._run_jsluice_urls(["/tmp/redamon/a.js"], f"https://{A}", 2, 30)
        assert entries == [{"url": "/api/x"}]
        call = _one(recorded, "jsluice-urls")
        assert call.args[1] == run.call_args.args[0]
        assert call.kwargs["stdout"] == out

    def test_the_secrets_run_records_its_command_but_never_its_secrets(self, recorded):
        from recon.helpers.resource_enum import jsluice_helpers as jh
        out = json.dumps({"kind": "placeholder", "data": {"key": "PLACEHOLDER-VALUE"}}) + "\n"
        with mock.patch.object(jh.subprocess, "run",
                               side_effect=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, out, "")) as run:
            jh._run_jsluice_secrets(["/tmp/redamon/a.js"], 2, 30)
        call = _one(recorded, "jsluice-secrets")
        assert call.args[1] == run.call_args.args[0]
        stdout = call.kwargs["stdout"]
        assert isinstance(stdout, tool_log.StreamCapture) and stdout.withheld
        assert stdout.text() == ""


class TestTrufflehogSidecar:
    def test_the_sidecar_records_its_argv_and_withholds_its_findings(self, recorded):
        from recon.helpers.js_recon import trufflehog_bridge as th

        class _Proc:
            def __init__(self, argv, **_kw):
                self.argv = list(argv)
                self.stdout = iter(['{"DetectorName": "placeholder"}\n'])
                self.stderr = iter(['{"msg": "finished scanning"}\n'])
                self.returncode = None
                self._polls = 0

            def poll(self):
                self._polls += 1
                if self._polls > 1:
                    self.returncode = 0
                return self.returncode

            def wait(self, timeout=None):
                self.returncode = 0
                return 0

        started = []
        argv = ["docker", "run", "--rm", "--name", "redamon-jsth-x", "redamon-trufflehog:latest"]
        with mock.patch.object(th.subprocess, "Popen",
                               side_effect=lambda a, **k: started.append(_Proc(a)) or started[-1]), \
                mock.patch.object(th, "_stop_requested", return_value=False):
            res = th.run_sidecar(argv, name="redamon-jsth-x", budget_s=60, sleep=lambda s: None)
        assert res.status == "ran"
        call = _one(recorded, "trufflehog")
        assert call.args[1] == started[0].argv == argv
        assert call.kwargs["stdout"].withheld
        assert call.kwargs["stderr"] == '{"msg": "finished scanning"}\n'
        assert call.kwargs["rc"] == 0 and call.kwargs["timed_out"] is False


class TestNucleiPass:
    def test_a_nuclei_pass_records_its_command_its_lines_and_its_output_file(self, recorded, tmp_path):
        from recon.main_recon_modules import vuln_scan as vs

        class _Streaming:
            def __init__(self, cmd, **_kw):
                self.cmd = list(cmd)
                self.returncode = None
                self.stdout = iter(["[INF] Templates loaded\n", "[INF] Scan done\n"])

            def wait(self, timeout=None):
                self.returncode = 0
                return 0

        out = tmp_path / "nuclei_detection.jsonl"
        out.write_text("")
        cmd = ["docker", "run", "--rm", "--name", "redamon-nuclei-x", "projectdiscovery/nuclei:latest",
               "-l", "/tmp/t.txt", "-o", str(out)]
        started = []
        with mock.patch.object(subprocess, "Popen",
                               side_effect=lambda c, **k: started.append(_Streaming(c)) or started[-1]):
            vs._execute_nuclei_pass(cmd, str(out), label="DETECTION")
        call = _one(recorded, "nuclei")
        assert call.args[1] == started[0].cmd == cmd
        assert call.kwargs["files"] == [str(out)]
        assert call.kwargs["stderr"] == "[INF] Templates loaded\n[INF] Scan done"
        assert call.kwargs["rc"] == 0 and call.kwargs["timed_out"] is False


class TestTlsx:
    def test_tlsx_records_its_command(self, recorded, monkeypatch):
        from recon.main_recon_modules import tls_scan
        started = []

        def popen(cmd, **_kw):
            started.append(_CliProc(cmd, out=("", "")))
            return started[-1]

        monkeypatch.setattr(tls_scan, "_build_tlsx_targets",
                            lambda combined, s: ([f"{A_IP}:993"], {f"{A_IP}:993": A_IP}))
        with mock.patch.object(subprocess, "Popen", side_effect=popen), \
                mock.patch.object(subprocess, "run", side_effect=_docker_cli()):
            tls_scan.run_tlsx_enrichment({"metadata": {}, "port_scan": {"by_ip": {}, "by_host": {}}}, {})
        (proc,) = started
        call = _one(recorded, "tlsx")
        assert call.args[1] == proc.cmd
        assert call.kwargs["rc"] == 0 and call.kwargs["timed_out"] is False


class TestNmap:
    def test_nmap_records_each_ip_scan_with_its_xml(self, recorded, monkeypatch):
        from recon.main_recon_modules import nmap_scan
        started = []

        def popen(cmd, **_kw):
            cmd = list(cmd)
            Path(cmd[cmd.index("-oX") + 1]).write_text(
                '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.93">'
                f'<host><status state="up" reason="syn-ack"/><address addr="{A_IP}" addrtype="ipv4"/>'
                '<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>'
                '<service name="https"/></port></ports></host></nmaprun>')
            started.append(_CliProc(cmd, out=("nmap-out", "")))
            return started[-1]

        monkeypatch.setattr(nmap_scan, "is_nmap_installed", lambda: True)
        monkeypatch.setattr(nmap_scan.subprocess, "Popen", popen)
        recon = {"port_scan": {"by_ip": {A_IP: {"ip": A_IP, "hostnames": [], "ports": [443]}},
                               "by_host": {}, "ip_to_hostnames": {}}}
        nmap_scan.run_nmap_scan(recon, settings={})
        (proc,) = started
        call = _one(recorded, "nmap")
        assert call.args[1] == proc.cmd
        assert call.kwargs["files"] == [proc.cmd[proc.cmd.index("-oX") + 1]]
        assert call.kwargs["stdout"] == "nmap-out"


class TestMasscan:
    def test_masscan_records_its_command_and_output_file(self, recorded, monkeypatch):
        from recon.main_recon_modules import masscan_scan
        started = []

        def popen(cmd, **_kw):
            started.append(_CliProc(cmd, out=("", "masscan-stderr")))
            return started[-1]

        monkeypatch.setattr(masscan_scan, "is_masscan_installed", lambda: True)
        monkeypatch.setattr(masscan_scan.subprocess, "Popen", popen)
        masscan_scan.run_masscan_scan({"metadata": {"ip_mode": True, "expanded_ips": [A_IP]}},
                                      settings={"MASSCAN_ENABLED": True})
        (proc,) = started
        call = _one(recorded, "masscan")
        assert call.args[1] == proc.cmd
        (out,) = call.kwargs["files"]
        assert Path(out).name == "masscan_output.ndjson" and out in " ".join(proc.cmd)
        assert call.kwargs["stderr"] == "masscan-stderr"


class TestKnockpy:
    def test_knockpy_records_its_command(self, recorded):
        from recon.main_recon_modules import domain_recon as dr
        out = f"sub.{A}\n"
        with mock.patch.object(dr.subprocess, "run",
                               side_effect=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, out, "")) as run:
            found = dr.run_knockpy(A, settings={"KNOCKPY_RECON_ENABLED": True})
        assert found == {f"sub.{A}"}
        call = _one(recorded, "knockpy")
        assert call.args[1] == run.call_args.args[0] == ["knockpy", "-d", A, "--recon"]
        assert call.kwargs["stdout"] == out


class TestParamSpider:
    def test_paramspider_records_its_command_and_result_file(self, recorded, tmp_path):
        from recon.helpers.resource_enum import paramspider_helpers as psh
        out = f"https://{A}/?q=FUZZ\n"
        with mock.patch.object(psh.subprocess, "run",
                               side_effect=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, out, "")) as run:
            urls = psh.run_paramspider_for_domain(A, "FUZZ", 30, tmp_path)
        assert urls == [f"https://{A}/?q=FUZZ"]
        call = _one(recorded, "paramspider")
        assert call.args[1] == run.call_args.args[0]
        assert call.kwargs["files"] == [str(tmp_path / "results" / f"{A}.txt")]


def _crawler_popen(started, lines):
    def fake_popen(cmd, *_a, **_k):
        proc = MagicMock()
        proc.poll.return_value = 0
        proc.returncode = 0
        proc.wait.return_value = 0
        proc.stdout.readline.side_effect = [line + "\n" for line in lines] + [""]
        proc.stderr.read.return_value = ""
        started.append(list(cmd))
        return proc
    return fake_popen


class TestKatana:
    def test_katana_records_its_command_and_the_lines_it_read(self, recorded):
        from recon.helpers.resource_enum import katana_helpers
        started = []
        with mock.patch.object(katana_helpers.subprocess, "Popen",
                               side_effect=_crawler_popen(started, [f"https://{A}/login"])), \
                mock.patch.object(katana_helpers.select, "select", side_effect=lambda r, w, x, t: (r, [], [])), \
                mock.patch("helpers.proxy_routing.get_capture_routing", return_value=(None, None),
                           create=True):
            urls, _ = katana_helpers.run_katana_crawler(
                [f"https://{A}"], "projectdiscovery/katana:latest", 2, 100, 10, 30,
                False, False, {A}, [], [])
        assert urls == [f"https://{A}/login"]
        (cmd,) = started
        call = _one(recorded, "katana")
        assert call.args[1] == cmd
        assert isinstance(call.kwargs["stdout"], tool_log.StreamCapture)
        assert call.kwargs["timed_out"] is False and call.kwargs["rc"] == 0


class TestHakrawler:
    def test_hakrawler_records_its_command(self, recorded):
        from recon.helpers.resource_enum import hakrawler_helpers
        started = []
        with mock.patch.object(hakrawler_helpers.subprocess, "Popen",
                               side_effect=_crawler_popen(started, [f"https://{A}/about"])), \
                mock.patch("helpers.proxy_routing.get_capture_routing", return_value=(None, None),
                           create=True):
            hakrawler_helpers.run_hakrawler_crawler(
                [f"https://{A}"], "jauderho/hakrawler:latest", 2, 5, 30, 100,
                False, True, {A}, ["Authorization: Bearer PLACEHOLDER"], [], 1)
        (cmd,) = started
        call = _one(recorded, "hakrawler")
        assert call.args[1] == cmd
        assert "-h" in cmd
        assert call.kwargs["timed_out"] is False and call.kwargs["rc"] == 0


class TestArjun:
    def test_arjun_records_its_command_and_output_file(self, recorded):
        from recon.helpers.resource_enum import arjun_helpers as ah
        started = []

        def popen(cmd, **_kw):
            started.append(_CliProc(cmd, out=("arjun-out", "")))
            return started[-1]

        with mock.patch.object(ah.subprocess, "Popen", side_effect=popen), \
                mock.patch("helpers.proxy_routing.get_capture_routing", return_value=(None, None),
                           create=True):
            ah._run_arjun_single_method([f"https://{A}/"], "GET", 2, 10, 60, 250, 0, False, False,
                                        False, ["Authorization: Bearer PLACEHOLDER"], {A})
        (proc,) = started
        call = _one(recorded, "arjun")
        assert call.args[1] == proc.cmd
        assert "--headers" in proc.cmd
        assert call.kwargs["files"] == [proc.cmd[proc.cmd.index("-oJ") + 1]]
        assert call.kwargs["stdout"] == "arjun-out"


# ---------------------------------------------------------------------------
# Supply-chain analyzer jobs started by recon
# ---------------------------------------------------------------------------

class _Dispatch:
    def __init__(self, root: Path):
        self.root = root
        self.calls = []

    def new_work_dir(self, prefix="sc-job"):
        path = self.root / prefix
        path.mkdir(parents=True, exist_ok=True)
        return str(path)

    def run_analyzer_job(self, job, work_dir, sc_common, **kw):
        self.calls.append((job, kw))
        return {"artifact": None, "exit_code": 1, "error": "no artifact"}


class TestSupplyChainRecorder:
    def test_retire_js_passes_tool_log_record(self, tmp_path):
        from recon.main_recon_modules import supply_chain_recon as scr
        js = tmp_path / "js"
        js.mkdir()
        (js / "a.js").write_text("// placeholder\n")
        dispatch = _Dispatch(tmp_path)
        scr.retire_js_harvest({"js_recon": {"work_dir": str(js)}}, dispatch=dispatch)
        ((job, kw),) = dispatch.calls
        assert job["mode"] == "js-dir"
        assert kw["recorder"] is tool_log.record

    def test_guarddog_passes_tool_log_record(self, tmp_path):
        from recon.main_recon_modules import supply_chain_recon as scr
        dispatch = _Dispatch(tmp_path)
        scr._guarddog_via_analyzer({"ecosystem": "npm", "name": "left-pad", "version": "1.3.0"},
                                   timeout=5, dispatch=dispatch)
        ((job, kw),) = dispatch.calls
        assert job["mode"] == "purls"
        assert kw["recorder"] is tool_log.record

    def test_an_analyzer_job_lands_in_tools_jsonl_with_its_argv(self, detail, tmp_path):
        from supply_chain_common import analyzer_dispatch as ad
        work = tmp_path / "job"
        work.mkdir()
        argvs = []

        def runner(argv, timeout=None, **_kw):
            argvs.append(list(argv))
            if argv[:2] == ["docker", "run"]:
                (work / "out.json").write_text(json.dumps({
                    "schema_version": 1, "mode": "js-dir", "packages": [], "malicious": [],
                    "vulnerable": [], "suspicious": [], "errors": []}))
            return {"stdout": "analyzed", "stderr": "", "exit_code": 0, "timed_out": False,
                    "error": None}

        res = ad.run_analyzer_job({"mode": "js-dir", "target": "/work/js"}, str(work),
                                  "/host/sc_common", network="redamon-supply-chain-net",
                                  runner=runner, recorder=tool_log.record)
        assert res["error"] is None
        (line,) = [json.loads(x) for x in (detail / "tools.jsonl").read_text().splitlines()]
        assert line["tool"] == "js-dir" and line["argv"] == argvs[-1]
        assert line["rc"] == 0 and line["stdout_bytes"] == len("analyzed")
        assert (detail / "00001_js-dir_out.json").is_file()
