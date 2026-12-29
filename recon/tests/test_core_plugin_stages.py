"""A Core plugin's scan stages in the real pipeline, and its tools run on their own.

Every core tool is off or a fake; the pipeline, the fan-out and the plugins are real.
"""
import importlib
import json
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "recon"), str(REPO / "tests")]

from core_plugin_example_tree import EXAMPLE_ID, add_example, add_service, write_record  # noqa: E402

IP = "192.0.2.10"
QUIET = {
    "DNS_ENABLED": False, "WHOIS_ENABLED": False, "URLSCAN_ENABLED": False,
    "SUBDOMAIN_DISCOVERY_ENABLED": False, "UNCOVER_ENABLED": False, "SHODAN_ENABLED": False,
    "NAABU_ENABLED": False, "MASSCAN_ENABLED": False, "OSINT_ENRICHMENT_ENABLED": False,
    "NMAP_ENABLED": False, "TLSX_ENABLED": False, "HTTPX_ENABLED": False,
    "SECURITY_CHECK_ENABLED": False, "AI_SURFACE_RECON_ENABLED": False,
    "JS_RECON_ENABLED": False, "SUPPLY_CHAIN_RECON_ENABLED": False, "MITRE_ENABLED": False,
    "CERT_HYGIENE_ENABLED": False, "SUBDOMAIN_TAKEOVER_ENABLED": False,
    "VHOST_SNI_ENABLED": False, "WEB_CACHE_POISON_ENABLED": False, "GRAPHQL_SECURITY_ENABLED": False,
    "ORIGIN_DISCOVERY_ENABLED": False, "ROUTE_EXPOSURE_ENABLED": False, "ROE_ENABLED": False,
    "coreAccess": [EXAMPLE_ID, "demo"],
}

STAGES = '''
from core_hooks.recon import PartialTool, ReconStage

def scan(recon_data, settings):
    recon_data["metadata"]["written_by_the_stage"] = True
    try:
        settings["NEW"] = 1
    except TypeError:
        return {"settings": "read-only"}
    return {"settings": "changed"}

def broken(recon_data, settings):
    raise RuntimeError("no answer")

def wrong(recon_data, settings):
    return ["not", "a", "dict"]

def exits(recon_data, settings):
    raise SystemExit(0)

def not_json(recon_data, settings):
    return {"names": {"a", "b"}}

def undecided(settings):
    return settings["NO_SUCH_SETTING"]

def off(settings):
    return bool(settings.get("DEMO_ON"))

def alone(config):
    print("[+][DemoCheck] ran on", config["domains"], config["_settings"]["TARGET_DOMAIN"])
    return {root: "ok" for root in config["domains"]}

def register(hooks):
    hooks.add_stage(ReconStage(name="demo_scan", place="active_scan", run=scan, writes_graph=True,
                               finding_sources=("demo_finding",)))
    hooks.add_stage(ReconStage(name="demo_quiet", place="active_scan", run=scan, stealth_safe=True))
    hooks.add_stage(ReconStage(name="demo_broken", place="osint", run=broken, writes_graph=True,
                               finding_sources=("demo_broken_finding",)))
    hooks.add_stage(ReconStage(name="demo_wrong", place="osint", run=wrong))
    hooks.add_stage(ReconStage(name="demo_exits", place="osint", run=exits))
    hooks.add_stage(ReconStage(name="demo_not_json", place="osint", run=not_json))
    hooks.add_stage(ReconStage(name="demo_undecided", place="osint", run=scan, enabled=undecided))
    hooks.add_stage(ReconStage(name="demo_off", place="osint", run=scan, enabled=off, writes_graph=True,
                               finding_sources=("demo_off_finding",)))
    hooks.add_partial_tool(PartialTool(tool_id="DemoCheck", run=alone))
    hooks.add_partial_tool(PartialTool(tool_id="DemoIpCheck", run=alone, ip_mode=True, stealth_safe=True))
'''

TAKES_A_CORE_TOOL = '''
from core_hooks.recon import PartialTool
def register(hooks):
    hooks.add_partial_tool(PartialTool(tool_id="Nuclei", run=print))
'''
TAKES_A_CORE_SOURCE = '''
from core_hooks.recon import ReconStage
def register(hooks):
    hooks.add_stage(ReconStage(name="thief_scan", place="osint", run=print, writes_graph=True,
                               finding_sources=("security_check",)))
'''


@pytest.fixture(scope="module", autouse=True)
def plugins(tmp_path_factory):
    root = tmp_path_factory.mktemp("core-plugins")
    write_record(root, add_example(root), add_service(root, "demo", "recon", STAGES),
                 add_service(root, "tool-thief", "recon", TAKES_A_CORE_TOOL),
                 add_service(root, "thief", "recon", TAKES_A_CORE_SOURCE))
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("REDAMON_CORE_PLUGINS_DIR", str(root))
        yield


@pytest.fixture
def rm(tmp_path, monkeypatch):
    stub = {
        'TARGET_DOMAIN': 'example.com', 'SUBDOMAIN_LIST': [], 'IP_MODE': False, 'TARGET_IPS': [],
        'DOMAIN_BATCH_MODE': False, 'DOMAIN_BATCH_GROUPS': [], 'USE_BRUTEFORCE_FOR_SUBDOMAINS': False,
        'SCAN_MODULES': ['port_scan', 'vuln_scan'], 'UPDATE_GRAPH_DB': False, 'USER_ID': 'u1',
        'PROJECT_ID': 'p1', 'VERIFY_DOMAIN_OWNERSHIP': False, 'STEALTH_MODE': False,
        'OWNERSHIP_TOKEN': '', 'OWNERSHIP_TXT_PREFIX': '',
    }
    with mock.patch('recon.project_settings.get_settings', return_value=stub):
        for name in [m for m in list(sys.modules) if m in ('recon.main', 'main')]:
            del sys.modules[name]
        import recon.main as module
    monkeypatch.setattr(module, "OUTPUT_DIR", tmp_path)
    monkeypatch.setattr(module, "UPDATE_GRAPH_DB", False)
    from recon.main_recon_modules import vuln_scan
    monkeypatch.setattr(vuln_scan, "run_vuln_scan_isolated", lambda data, settings: {"findings": []})
    return module


def _run(rm, monkeypatch, mode, **settings):
    queued, noted = [], []
    monkeypatch.setattr(rm, "_graph_update_bg", lambda name, *a: queued.append(name))
    monkeypatch.setattr(rm, "_note_phase_error", lambda phase, **k: noted.append(phase))
    values = {**QUIET, **settings}
    if mode == "ip":
        result = rm.run_ip_recon([IP], values)
    else:
        monkeypatch.setattr(rm, "_settings", values)
        result = rm.run_domain_recon("example.com", target_info=rm.parse_target("example.com", ["www."]),
                                     discovery_enabled=False)
    return result, queued, noted


@pytest.mark.parametrize("mode", ["ip", "domain"])
def test_the_stages_run_in_the_scan(rm, monkeypatch, capsys, mode):
    result, queued, noted = _run(rm, monkeypatch, mode)
    assert result["example_core_plugin_hello"] == {"ran": True}
    assert "[+][ExampleCorePlugin] The example stage ran" in capsys.readouterr().out
    assert result["demo_scan"] == result["demo_quiet"] == {"settings": "read-only"}
    assert "written_by_the_stage" not in result["metadata"], "a stage works on its own copy"
    assert {"example_core_plugin_hello", "demo_scan"} <= set(result["metadata"]["modules_executed"])
    # Only a stage that says it writes the graph has a graph method to call.
    assert [q for q in queued if "demo" in q or "example" in q] == ["update_graph_from_demo_scan"]
    assert "demo_off" not in result


@pytest.mark.parametrize("mode", ["ip", "domain"])
def test_a_failed_stage_is_recorded_and_the_scan_goes_on(rm, monkeypatch, tmp_path, mode):
    result, _, noted = _run(rm, monkeypatch, mode)
    said = result["metadata"]["phase_errors"]
    assert (said["demo_broken"], said["demo_wrong"], said["demo_exits"]) == (
        "no answer", "the stage returned list, not a dict", "the stage tried to end the scan")
    assert "not JSON serializable" in said["demo_not_json"]
    assert "could not decide" in said["demo_undecided"] and "NO_SUCH_SETTING" in said["demo_undecided"]
    assert set(noted) == set(said) == {"demo_broken", "demo_wrong", "demo_exits", "demo_not_json", "demo_undecided"}
    assert "demo_scan" in result and not {"demo_not_json", "demo_undecided"} & set(result)
    saved = [json.loads(f.read_text()) for f in tmp_path.rglob("*.json")]
    assert any("demo_scan" in s for s in saved), "the scan's file is still written after them"


def test_a_stage_decides_from_the_settings_whether_it_runs(rm, monkeypatch):
    result, *_ = _run(rm, monkeypatch, "domain", DEMO_ON=True)
    assert result["demo_off"] == {"settings": "read-only"}


@pytest.mark.parametrize("mode", ["ip", "domain"])
def test_stealth_mode_leaves_out_a_scan_that_is_not_safe_for_it(rm, monkeypatch, mode):
    result, queued, _ = _run(rm, monkeypatch, mode, STEALTH_MODE=True)
    assert "demo_scan" not in result and "update_graph_from_demo_scan" not in queued
    assert "demo_quiet" in result and "example_core_plugin_hello" in result


@pytest.mark.parametrize("mode", ["ip", "domain"])
def test_a_locked_plugin_scans_nothing_and_loses_nothing(rm, monkeypatch, capsys, mode):
    from recon.helpers import circuit_breaker
    result, queued, noted = _run(rm, monkeypatch, mode, coreAccess=[EXAMPLE_ID])
    assert not [key for key in result if key.startswith("demo_")] and noted == []
    assert not [name for name in queued if "demo" in name]
    assert "example_core_plugin_hello" in result
    said = capsys.readouterr().out
    # Not even its own `enabled` ran: demo_undecided would have been recorded as failed.
    assert "[-][Pipeline] demo_undecided: not run, access to its plugin has ended" in said
    assert {"demo_finding", "demo_broken_finding"} <= circuit_breaker.coverage_report().degraded_sources


@pytest.mark.parametrize("mode", ["ip", "domain"])
@pytest.mark.parametrize("access", [["demo", EXAMPLE_ID], []])
def test_a_scan_with_no_live_url_keeps_what_its_stages_found_before(rm, monkeypatch, mode, access):
    from recon.helpers import circuit_breaker
    circuit_breaker.reset_registry()
    monkeypatch.setattr(rm, "should_skip_active_scans", lambda result: (True, "no live HTTP URL"))
    result, *_ = _run(rm, monkeypatch, mode, coreAccess=access, coreFeatures={"example_feature": True})
    assert "demo_scan" not in result
    assert {"demo_finding", "example_core_plugin"} <= circuit_breaker.coverage_report().degraded_sources


@pytest.mark.parametrize("features", [{"example_feature": False}, None])
def test_a_feature_that_could_not_be_asked_about_loses_nothing(rm, monkeypatch, features):
    """A service that is slow for a moment says no, as a plugin that was switched off does."""
    from recon.helpers import circuit_breaker
    circuit_breaker.reset_registry()
    result, *_ = _run(rm, monkeypatch, "ip", coreFeatures=features)
    kept = circuit_breaker.coverage_report().degraded_sources
    assert "example_core_plugin_note" not in result and "example_core_plugin" in kept
    assert "demo_off_finding" not in kept, "a stage its own setting switches off is pruned as a core tool is"


def test_a_failed_stage_keeps_the_findings_of_its_last_run(rm):
    """The rule of the core's own tools: what a run could not check again is not gone."""
    from recon.helpers import circuit_breaker
    rm._note_phase_error("demo_broken")
    assert "demo_broken_finding" in circuit_breaker.coverage_report().degraded_sources
    assert rm._writer_sources("update_graph_from_demo_scan") == {"demo_finding"}


def test_a_plugin_that_takes_a_core_name_is_left_out():
    from recon import core_plugin_stages
    status = core_plugin_stages.result().status()
    assert set(status["plugins"]) == {EXAMPLE_ID, "demo"}
    assert {r["id"]: r["reason"] for r in status["refused"]} == {
        "tool-thief": "collision:Nuclei", "thief": "collision:security_check"}


class _NoGraph:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def verify_connection(self):
        return False


IP_ROOT = "ip-targets.p1"


def _run_partial(monkeypatch, tmp_path, tool_id, **settings):
    import recon.partial_recon as module
    from recon.project_settings import DEFAULT_SETTINGS
    config = tmp_path / "config.json"
    root = IP_ROOT if settings.get("IP_MODE") else "alpha.test"
    config.write_text(json.dumps({"tool_id": tool_id, "domains": [root], "include_graph_targets": False,
                                  "user_targets": {}}))
    for name, value in {"USER_ID": "u1", "PROJECT_ID": "p1", "PARTIAL_RECON_CONFIG": str(config)}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr("recon.graph_db_preflight.require_graph_db", lambda *_: None)
    monkeypatch.setattr(module, "_cleanup_orphan_user_inputs", lambda *_: 0)
    monkeypatch.setattr(module, "_legacy_graph_refusal", lambda settings, uid, pid: None)
    monkeypatch.setattr(module, "_apply_node_filters", lambda started_at: None)
    monkeypatch.setattr("graph_db.Neo4jClient", _NoGraph)
    monkeypatch.setattr(module, "get_settings",
                        lambda: {**DEFAULT_SETTINGS, "TARGET_DOMAIN": "alpha.test", "SUBDOMAIN_LIST": [],
                                 "coreAccess": ["demo"], **settings})
    try:
        module.main()
        return 0
    except SystemExit as e:
        return e.code


def test_a_plugins_tool_runs_on_its_own(monkeypatch, tmp_path, capsys):
    assert _run_partial(monkeypatch, tmp_path, "DemoCheck") == 0
    out = capsys.readouterr().out
    assert "[+][DemoCheck] ran on ['alpha.test'] alpha.test" in out and "Run report: DemoCheck" in out


@pytest.mark.parametrize("settings,said", [
    ({"STEALTH_MODE": True}, "stealth"),
    ({"IP_MODE": True, "TARGET_IPS": [IP]}, "IP mode"),
    ({"coreAccess": [EXAMPLE_ID]}, "access to this tool's plugin has ended"),
    ({"coreAccess": None}, "access to this tool's plugin has ended"),
])
def test_it_is_refused_where_it_does_not_say_it_is_safe(monkeypatch, tmp_path, capsys, settings, said):
    assert _run_partial(monkeypatch, tmp_path, "DemoCheck", **settings) == 1
    out = capsys.readouterr().out
    assert said in out and "[+][DemoCheck]" not in out


@pytest.mark.parametrize("settings", [{"STEALTH_MODE": True}, {"IP_MODE": True, "TARGET_IPS": [IP]}])
def test_a_tool_that_says_so_runs_there(monkeypatch, tmp_path, capsys, settings):
    assert _run_partial(monkeypatch, tmp_path, "DemoIpCheck", **settings) == 0
    assert "[+][DemoCheck] ran on" in capsys.readouterr().out


def test_the_contract_names_the_statuses_that_count_as_scanned():
    from core_hooks.recon import RAN_STATUSES
    from recon.partial_recon_modules import helpers
    assert RAN_STATUSES == (helpers.STATUS_OK, helpers.STATUS_NO_RESULTS, helpers.STATUS_DEGRADED)


def test_an_unknown_tool_still_ends_the_run(monkeypatch, tmp_path, capsys):
    assert _run_partial(monkeypatch, tmp_path, "NoSuchTool") == 1


def test_a_graph_client_that_can_not_be_imported_does_not_stop_the_scan(monkeypatch):
    """main.py warns about it and scans without the graph; the plugins' reader must not end that run."""
    monkeypatch.delitem(sys.modules, "recon.core_plugin_stages", raising=False)
    for name in [n for n in sys.modules if n.split(".")[0] == "graph_db"]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "graph_db", None)
    assert importlib.import_module("recon.core_plugin_stages").result


@pytest.mark.parametrize("sent", [{}, {"coreAccess": ["demo"], "coreFeatures": {"demo_feature": True}}])
def test_a_scan_takes_what_it_may_start_from_the_webapp(sent):
    from core_hooks.features import core_feature_available
    from recon.project_settings import fetch_project_settings
    answers = [mock.Mock(json=mock.Mock(return_value=body)) for body in (sent, {})]
    with mock.patch("requests.get", side_effect=answers):
        settings = fetch_project_settings("p1", "http://webapp.test")
    # Without a plugin the settings are those of a RedAmon that has none.
    assert {k: v for k, v in settings.items() if k.startswith("core")} == sent
    assert core_feature_available("demo_feature", payload=settings) is bool(sent)
