"""The pure parts of the agent-vulnerability lab driver (testing/guinea_pigs/proxy_brain_target/agent_vuln_lab.py).

The driver runs steps 1-7 of plan §14.1 against a live stack and prints a PASS / FAIL line per
check; these tests pin the judgement behind those lines, so a check that cannot fail (or cannot
pass, or fails while the product is right) is caught without a stack: the step parser, the fixed
lab address, the anchor and FOUND_AT reading, the proof rule decided from the sightings, the Q18
re-test, the credential template, the tiers, the report's exploit count and HTML (against the real
template's output), the checks that must not pass on nothing, and the mirrors of graph_db, agentic
and webapp constants the host cannot import.

Hermetic: no Docker, no network, no stack, and never the real .env. Run: ./redamon.sh test unit (root tests).
"""
from __future__ import annotations

import importlib.util
import re
import stat
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
LAB_DIR = REPO / "testing" / "guinea_pigs" / "proxy_brain_target"
REPORT_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "agent_vuln_lab_report.html"
sys.path.insert(0, str(LAB_DIR))

import agent_vuln_lab as lab  # noqa: E402

BASE = "http://10.9.8.7:5000"


def node(**kw):
    row = {
        "id": "agent-abc", "category": "sqli", "agent_parameter": "id", "agent_http_method": "GET",
        "host": "10.9.8.7", "port": 5000, "path": "/api/product",
        "agent_finding_type": "vulnerability_confirmed", "agent_confidence": 85, "agent_proven": False,
        "agent_anchor_state": "exact", "agent_anchor_label": "BaseURL", "agent_observations": 1,
        "parents": [{"labels": ["BaseURL"], "url": BASE}],
        "found_at": [{"path": "/api/product", "method": "GET"}],
        "evidences": [{"chain_id": "chat-a", "type": "vulnerability_confirmed", "confidence": 85, "step_success": True}],
        "confirms": 0,
    }
    row.update(kw)
    return row


def sighting(kind, confidence=90, ok=True, chain="chat-a"):
    return {"chain_id": chain, "type": kind, "confidence": confidence, "step_success": ok}


# --------------------------------------------------------------------------- steps


def test_a_range_covers_3c_only_with_the_collaborator_kept():
    assert lab.parse_steps("1-7") == ["1", "2", "3", "4", "5", "6", "7"]
    assert lab.parse_steps("1-7", collaborator=True) == ["1", "2", "3", "3c", "4", "5", "6", "7"]


def test_3c_without_the_collaborator_kept_is_refused():
    with pytest.raises(ValueError, match="keep-collaborator"):
        lab.parse_steps("3c")
    assert lab.parse_steps(" 5, 2 ,3C", collaborator=True) == ["2", "3c", "5"]


@pytest.mark.parametrize("spec", ["", "9", "7-1", "0-3", "2,x"])
def test_an_unknown_or_backwards_step_is_refused(spec):
    with pytest.raises(ValueError):
        lab.parse_steps(spec)


def test_every_step_has_a_plan_and_a_method():
    for step in lab.STEP_ORDER:
        assert lab.STEP_PLAN[step]["checks"], step
        assert callable(getattr(lab.Lab, f"step_{step}")), step


# --------------------------------------------------------------------------- the lab address


def test_the_first_free_high_host_is_picked():
    assert lab.pick_lab_address("172.25.0.0/16", ["172.25.0.98/16"]) == "172.25.0.99"
    assert lab.pick_lab_address("172.25.0.0/16", []) == "172.25.0.98"


def test_no_address_when_every_candidate_is_taken_or_outside_the_subnet():
    assert lab.pick_lab_address("10.0.0.0/28", []) is None
    taken = [f"172.25.0.{h}/16" for h in lab.FIXED_HOSTS]
    assert lab.pick_lab_address("172.25.0.0/16", taken) is None


# --------------------------------------------------------------------------- anchor, FOUND_AT


def test_one_exact_baseurl_parent_is_no_problem():
    assert lab.anchor_problem(node(), BASE) is None


@pytest.mark.parametrize("change, word", [
    ({"parents": []}, "0 HAS_VULNERABILITY"),
    ({"parents": [{"labels": ["BaseURL"], "url": BASE}, {"labels": ["IP"], "address": "10.9.8.7"}]}, "2 HAS_VULNERABILITY"),
    ({"parents": [{"labels": ["Domain"], "name": "x"}]}, "not a BaseURL"),
    ({"parents": [{"labels": ["BaseURL"], "url": "http://10.9.8.7:8080"}]}, "not"),
    ({"agent_anchor_state": "host_gone"}, "host_gone"),
])
def test_any_other_anchor_is_named(change, word):
    assert word in lab.anchor_problem(node(**change), BASE)


def test_found_at_is_skipped_when_recon_wrote_no_endpoint():
    status, _ = lab.found_at_check(node(found_at=[]), "/api/product", ["/ping"])
    assert status == lab.SKIP


def test_found_at_needs_exactly_the_endpoint_of_its_path():
    assert lab.found_at_check(node(), "/api/product", ["/api/product"])[0] == lab.PASS
    assert lab.found_at_check(node(found_at=[]), "/api/product", ["/api/product"])[0] == lab.FAIL
    two = [{"path": "/api/product"}, {"path": "/api/product/"}]
    assert lab.found_at_check(node(found_at=two), "/api/product", ["/api/product"])[0] == lab.FAIL


# --------------------------------------------------------------------------- proof (§5.4), from the sightings


def test_vulnerability_confirmed_alone_is_expected_unproven_not_a_failure():
    status, detail = lab.proof_check(node(category="cmdi"))
    assert status == lab.EXPECTED
    assert "vulnerability_confirmed" in detail


def test_an_outcome_at_the_floor_proves_it():
    proven = node(agent_proven=True, agent_finding_type="remote_code_execution",
                  evidences=[sighting("remote_code_execution", 70)])
    assert lab.proof_check(proven)[0] == lab.PASS


def test_an_outcome_from_a_step_that_succeeded_must_prove_it():
    unproven = node(agent_finding_type="exploit_success", agent_confidence=90,
                    evidences=[sighting("exploit_success", 90, ok=True)])
    assert lab.proof_check(unproven)[0] == lab.FAIL


def test_an_outcome_whose_step_failed_leaves_it_unproven_by_design():
    """The node stores exploit_success at 90 and stays unproven: its step did not succeed."""
    unproven = node(agent_finding_type="exploit_success", agent_confidence=90,
                    evidences=[sighting("exploit_success", 90, ok=False)])
    status, detail = lab.proof_check(unproven)
    assert status == lab.EXPECTED and "did not succeed" in detail


def test_a_weak_outcome_that_outranked_a_strong_claim_proves_nothing():
    """The node's type (the strongest sighting's) and confidence (any sighting's maximum) can come from
    two sightings: an exploit_success at 60 and a vulnerability_confirmed at 90."""
    row = node(agent_finding_type="exploit_success", agent_confidence=90,
               evidences=[sighting("vulnerability_confirmed", 90), sighting("exploit_success", 60)],
               agent_observations=2)
    assert lab.proof_check(row)[0] == lab.EXPECTED


def test_a_missing_confidence_is_the_writers_default():
    row = node(agent_proven=True, evidences=[sighting("credential_found", None)])
    assert lab.proof_check(row)[0] == lab.PASS
    assert lab.sighting_confidence("x") == lab.AGENT_CONFIDENCE_DEFAULT
    assert lab.sighting_confidence(150) == 100


def test_a_proof_from_a_deleted_chat_is_expected_and_none_at_all_fails():
    gone = node(agent_proven=True, agent_observations=3, evidences=[sighting("vulnerability_confirmed")])
    assert lab.proof_check(gone)[0] == lab.EXPECTED
    impossible = node(agent_proven=True, agent_observations=1, evidences=[sighting("vulnerability_confirmed")])
    assert lab.proof_check(impossible)[0] == lab.FAIL


# --------------------------------------------------------------------------- the Q18 re-test


def test_the_key_fields_compare_on_the_route_template():
    a = node(path="/orders/42")
    assert lab.key_differences(a, node(id="agent-other", path="/orders/43")) == {}
    assert lab.key_differences(a, node(id="agent-other", path="/orders/43", agent_http_method="post")) == {
        "method": ("GET", "POST")}


def test_other_key_fields_are_named():
    diffs = lab.key_differences(node(), node(agent_parameter="name", port="8080"))
    assert set(diffs) == {"port", "parameter"}
    assert lab.key_differences(node(), node(agent_parameter=" ID ", agent_http_method="get")) == {}


# --------------------------------------------------------------------------- the credential template


def test_an_exfiltration_finding_must_carry_the_template():
    templated = node(agent_finding_type="data_exfiltration", name="SQL injection on " + BASE,
                     description=lab.EXFILTRATION_DESCRIPTION, evidence="")
    assert lab.is_credential_bearing(templated)
    assert lab.templated_problem(templated) is None
    leaked = dict(templated, evidence="secret_note=...")
    assert lab.templated_problem(leaked) == "evidence is not empty"
    own_text = dict(templated, description="dumped the products table")
    assert "template" in lab.templated_problem(own_text)


def test_a_plain_sqli_is_not_credential_bearing():
    assert not lab.is_credential_bearing(node())
    assert lab.is_credential_bearing(node(category="default_credentials"))


def test_every_finding_a_chat_created_is_selected_whatever_its_weakness():
    rows = [node(), node(id="agent-cred", category="credential_exposure", agent_finding_type="credential_found"),
            node(id="agent-b", evidences=[sighting("exploit_success", chain="chat-b")])]
    assert [r["id"] for r in lab.created_by(rows, ["chat-a"])] == ["agent-abc", "agent-cred"]
    assert lab.created_by(rows, [None]) == []


# --------------------------------------------------------------------------- tiers (step 5)


def test_a_demonstrated_finding_must_be_t1_proven():
    assert lab.tier_check(node(agent_proven=True, triage_tier="T1", triage_tier_rule="proven"))[0] == lab.PASS
    assert lab.tier_check(node(agent_proven=True, triage_tier="T2", triage_tier_rule="x"))[0] == lab.FAIL


def test_an_undemonstrated_finding_must_be_t2():
    assert lab.tier_check(node(triage_tier="T2"))[0] == lab.PASS
    assert lab.tier_check(node(triage_tier="T1", triage_tier_rule="proven"))[0] == lab.FAIL


def test_a_current_review_that_holds_it_lower_is_expected():
    held = node(triage_tier="T3", triage_decided_by="review", review_current=True, triage_ai_verdict="doubtful")
    status, detail = lab.tier_check(held)
    assert status == lab.EXPECTED and "doubtful" in detail
    assert lab.tier_check(dict(held, review_current=False))[0] == lab.FAIL
    assert lab.tier_check(dict(held, triage_ai_verdict="real"))[0] == lab.FAIL
    assert lab.tier_check(dict(held, triage_decided_by="rules"))[0] == lab.FAIL


def test_a_persons_verdict_left_by_an_earlier_run_skips_the_tier_check():
    assert lab.tier_check(node(triage_tier="T1", triage_tier_rule="confirmed", triage_source="human"))[0] == lab.SKIP


# --------------------------------------------------------------------------- checks that must not pass on nothing


def test_zero_unanchored_says_nothing_without_an_agent_finding():
    assert lab.unanchored_check(0, [])[0] == lab.SKIP
    assert lab.unanchored_check(2, [{"id": "agent-1"}])[0] == lab.FAIL
    assert lab.unanchored_check(2, [])[0] == lab.PASS


def test_the_delta_checks_need_both_ids():
    assert lab.watched_ids({"sqli": "agent-1"}) is None
    assert lab.watched_ids({"sqli": "agent-1", "cmdi": ""}) is None
    assert lab.watched_ids({"sqli": "agent-1", "cmdi": "agent-2"}) == ["agent-1", "agent-2"]


def test_ids_present_finds_an_id_anywhere_in_a_payload():
    assert lab.ids_present({"nodes": [{"id": "agent-1"}]}, ["agent-1", "agent-2"]) == ["agent-1"]
    assert lab.ids_present("nothing here", ["agent-1"]) == []


# --------------------------------------------------------------------------- the report's exploit count


def target(**kw):
    t = {"rel": "EVIDENCES", "labels": ["Vulnerability"], "demonstrated": False, "stale": False,
         "triage_state": None, "triage_status": None, "triage_source": None}
    t.update(kw)
    return t


def test_a_success_held_by_a_demonstrated_finding_counts_once():
    successes = [{"targets": [target(demonstrated=True)]}, {"targets": [target(demonstrated=True)]}]
    assert lab.expected_exploit_count(0, 1, successes) == 1


def test_a_success_on_nothing_or_a_standing_finding_counts_itself():
    successes = [{"targets": []}, {"targets": [target(rel="CONFIRMS")]}]
    assert lab.expected_exploit_count(2, 0, successes) == 4


@pytest.mark.parametrize("dismissed", [
    target(labels=["Vulnerability", "Muted"]),
    target(stale=True),
    target(triage_state="fixed"),
    target(triage_status="likely_noise", triage_source="human"),
    target(triage_status="duplicate", triage_source="human"),
    target(labels=["ExploitGvm"]),
])
def test_a_success_on_a_dismissed_or_gvm_target_is_not_counted(dismissed):
    assert lab.held_or_dismissed(dismissed)
    assert lab.expected_exploit_count(0, 0, [{"targets": [dismissed]}]) == 0


def test_an_ai_flagged_target_still_counts():
    assert not lab.held_or_dismissed(target(triage_status="likely_noise", triage_source="review"))


def test_the_graph_counts_read_only_unmuted_report_countable_nodes():
    for query in (lab.GVM_EXPLOITS, lab.PROVEN_AGENT):
        assert "NONE(l IN labels(" in query and "stale_since IS NULL" in query
        assert "'likely_noise'" in query and "'duplicate'" in query and "'inactive'" in query


# --------------------------------------------------------------------------- the report HTML (the real template's)


@pytest.fixture(scope="module")
def html():
    return REPORT_FIXTURE.read_text(encoding="utf-8")


def test_the_agent_subsection_is_read_with_its_count(html):
    count, fragment = lab.agent_section(html)
    assert count == 2
    assert lab.html_rows_naming(fragment, "SQL injection on http://192.0.2.5:5000") == 1
    assert lab.html_rows_naming(fragment, "OS command injection in host <ping> & co") == 1
    assert lab.html_rows_naming(fragment, "SQL injection") == 0


def test_the_subsection_sits_in_section_5_of_the_body(html):
    assert lab.section5_contains(html)
    moved = html.replace('<h3 id="agent-verified">', "<h3>")
    moved = moved.replace('<h2 class="section-title">6. Attack Surface</h2>',
                          '<h2 class="section-title">6. Attack Surface</h2><h3 id="agent-verified">')
    assert not lab.section5_contains(moved)


def test_a_styled_confirmed_exploits_row_is_read(html):
    table = lab.confirmed_exploits(html)
    assert '<tr style="background:' in table
    assert lab.html_rows_naming(table, "OS command injection in host <ping> & co") == 1


def test_the_card_is_read(html):
    assert lab.card_value(html) == 0
    assert lab.card_value("<p>no card</p>") is None
    assert lab.agent_section("<p>no agent findings</p>") is None
    assert lab.confirmed_exploits("") is None


def test_the_template_still_emits_what_the_driver_parses():
    """The fixture is the template's output at one point in time; these are the fragments behind it."""
    source = (REPO / "webapp" / "src" / "lib" / "report" / "reportTemplate.ts").read_text(encoding="utf-8")
    for fragment in (
        '<h3 id="agent-verified">${AGENT_FINDING_SOURCE} (${items.length})</h3>',
        "<h3>Confirmed Exploits (${exploits.length + agentExploited.length})</h3>",
        '<tr style="background:${sevBg(f.severity)}">',
        '<div class="metric-value-sm">${m.exploitableCount}</div><div class="metric-label-sm">Confirmed Exploits</div>',
        '<h2 class="section-title">5. Other Vulnerability Details</h2>',
        '<h2 class="section-title">6. Attack Surface</h2>',
        # Section 7's table lists a demonstrated agent finding only with a CVE (step 6's expectation).
        "isAgentFinding(f) && f.agentProven === true && (f.cveIds?.length ?? 0) > 0",
    ):
        assert fragment in source, fragment
    assert "192.0.2." in REPORT_FIXTURE.read_text(), "the fixture keeps to a documentation address"


# --------------------------------------------------------------------------- plumbing


def test_the_chat_session_is_read_from_the_client_events():
    lines = ["not json", '{"kind": "query_sent"}', '{"kind": "start", "session": "wle2e-avlab-A-1"}']
    assert lab.first_event(lines, "start")["session"] == "wle2e-avlab-A-1"
    assert lab.first_event(lines, "end") is None


def test_credentials_are_read_by_name_and_the_first_one_wins(tmp_path):
    env = tmp_path / ".env"
    env.write_text('X=1\nUI_LOGIN_USERNAME="a@b.c"\nUI_LOGIN_PASSWORD=p=w\nUI_LOGIN_USERNAME=other\n')
    assert lab.credentials_from_env_file(env) == {"UI_EMAIL": "a@b.c", "UI_PASS": "p=w"}
    assert lab.credentials_from_env_file(tmp_path / "missing") == {}


def test_the_collaborators_file_is_private_from_its_creation(tmp_path):
    path = tmp_path / "gen" / "collaborator.json"
    lab.write_private(path, {"password": "x"})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    path.chmod(0o644)
    lab.write_private(path, {"password": "y"})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_nodes_are_selected_by_weakness_parameter_and_chat():
    rows = [node(), node(id="agent-2", agent_parameter="name"), node(id="agent-3", evidences=[])]
    assert [r["id"] for r in lab.nodes_for(rows, "sqli", "id", chain="chat-a")] == ["agent-abc"]
    assert len(lab.nodes_for(rows, "sqli")) == 3
    assert lab.nodes_for(rows, "cmdi") == []


def test_the_summary_counts_every_status():
    items = [lab.Check("1", "a", lab.PASS), lab.Check("2", "b", lab.FAIL), lab.Check("2", "c", lab.EXPECTED)]
    table = lab.summary_table(items)
    assert "PASS 1  FAIL 1  SKIP 0  EXPECTED 1" in table
    assert lab.summary_table([]) == "(no checks ran)"


def test_the_dry_run_contacts_nothing_and_says_what_is_left_behind(monkeypatch, capsys):
    def refuse(*a, **kw):
        raise AssertionError("the dry run started a process or opened a connection")
    monkeypatch.setattr(lab.subprocess, "run", refuse)
    monkeypatch.setattr(lab.urllib.request, "urlopen", refuse)
    monkeypatch.setattr(lab, "credentials_from_env_file", lambda _path: {})
    assert lab.main(["--dry-run", "--keep-collaborator"]) == 0
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "check  the Recon Delta shows neither" in out
    assert "UI_LOGIN_USERNAME MISSING" in out
    assert "left behind on purpose" in out and "DELETE /api/projects/<id>" in out


# --------------------------------------------------------------------------- mirrors


def test_the_proof_mirror_equals_graph_db():
    from graph_db import agent_vulnerability as av
    assert lab.PROOF_TYPES == av.PROOF_TYPES
    assert lab.PROOF_MIN_AGENT_CONFIDENCE == av.PROOF_MIN_AGENT_CONFIDENCE
    assert lab.AGENT_CONFIDENCE_DEFAULT == av.AGENT_CONFIDENCE_DEFAULT
    assert lab.sighting_confidence("88.9") == av.agent_confidence("88.9")


def test_the_route_template_is_the_one_the_id_hashes():
    from graph_db.endpoint_paths import route_template
    for path in ("/orders/42", "/api/v1/x/3f2a9c1b7e5d4f60a1b2c3d4e5f60718", "/"):
        assert lab.route_template(path) == route_template(path)


def test_the_template_mirror_equals_the_writer():
    path = REPO / "agentic" / "orchestrator_helpers" / "finding_redaction.py"
    sys.path.insert(0, str(REPO / "agentic"))
    # Loaded from its file: the orchestrator_helpers package imports the whole agent graph. A
    # dataclass with string annotations needs its module in sys.modules while it is built.
    spec = importlib.util.spec_from_file_location("avlab_finding_redaction", path)
    redaction = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = redaction
    spec.loader.exec_module(redaction)
    assert lab.CREDENTIAL_DESCRIPTION == redaction.CREDENTIAL_DESCRIPTION
    assert lab.EXFILTRATION_DESCRIPTION == redaction.EXFILTRATION_DESCRIPTION
    assert lab.CREDENTIAL_FINDING_TYPES == redaction.CREDENTIAL_FINDING_TYPES
    assert lab.CREDENTIAL_WEAKNESSES == redaction.CREDENTIAL_WEAKNESSES


def test_the_report_filters_mirror_the_webapp():
    reportable = (REPO / "webapp" / "src" / "lib" / "triage" / "reportable.ts").read_text(encoding="utf-8")
    states = re.search(r"RESOLVED_TRIAGE_STATES = \[([^\]]*)\]", reportable).group(1)
    assert tuple(re.findall(r"'([a-z_]+)'", states)) == lab.RESOLVED_TRIAGE_STATES
    mute = (REPO / "webapp" / "src" / "lib" / "graphMute.ts").read_text(encoding="utf-8")
    assert "`NONE(l IN labels(${variable}) WHERE l = '${MUTED_LABEL}') `" in mute
    assert "`AND ${variable}.stale_since IS NULL`" in mute


def test_the_review_verdicts_mirror_the_board():
    mixin = (REPO / "graph_db" / "mixins" / "recon" / "triage_mixin.py").read_text(encoding="utf-8")
    verdicts = re.search(r"_HAS_REVIEW = \"coalesce\(n\.triage_ai_verdict, ''\) IN \[([^\]]*)\]\"", mixin).group(1)
    assert set(lab.REVIEW_DOWNGRADES) == set(re.findall(r"'([a-z_]+)'", verdicts)) - {"real"}


def test_the_truth_file_grades_the_scenario_through_agent_keys():
    import yaml
    truth = yaml.safe_load((REPO / "testing" / "guinea_pigs" / "triage_truth.yaml").read_text())
    entries = {e.get("agent"): e.get("grade") for e in truth[lab.GUINEA_PIG]["findings"] if e.get("agent")}
    assert entries.get("sqli") == 3 and entries.get("cmdi") == 3


# --------------------------------------------------------------------------- the bridge, against a fake docker


class FakeDocker:
    """Answers the docker commands the driver runs; records them and what the state file held."""

    def __init__(self, state_file: Path, ip_forward: str = "0", curl: str = '{"app": "proxy_brain guinea pig"}',
                 disconnect_ok: bool = True, port_busy: bool = False, left: str = ""):
        self.state_file = state_file
        self.nets = {"redamon_pentest-net": "172.28.0.5", "redamon-network": "172.25.0.98"}
        self.ip_forward, self.curl, self.disconnect_ok, self.port_busy = ip_forward, curl, disconnect_ok, port_busy
        self.left = left
        self.calls: list[list[str]] = []
        self.recorded_before_connect: list[bool] = []
        self.instances = ["redamon-kali-k1-1|k1"]

    def __call__(self, *cmd, timeout=60):
        cmd = list(cmd)
        self.calls.append(cmd)
        out, code = "", 0
        if cmd[:3] == ["docker", "network", "connect"] and cmd[3:] == ["--help"]:
            out = "--gw-priority int"
        elif cmd[:3] == ["docker", "network", "connect"]:
            network = cmd[-2]
            state = lab.json.loads(self.state_file.read_text())
            self.recorded_before_connect.append(network in state["lab"]["connected"])
            self.nets[network] = "10.214.0.6"
        elif cmd[:3] == ["docker", "network", "disconnect"]:
            if self.disconnect_ok:
                self.nets.pop(cmd[3], None)
            else:
                code = 1
        elif cmd[:2] == ["docker", "inspect"] and "{{json .NetworkSettings.Networks}}" in cmd:
            out = lab.json.dumps({k: {"IPAddress": v} for k, v in self.nets.items()})
        elif cmd[:2] == ["docker", "inspect"]:
            out = "true"
        elif cmd[:2] == ["docker", "ps"]:
            assert "label=redamon.sandbox.view=own" in cmd
            out = "\n".join(self.instances)
        elif "ip_forward" in " ".join(cmd):
            out = self.ip_forward
        elif "echo addr" in " ".join(cmd):
            out = self.left
        elif "/net/tcp" in " ".join(cmd):
            out = "busy" if self.port_busy else "free"
        elif "curl" in cmd:
            out = self.curl
        return lab.subprocess.CompletedProcess(cmd, code, out.encode(), b"")

    def ran(self, *words) -> bool:
        return any(all(w in c for w in words) for c in self.calls)


@pytest.fixture
def fake_lab(tmp_path, monkeypatch):
    monkeypatch.setattr(lab, "GEN", tmp_path)
    monkeypatch.setattr(lab, "STATE_FILE", tmp_path / "state.json")
    monkeypatch.setattr(lab, "COLLAB_FILE", tmp_path / "collaborator.json")
    monkeypatch.setattr(lab, "HANDOFF_FILE", tmp_path / "handoff.json")
    monkeypatch.setattr(lab, "credentials_from_env_file", lambda _path: {})
    monkeypatch.setattr(lab.time, "sleep", lambda _s: None)

    def make(**fake_kw):
        driver = lab.Lab(lab.parse_args([]))
        driver.state.update({"project_id": "p1", "owner_id": "u1"})
        driver.state["lab"]["address"] = "172.25.0.98"
        driver.save()
        fake = FakeDocker(lab.STATE_FILE, **fake_kw)
        monkeypatch.setattr(lab, "run", fake)
        monkeypatch.setattr(lab.Lab, "agent_client",
                            lambda self, env, *a, **kw: lab.subprocess.CompletedProcess(a, 0, b"", b""))
        return driver, fake
    return make


def test_the_bridge_lasts_the_chat_and_is_recorded_before_it_exists(fake_lab):
    driver, fake = fake_lab()
    with driver.sandbox_bridge("2", "the owner", "u1", {}):
        assert "redamon-sbx-k1" in fake.nets
        assert fake.ran("ip", "addr", "add", "172.25.0.98/32", "dev", "lo")
        relay = [c for c in fake.calls if "-d" in c and "sh" in c][0]
        assert "socat TCP-LISTEN:5000,bind=172.25.0.98,fork,reuseaddr TCP:10.214.0.6:5000" in relay[-1]
    assert fake.recorded_before_connect == [True]
    assert "redamon-sbx-k1" not in fake.nets
    assert any(c[-1] == lab.relay_stop_command(lab.relay_record("redamon-kali-k1-1", "172.25.0.98", "10.214.0.6"))
               for c in fake.calls)
    assert fake.ran("ip", "addr", "del", "172.25.0.98/32", "dev", "lo")
    assert driver.state["lab"]["routes"] == [] and driver.state["lab"]["connected"] == []
    assert any(c.status == lab.PASS and "reaches the recon address" in c.name for c in driver.results.items)


def test_the_bridge_goes_even_when_the_chat_fails(fake_lab):
    driver, fake = fake_lab()
    with pytest.raises(RuntimeError):
        with driver.sandbox_bridge("2", "the owner", "u1", {}):
            raise RuntimeError("the chat broke")
    assert "redamon-sbx-k1" not in fake.nets and driver.state["lab"]["routes"] == []


def test_a_lab_that_forwards_packets_is_never_bridged(fake_lab):
    driver, fake = fake_lab(ip_forward="1")
    with pytest.raises(lab.Abort):
        with driver.sandbox_bridge("2", "the owner", "u1", {}):
            pytest.fail("the chat ran")
    assert not fake.ran("docker", "network", "connect", "redamon-sbx-k1")
    assert any(c.status == lab.FAIL and "does not forward" in c.name for c in driver.results.items)


def test_an_unreachable_lab_starts_no_chat_and_leaves_nothing(fake_lab):
    driver, fake = fake_lab(curl="<html>some other service</html>")
    with pytest.raises(lab.Abort):
        with driver.sandbox_bridge("2", "the owner", "u1", {}):
            pytest.fail("the chat ran")
    assert "redamon-sbx-k1" not in fake.nets and driver.state["lab"]["routes"] == []


def test_teardown_fails_loudly_when_a_removal_fails(fake_lab, capsys):
    driver, fake = fake_lab(disconnect_ok=False)
    driver.state["lab"]["connected"] = ["redamon-network"]
    driver.save()
    assert driver.teardown() == 1
    assert driver.state["lab"]["connected"] == ["redamon-network"], "a failed removal keeps its record"
    fake.disconnect_ok = True
    assert driver.teardown() == 0
    assert "redamon-network" not in fake.nets and driver.state["lab"]["connected"] == []


def test_a_signal_or_a_timeout_ends_the_run_through_the_cleanup(fake_lab, monkeypatch):
    driver, fake = fake_lab()
    driver.state["lab"]["routes"] = [lab.relay_record("redamon-kali-k1-1", "172.25.0.98", "10.214.0.6")]
    driver.save()

    def interrupted(self, checks_only):
        raise lab.Interrupted("signal SIGTERM")
    monkeypatch.setattr(lab.Lab, "step_1", interrupted)
    assert driver.go(["1"]) == 1
    assert driver.state["lab"]["routes"] == []
    assert any("signal SIGTERM" in c.name for c in driver.results.items)

    def slow(self, checks_only):
        raise lab.subprocess.TimeoutExpired(["docker", "exec"], 30)
    monkeypatch.setattr(lab.Lab, "step_1", slow)
    driver.results = lab.Results()
    assert driver.go(["1"]) == 1
    assert any("timed out after 30s" in c.name for c in driver.results.items)


# --------------------------------------------------------------------------- Q18 with the CVE, permissions, the lab's own account


def test_the_key_fields_include_the_lowest_cve():
    a = node(cve_ids=["CVE-2021-41773", "CVE-2019-0001"])
    assert lab.key_fields(a)["cve"] == "CVE-2019-0001"
    assert lab.key_differences(a, node(cve_ids=["cve-2019-0001"])) == {}
    assert lab.key_differences(a, node(cve_ids=[])) == {"cve": ("CVE-2019-0001", "")}


def test_the_lowest_cve_mirror_equals_graph_db():
    from graph_db import agent_vulnerability as av
    for values in (["CVE-2021-41773", "CVE-2019-10000", "CVE-2019-9999"], ["junk", "cve-2020-1234 "], [], None):
        assert lab.lowest_cve(values) == av.lowest_cve(values)


def test_the_missing_permissions_are_named():
    me = {"capabilities": ["users:create", "project:share"]}
    assert lab.missing_permissions(me, lab.COLLAB_PERMISSIONS) == ["users:read", "users:delete"]
    assert "users:read, users:delete" in lab.permission_refusal(me, lab.COLLAB_PERMISSIONS, "x")
    assert lab.permission_refusal({"capabilities": list(lab.COLLAB_PERMISSIONS)}, lab.COLLAB_PERMISSIONS, "x") is None
    assert lab.missing_permissions({"capabilities": None}, ["users:read"]) is None
    assert "could not resolve" in lab.permission_refusal({}, ["users:read"], "x")


def account(id_="u-lab", email=None, name=None, projects=0):
    return {"id": id_, "email": email or lab.COLLAB_EMAIL, "name": name or lab.COLLAB_NAME,
            "_count": {"projects": projects}}


def test_only_the_labs_own_recorded_account_may_be_deleted():
    assert lab.lab_account_decision([account()], lab.COLLAB_EMAIL, "u-lab") == ("delete", "u-lab")
    assert lab.lab_account_decision([account(email="AgentVuln-Collab@e2e.local")], lab.COLLAB_EMAIL, "u-lab")[0] == "delete"
    assert lab.lab_account_decision([], lab.COLLAB_EMAIL, "u-lab") == ("absent", "")


@pytest.mark.parametrize("users, recorded, word", [
    ([account(id_="u-someone")], None, "did not create"),
    ([account(id_="u-someone")], "u-lab", "did not create"),
    ([account(email="admin@example.test")], "u-lab", "now answers to"),
    ([account(name="Real Person")], "u-lab", "no longer named"),
    ([account(projects=2)], "u-lab", "owns 2 project"),
    ([{"id": "u-lab", "email": lab.COLLAB_EMAIL, "name": lab.COLLAB_NAME}], "u-lab", "unknown number"),
    ([account(), account(id_="u-someone")], "u-lab", "2 accounts"),
])
def test_any_other_account_is_refused_never_deleted(users, recorded, word):
    verdict, reason = lab.lab_account_decision(users, lab.COLLAB_EMAIL, recorded)
    assert verdict == "refuse" and word in reason


class FakeWeb:
    """The webapp routes the collaborator lifecycle calls, as an owner holding `capabilities`."""

    def __init__(self, users, capabilities=lab.COLLAB_PERMISSIONS, consent=False, delete_status=200):
        self.users = users
        self.me = {"id": "owner", "capabilities": list(capabilities), "sharing": {"enabled": True, "maxLevel": "write"}}
        self.user_id = "owner"
        self.consent, self.delete_status = consent, delete_status
        self.calls: list[tuple] = []

    def call(self, method, path, body=None, timeout=120):
        self.calls.append((method, path, body))
        if (method, path) == ("GET", "/api/users"):
            return 200, self.users
        if method == "DELETE" and path.startswith("/api/users/"):
            if self.delete_status == 200:
                self.users = [u for u in self.users if u["id"] != path.rsplit("/", 1)[1]]
            return self.delete_status, {}
        if (method, path) == ("POST", "/api/users"):
            self.users.append(account(id_="u-new"))
            return 201, {"id": "u-new"}
        if path.endswith("/access-policy"):
            if method == "POST":
                self.consent = body["ownerCredentialConsent"]
            return 200, {"ownerCredentialConsent": self.consent}
        if path.endswith("/collaborators") or "/collaborators/" in path:
            return (201 if method == "POST" else 200), {}
        raise AssertionError(f"unexpected call {method} {path}")

    def deleted(self):
        return [p for m, p, _ in self.calls if m == "DELETE" and p.startswith("/api/users/")]


@pytest.fixture
def collab_lab(fake_lab):
    def make(web, recorded=None):
        driver, _fake = fake_lab()
        driver._web = web
        driver.owner_env["UI_PASS"] = "owner-password-for-the-test"
        if recorded:
            lab.write_private(lab.COLLAB_FILE, recorded)
        return driver
    return make


def recorded(**kw):
    rec = {"id": "u-lab", "email": lab.COLLAB_EMAIL, "password": "p", "projectId": "p1",
           "consentGrantedByRun": True, "shareGrantedByRun": True, "createdBy": "agent_vuln_lab.py"}
    rec.update(kw)
    return rec


def test_removal_deletes_the_recorded_lab_account(collab_lab):
    web = FakeWeb([account()], consent=True)
    driver = collab_lab(web, recorded())
    assert driver.remove_collaborator() == []
    assert web.deleted() == ["/api/users/u-lab"]
    assert ("DELETE", "/api/projects/p1/collaborators/u-lab", None) in web.calls
    assert web.consent is False, "the consent the run granted is withdrawn"
    assert not lab.COLLAB_FILE.exists()


def test_removal_never_deletes_an_account_it_did_not_record(collab_lab):
    web = FakeWeb([account(id_="u-someone", name="Real Person", projects=3)])
    driver = collab_lab(web, recorded())
    problems = driver.remove_collaborator()
    assert web.deleted() == []
    assert problems and "did not create" in problems[0]
    assert lab.COLLAB_FILE.exists(), "the record stays for --teardown"


def test_a_refused_removal_names_the_permission(collab_lab):
    driver = collab_lab(FakeWeb([account()], delete_status=403), recorded())
    assert any("users:delete" in p for p in driver.remove_collaborator())
    driver = collab_lab(FakeWeb([account()], capabilities=["users:read", "project:share"]), recorded())
    assert driver.remove_collaborator() == ["removing the collaborator needs users:delete, which this account does not hold"]


def test_creation_refuses_an_unrecorded_account_at_the_labs_address(collab_lab):
    web = FakeWeb([account(id_="u-someone", name="Real Person")])
    driver = collab_lab(web)
    with pytest.raises(lab.Abort, match="did not create"):
        driver.ensure_collaborator()
    assert web.deleted() == [] and ("POST", "/api/users") not in [(m, p) for m, p, _ in web.calls]


def test_creation_names_every_missing_permission_before_any_call(collab_lab):
    web = FakeWeb([], capabilities=["users:create", "project:share"])
    driver = collab_lab(web)
    with pytest.raises(lab.Abort, match="users:read, users:delete"):
        driver.ensure_collaborator()
    assert web.calls == []


def test_a_rerun_removes_the_earlier_collaborator_first_and_starts_its_bookkeeping_fresh(collab_lab):
    web = FakeWeb([account()], consent=True)
    driver = collab_lab(web, recorded())
    collab = driver.ensure_collaborator()
    assert web.deleted() == ["/api/users/u-lab"]
    assert collab["id"] == "u-new" and collab["consentGrantedByRun"] is True
    on_disk = lab.json.loads(lab.COLLAB_FILE.read_text())
    assert on_disk["id"] == "u-new" and on_disk["shareGrantedByRun"] is True
    assert stat.S_IMODE(lab.COLLAB_FILE.stat().st_mode) == 0o600


def test_a_killed_runs_bridge_goes_before_the_first_step(fake_lab, monkeypatch):
    driver, fake = fake_lab()
    driver.state["lab"]["routes"] = [lab.relay_record("redamon-kali-k1-1", "172.25.0.98", "10.214.0.6")]
    driver.state["lab"]["connected"] = ["redamon-sbx-k1"]
    fake.nets["redamon-sbx-k1"] = "10.214.0.6"
    driver.save()
    seen = {}

    def step(self, checks_only):
        seen["routes"] = list(self.state["lab"]["routes"])
        seen["nets"] = dict(fake.nets)
    monkeypatch.setattr(lab.Lab, "step_1", step)
    driver.go(["1"])
    assert seen["routes"] == [] and "redamon-sbx-k1" not in seen["nets"]


def test_the_state_is_written_whole_or_not_at_all(tmp_path):
    path = tmp_path / "state.json"
    lab.write_atomic(path, '{"a": 1}')
    lab.write_atomic(path, '{"a": 2}')
    assert path.read_text() == '{"a": 2}'
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"], "no temp file is left behind"


def test_the_dry_run_prints_the_users_body_as_json():
    actions = " ".join(lab.STEP_PLAN["3c"]["actions"])
    assert "requirePasswordChange: false}" in actions and "}}" not in actions


def test_the_lab_container_is_created_with_forwarding_off():
    """The bridge refuses a lab that forwards, and an unprivileged container cannot turn it off at run
    time: the lab's compose file must pin it, or every chat step aborts before it starts."""
    import yaml
    compose = yaml.safe_load((LAB_DIR / "docker-compose.yml").read_text())
    sysctls = compose["services"][lab.LAB_CONTAINER]["sysctls"]
    assert "net.ipv4.ip_forward=0" in sysctls or (isinstance(sysctls, dict) and str(sysctls.get("net.ipv4.ip_forward")) == "0")


def test_a_busy_port_in_the_sandbox_starts_no_relay(fake_lab):
    driver, fake = fake_lab(port_busy=True)
    with pytest.raises(lab.Abort):
        with driver.sandbox_bridge("2", "the owner", "u1", {}):
            pytest.fail("the chat ran")
    assert not [c for c in fake.calls if "-d" in c], "no relay was started"
    assert "redamon-sbx-k1" not in fake.nets


def test_an_earlier_scripts_host_route_is_still_removed(fake_lab):
    driver, fake = fake_lab()
    driver.state["lab"]["routes"] = [{"container": "redamon-kali-k1-1", "dest": "172.25.0.98/32", "via": "10.214.0.6"}]
    driver.save()
    assert driver.undo_sandbox_bridge()
    assert fake.ran("ip", "route", "del", "172.25.0.98/32") and driver.state["lab"]["routes"] == []


def test_the_relay_commands():
    relay = lab.relay_record("c", "172.25.0.98", "10.214.0.6")
    assert lab.relay_command(relay) == ("echo $$ > /tmp/avlab-relay-172.25.0.98-5000.pid; exec socat "
                                        "TCP-LISTEN:5000,bind=172.25.0.98,fork,reuseaddr TCP:10.214.0.6:5000")
    stop = lab.relay_stop_command(relay)
    assert '"socat TCP-LISTEN:5000,bind=172.25.0.98,"*)' in stop and "$(cat" not in stop
    assert ":1388 " in lab.port_listening_probe(5000)


@pytest.mark.parametrize("name", ["AGENT_NODES", "RECON_SURFACE", "CHAIN_FINDINGS", "UNANCHORED", "EXPLOIT_ROWS",
                                  "GVM_EXPLOITS", "PROVEN_AGENT"])
def test_a_query_that_aggregates_in_its_return_orders_by_its_own_columns(name):
    """Neo4j refuses an ORDER BY that reaches past an aggregating RETURN (the live run hit it)."""
    query = getattr(lab, name)
    tail = query[query.rindex("RETURN"):]
    if not re.search(r"\b(collect|count|sum|min|max|avg)\(", tail):
        return
    order = re.search(r"ORDER BY (.+)", tail)
    if order:
        assert "." not in order.group(1), f"{name} orders by {order.group(1)!r}, past its aggregation"


def test_a_sandbox_instance_started_during_the_chat_gets_the_relay_too(fake_lab):
    """The live run's first chat on a new project started a new instance mid-chat: without the
    relay there the agent went to the lab's sandbox-network address, which no finding anchors on."""
    driver, fake = fake_lab()
    with driver.sandbox_bridge("2", "the owner", "u1", {}) as keep_up:
        fake.instances.append("redamon-kali-k1-2|k1")
        keep_up()
        keep_up()
        relays = [c for c in fake.calls if "-d" in c and "sh" in c]
        assert [c[c.index("-u") + 2] for c in relays] == ["redamon-kali-k1-1", "redamon-kali-k1-2"]
        assert {r["container"] for r in driver.state["lab"]["routes"]} == {"redamon-kali-k1-1", "redamon-kali-k1-2"}
    assert driver.state["lab"]["routes"] == [] and "redamon-sbx-k1" not in fake.nets


def test_the_watched_chat_calls_keep_up_until_it_ends_and_kills_it_past_the_timeout(fake_lab, monkeypatch):
    driver, _fake = fake_lab()

    class FakeProc:
        def __init__(self, ticks):
            self.ticks, self.returncode, self.killed = ticks, None, False

        def communicate(self, timeout=None):
            if self.ticks:
                self.ticks -= 1
                raise lab.subprocess.TimeoutExpired("x", timeout)
            self.returncode = 0
            return b"", b""

        def poll(self):
            return self.returncode

        def kill(self):
            self.killed = True

        def wait(self):
            return 0

    calls = []
    proc = FakeProc(ticks=3)
    monkeypatch.setattr(lab.subprocess, "Popen", lambda *a, **kw: proc)
    r = driver.agent_client_watched({}, lambda: calls.append(1), "run", every=0)
    assert r.returncode == 0 and len(calls) == 3

    stuck = FakeProc(ticks=10 ** 6)
    monkeypatch.setattr(lab.subprocess, "Popen", lambda *a, **kw: stuck)
    with pytest.raises(lab.subprocess.TimeoutExpired):
        driver.agent_client_watched({}, lambda: None, "run", timeout=0, every=0)
    assert stuck.killed


def test_the_collaborator_can_answer_confirmations_yet_never_reaches_graph_edit():
    """The live run's chat C stalled at its first dangerous-tool confirmation under W+A."""
    terms = lab.collaborator_share_terms("pw")
    assert terms["access"] == "write" and terms["useAgent"] is True and terms["exploit"] is True
    assert terms["stepUpPassword"] == "pw" and terms.get("manage") is not True
    permissions = (REPO / "webapp" / "src" / "lib" / "authz" / "permissions.ts").read_text(encoding="utf-8")
    assert "'agent:approve_dangerous': project('W+X'," in permissions
    assert re.search(r"'graph:edit': project\('M'", permissions), "graph:edit stays a manager's"


def test_the_share_asks_exploitation_with_the_owners_step_up(collab_lab):
    web = FakeWeb([])
    driver = collab_lab(web)
    driver.ensure_collaborator()
    share = [b for m, p, b in web.calls if m == "POST" and p.endswith("/collaborators")][0]
    assert share["exploit"] is True and share["stepUpPassword"] == "owner-password-for-the-test"


def test_a_snapshot_is_judged_only_when_the_route_answers_one():
    """The live run read the activated (current) version and got the live graph, which holds them."""
    watched = ["agent-1", "agent-2"]
    assert lab.snapshot_verdict(200, {"nodes": [{"id": "agent-1"}], "live": True}, watched)[0] == lab.SKIP
    assert lab.snapshot_verdict(200, {"nodes": [{"id": "n"}], "live": False}, watched)[0] == lab.PASS
    assert lab.snapshot_verdict(200, {"nodes": [{"id": "agent-2"}], "live": False}, watched) == (lab.FAIL, "ids found: ['agent-2']")
    assert lab.snapshot_verdict(404, {}, watched)[0] == lab.FAIL



# --------------------------------------------------------------------------- the relay's shell, run for real on a fake /proc


def _fake_proc(root: Path, processes: dict, tcp: str = "", tcp6: str = "") -> Path:
    for pid, argv in processes.items():
        (root / str(pid)).mkdir(parents=True)
        (root / str(pid) / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (root / "net").mkdir(parents=True, exist_ok=True)
    header = "  sl  local_address rem_address   st\n"
    (root / "net" / "tcp").write_text(header + tcp)
    if tcp6:
        (root / "net" / "tcp6").write_text(header + tcp6)
    return root


def _sh(script: str, proc: Path, stubs: str = "") -> str:
    import shutil
    if shutil.which("sh") is None or shutil.which("tr") is None:
        pytest.skip("needs sh and tr")
    return lab.subprocess.run(["sh", "-c", stubs + script], capture_output=True, text=True,
                              env={"AVLAB_PROC": str(proc), "PATH": "/usr/bin:/bin"}).stdout


RELAY = lab.relay_record("c", "10.9.8.7", "10.214.0.6")
OURS = ["socat", "TCP-LISTEN:5000,bind=10.9.8.7,fork,reuseaddr", "TCP:10.214.0.6:5000"]


def test_the_stop_kills_only_this_relays_socat_never_what_the_pidfile_names(tmp_path):
    proc = _fake_proc(tmp_path / "proc", {
        101: OURS,
        102: OURS,                                                            # a connection's child
        103: ["socat", "TCP-LISTEN:5000,bind=10.9.8.77,fork,reuseaddr", "TCP:x:5000"],   # another bind
        104: ["python3", "app.py"],                                           # what a stale pidfile names
    })
    out = _sh(lab.relay_stop_command(RELAY), proc, 'kill() { echo "KILL $1"; }; ')
    assert sorted(out.split("\n")) == ["", "KILL 101", "KILL 102"]


def test_the_relay_is_gone_only_when_address_socat_and_listener_are_all_gone(tmp_path):
    no_address = 'ip() { echo "1: lo    inet 127.0.0.1/8 scope host lo"; }; '
    with_address = 'ip() { echo "1: lo    inet 10.9.8.7/32 scope global lo"; }; '
    clean = _fake_proc(tmp_path / "clean", {104: ["python3", "app.py"]})
    assert _sh(lab.relay_left_probe(RELAY), clean, no_address).split() == []
    assert _sh(lab.relay_left_probe(RELAY), clean, with_address).split() == ["addr"]
    alive = _fake_proc(tmp_path / "alive", {101: OURS},
                       tcp="   0: 0709080A:1388 00000000:0000 0A 00000000:00000000\n")
    assert _sh(lab.relay_left_probe(RELAY), alive, no_address).split() == ["socat", "port"]


def test_the_port_check_sees_an_ipv6_dual_stack_listener(tmp_path):
    v6 = "   0: 00000000000000000000000000000000:1388 00000000000000000000000000000000:0000 0A 0\n"
    assert _sh(lab.port_listening_probe(5000), _fake_proc(tmp_path / "v6", {}, tcp6=v6), "").strip() == "busy"
    other = "   0: 00000000:1F40 00000000:0000 0A 0\n"
    assert _sh(lab.port_listening_probe(5000), _fake_proc(tmp_path / "v4", {}, tcp=other), "").strip() == "free"
    established = "   0: 0100007F:1388 0100007F:9C40 01 0\n"
    assert _sh(lab.port_listening_probe(5000), _fake_proc(tmp_path / "est", {}, tcp=established), "").strip() == "free"


def test_a_relay_with_something_left_is_not_counted_removed(fake_lab):
    driver, fake = fake_lab(left="socat")
    driver.state["lab"]["routes"] = [lab.relay_record("redamon-kali-k1-1", "172.25.0.98", "10.214.0.6")]
    driver.save()
    assert driver.undo_sandbox_bridge() is False
    assert len(driver.state["lab"]["routes"]) == 1, "the record stays for --teardown"


def test_a_new_instance_whose_relay_does_not_answer_is_reported(fake_lab):
    driver, fake = fake_lab()
    with driver.sandbox_bridge("2", "the owner", "u1", {}) as keep_up:
        fake.instances.append("redamon-kali-k1-2|k1")
        fake.curl = "<html>the sandbox's own service</html>"
        keep_up()
    assert any(c.status == lab.FAIL and "new instance" in c.name for c in driver.results.items)


def test_a_missing_endpoint_says_when_it_is_the_labs_json_index():
    assert "the lab's index lists its routes in a JSON body" in lab.endpoint_miss_detail({"/"})
    assert lab.endpoint_miss_detail({"/", "/x"}) == "endpoints recon wrote: ['/', '/x']"
