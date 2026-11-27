"""chain_findings normalisation: a confirmation is its ids.

The route exposure agent campaign (AG1, deepseek-v4-pro) re-recorded proven
leads as entries carrying finding_type, related_finding_ids and confidence but no
title or evidence, which the normaliser dropped as meaningless; the model kept
believing they were written. An entry that names the recon finding it proves is
kept; one that names nothing is still dropped.

The same campaign's real loss was elsewhere: analysing a single tool's output,
the model wrote a well-formed `chain_findings` beside `output_analysis` instead of
inside it, and the parser ignored the unknown top-level key. It is moved in.

Run: ./agentic/run_tests.sh tests/test_chain_findings_normalize.py
"""

import json

from orchestrator_helpers.parsing import try_parse_llm_decision


def _decision(chain_findings):
    return json.dumps({
        "thought": "t", "reasoning": "r", "action": "use_tool", "tool_name": "query_graph",
        "tool_args": {"question": "MATCH (n) RETURN n LIMIT 1"},
        "output_analysis": {"interpretation": "i", "chain_findings": chain_findings},
    })


def _findings(chain_findings):
    decision, error = try_parse_llm_decision(_decision(chain_findings))
    assert error is None, error
    return decision.output_analysis.chain_findings


def test_an_entry_with_ids_and_no_title_is_kept():
    [f] = _findings([{"finding_type": "vulnerability_confirmed",
                      "related_finding_ids": ["route_exposure_b37ac20e1becd5e443e974cf"], "confidence": 90}])
    assert f.related_finding_ids == ["route_exposure_b37ac20e1becd5e443e974cf"]
    assert f.title == "vulnerability_confirmed: route_exposure_b37ac20e1becd5e443e974cf"
    assert f.confidence == 90


def test_an_entry_naming_nothing_is_still_dropped():
    assert _findings([{"finding_type": "custom", "confidence": 60},
                      {"finding_type": "custom", "title": " ", "related_finding_ids": [" "]}]) == []


def test_one_id_as_a_bare_string_does_not_fail_the_decision():
    [f] = _findings([{"finding_type": "vulnerability_confirmed", "title": "t",
                      "related_finding_ids": "route_exposure_x", "confidence": 85}])
    assert f.related_finding_ids == ["route_exposure_x"]


def test_a_null_title_does_not_fail_the_decision():
    [f] = _findings([{"finding_type": "vulnerability_confirmed", "title": None, "evidence": "200/200 sha 1a2b",
                      "related_finding_ids": ["route_exposure_y"]}])
    assert f.related_finding_ids == ["route_exposure_y"]


def _parse(data):
    decision, error = try_parse_llm_decision(json.dumps({
        "thought": "t", "reasoning": "r", "action": "use_tool", "tool_name": "query_graph",
        "tool_args": {"question": "MATCH (n) RETURN n LIMIT 1"}, **data}))
    assert error is None, error
    return decision


PROOF = {"finding_type": "vulnerability_confirmed", "title": "t", "evidence": "200/200",
         "related_finding_ids": ["route_exposure_z"], "confidence": 90}


def test_top_level_chain_findings_move_into_output_analysis():
    decision = _parse({"output_analysis": {"interpretation": "i"}, "chain_findings": [PROOF]})
    [f] = decision.output_analysis.chain_findings
    assert f.related_finding_ids == ["route_exposure_z"]
    assert decision.output_analysis.interpretation == "i"


def test_top_level_chain_findings_join_the_nested_ones():
    nested = {**PROOF, "related_finding_ids": ["route_exposure_n"]}
    decision = _parse({"output_analysis": {"interpretation": "i", "chain_findings": [nested]},
                       "chain_findings": [PROOF]})
    ids = [f.related_finding_ids[0] for f in decision.output_analysis.chain_findings]
    assert ids == ["route_exposure_n", "route_exposure_z"]


def test_top_level_chain_findings_without_output_analysis_are_kept():
    decision = _parse({"chain_findings": [PROOF]})
    [f] = decision.output_analysis.chain_findings
    assert f.related_finding_ids == ["route_exposure_z"]


def test_an_empty_top_level_list_changes_nothing():
    assert _parse({"chain_findings": []}).output_analysis is None


# --- The tested location ------------------------------------------------------
# The chain writer keys the agent's own Vulnerability on these fields, so each
# is cleaned before validation: a value the schema rejects would fail the whole
# decision, and a token in a URL would reach a graph node. Placeholders only.

LOCATED = {"finding_type": "vulnerability_confirmed", "title": "SQLi in id", "evidence": "differential",
           "confidence": 90}


def _located(**fields):
    [f] = _findings([{**LOCATED, **fields}])
    return f


def test_the_new_fields_default_to_empty():
    f = _located()
    assert (f.weakness, f.url, f.http_method, f.parameter, f.port, f.cwe_ids) == ("", "", "", "", None, [])


def test_a_weakness_maps_onto_the_vocabulary_and_an_invented_one_is_empty():
    assert _located(weakness="SQL Injection").weakness == "sqli"
    assert _located(weakness="Path-Traversal").weakness == "path_traversal"
    assert _located(weakness="other").weakness == "other"
    assert _located(weakness="quantum tunnelling").weakness == ""
    assert _located(weakness=["sqli"]).weakness == ""


def test_the_url_loses_its_query_fragment_and_credentials():
    f = _located(url="HTTPS://User:Pass@App.Example.Test:8443/orders/42?id=7&token=s3cr3t#frag")
    assert f.url == "https://app.example.test:8443/orders/42"
    assert "s3cr3t" not in f.model_dump_json() and "Pass" not in f.model_dump_json()
    assert f.parameter == "", "two query names: which one was tested is a guess"


def test_a_single_query_name_becomes_the_parameter_its_value_never():
    f = _located(url="http://192.0.2.10/item?id=1")
    assert (f.url, f.parameter) == ("http://192.0.2.10/item", "id")
    assert _located(url="http://192.0.2.10/item?id=1", parameter="sort").parameter == "sort"


def test_a_url_that_is_not_http_with_a_host_is_empty():
    for bad in ("ftp://app.example.test/x", "app.example.test/x", "/api/x", "http://", "not a url", 42):
        assert _located(url=bad).url == "", bad


def test_the_method_is_uppercased_and_whitelisted():
    assert _located(http_method="post").http_method == "POST"
    assert _located(http_method="YOLO").http_method == ""
    assert _located(method="put").http_method == "PUT"


def test_the_parameter_is_a_name_never_a_value_and_capped():
    assert _located(parameter="id=1' OR 1=1").parameter == "id"
    assert _located(param="q").parameter == "q"
    assert len(_located(parameter="p" * 500).parameter) == 128


def test_the_port_is_one_to_65535_or_none():
    assert _located(port="443").port == 443
    for bad in ("443/tcp", 0, 70000, True, "x", None):
        assert _located(port=bad).port is None, bad


def test_cwe_ids_keep_well_formed_entries():
    assert _located(cwe_ids=["cwe-89", "CWE-79", "89", "CWE-89", None]).cwe_ids == ["CWE-89", "CWE-79"]
    assert _located(cwe_ids="CWE-22").cwe_ids == ["CWE-22"]
    assert _located(cwe_ids={"CWE-22": 1}).cwe_ids == []


def test_the_exploit_details_url_and_weakness_are_cleaned_too():
    decision = _parse({"output_analysis": {
        "interpretation": "i", "exploit_succeeded": True,
        "exploit_details": {"target_ip": "192.0.2.10", "url": "http://192.0.2.10/ping?host=x;id",
                            "weakness": "OS command injection", "evidence": "uid=0"}}})
    details = decision.output_analysis.exploit_details
    assert (details["url"], details["weakness"]) == ("http://192.0.2.10/ping", "cmdi")


def test_the_exploit_details_method_and_parameter_are_cleaned_like_a_finding_s():
    decision = _parse({"output_analysis": {
        "interpretation": "i", "exploit_succeeded": True,
        "exploit_details": {"target_ip": "192.0.2.10", "url": "http://192.0.2.10/item",
                            "http_method": "post", "parameter": "id=1' OR 1=1", "evidence": "rows"}}})
    details = decision.output_analysis.exploit_details
    assert (details["http_method"], details["parameter"]) == ("POST", "id")
    bad = _parse({"output_analysis": {"interpretation": "i", "exploit_details": {
        "url": "http://192.0.2.10/ping?host=x", "method": "BREW"}}}).output_analysis.exploit_details
    assert (bad["http_method"], bad["parameter"]) == ("", "host")
