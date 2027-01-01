"""The registry of built-in skill workflow parts a plugin may override (skill.text).

The registry is the contract the plugin platform builds on: the webapp stores an
override against a part's id and the SHA-256 of its factory text, and the agent only
applies it while both still match. These tests pin that every entry is exactly the
constant the builder appends, with the right kind and placeholders.
"""

import hashlib
import importlib
import string

import pytest

from prompts import skill_parts

# Kind at the append site (01_current_state.md §1.7): "template" only where the builder
# calls .format on the constant. Cross-checked against the real call sites in
# test_skill_parts_seam.py::test_registry_matches_call_sites.
EXPECTED = [
    ("brute_force_credential_guess", "tools", "template"),
    ("brute_force_credential_guess", "wordlist_guidance", "plain"),
    ("brute_force_credential_guess", "default_credentials", "plain"),
    ("brute_force_credential_guess", "default_credentials_check", "plain"),
    ("brute_force_credential_guess", "default_credentials_off", "plain"),
    ("brute_force_credential_guess", "account_takeover_pointer", "plain"),
    ("phishing_social_engineering", "tools", "plain"),
    ("phishing_social_engineering", "payload_format", "plain"),
    ("denial_of_service", "measure_first", "plain"),
    ("denial_of_service", "tools", "template"),
    ("denial_of_service", "vector_selection", "template"),
    ("denial_of_service", "verification_guide", "plain"),
    ("denial_of_service", "algorithmic_complexity", "plain"),
    ("denial_of_service", "malformed_input", "plain"),
    ("denial_of_service", "message_amplification", "plain"),
    ("denial_of_service", "message_amplification_off", "plain"),
    ("denial_of_service", "measuring_off", "plain"),
    ("sql_injection", "tools", "template"),
    ("sql_injection", "oob_workflow", "plain"),
    ("sql_injection", "payload_reference", "plain"),
    ("sql_injection", "orm_nosql_pointer", "plain"),
    ("sql_injection", "injection_point_leads", "plain"),
    ("orm_nosql_injection", "tools", "template"),
    ("orm_nosql_injection", "safe_state", "plain"),
    ("orm_nosql_injection", "safe_values", "plain"),
    ("orm_nosql_injection", "proof", "plain"),
    ("orm_nosql_injection", "reference", "plain"),
    ("orm_nosql_injection", "scripted_proof", "plain"),
    ("orm_nosql_injection", "extraction", "plain"),
    ("orm_nosql_injection", "extraction_login", "plain"),
    ("orm_nosql_injection", "injection_point_leads", "plain"),
    ("xss", "tools", "template"),
    ("xss", "blind_workflow", "plain"),
    ("xss", "browser_proof", "plain"),
    ("xss", "payload_reference", "plain"),
    ("xss", "csp_bypass_extra", "plain"),
    ("xss", "mxss_sanitizer", "plain"),
    ("xss", "csti", "plain"),
    ("xss", "delivery_chains", "plain"),
    ("xss", "client_side_pointer", "plain"),
    ("ssrf", "tools", "template"),
    ("ssrf", "oob_workflow", "plain"),
    ("ssrf", "gopher_chains", "plain"),
    ("ssrf", "protocol_edges", "plain"),
    ("ssrf", "dns_rebinding", "plain"),
    ("ssrf", "payload_reference", "plain"),
    ("ssrf", "redirect_loop", "plain"),
    ("ssrf", "redirect_own_server", "plain"),
    ("ssrf", "h2_connect", "template"),
    ("ssrf", "edge_proof", "plain"),
    ("ssrf", "cloud_iam_pointer", "plain"),
    ("ssrf", "injection_point_leads", "plain"),
    ("path_traversal", "tools", "template"),
    ("path_traversal", "safe_values", "plain"),
    ("path_traversal", "safe_state", "plain"),
    ("path_traversal", "file_delete", "plain"),
    ("path_traversal", "file_delete_off", "plain"),
    ("path_traversal", "file_delete_proof", "plain"),
    ("path_traversal", "php_wrappers", "plain"),
    ("path_traversal", "oob_workflow", "plain"),
    ("path_traversal", "archive_extraction", "plain"),
    ("path_traversal", "payload_reference", "plain"),
    ("path_traversal", "exposed_files", "template"),
    ("path_traversal", "git_reconstruct", "plain"),
    ("path_traversal", "validate_secrets", "plain"),
    ("deserialization", "tools", "template"),
    ("deserialization", "find_sinks", "plain"),
    ("deserialization", "oob_workflow", "template"),
    ("deserialization", "timing", "plain"),
    ("deserialization", "phar", "plain"),
    ("deserialization", "payload_reference", "plain"),
    ("template_injection", "tools", "template"),
    ("template_injection", "recon_leads", "plain"),
    ("template_injection", "find_surface", "plain"),
    ("template_injection", "oracles", "plain"),
    ("template_injection", "engine_reference", "plain"),
    ("template_injection", "scanners", "plain"),
    ("template_injection", "stored_sinks", "plain"),
    ("template_injection", "oob_workflow", "template"),
    ("template_injection", "exec_step", "plain"),
    ("template_injection", "exec_oob", "plain"),
    ("template_injection", "record", "plain"),
    ("template_injection", "injection_point_leads", "plain"),
    ("rce", "tools", "template"),
    ("rce", "ssti_el", "plain"),
    ("rce", "ssti_el_pointer", "plain"),
    ("rce", "oob_workflow", "plain"),
    ("rce", "ssti_el_oob", "plain"),
    ("rce", "deserialization_workflow", "plain"),
    ("rce", "payload_reference", "plain"),
    ("rce", "ssti_el_reference", "plain"),
    ("rce", "argument_injection", "plain"),
    ("rce", "argument_injection_command", "plain"),
    ("rce", "soap_client_proxy", "plain"),
    ("rce", "route_exposure_consoles", "template"),
    ("rce", "heapdump_analysis", "plain"),
    ("rce", "injection_point_leads", "plain"),
    ("cve_exploit", "tools", "plain"),
    ("cve_exploit", "payload_guidance_statefull", "plain"),
    ("cve_exploit", "payload_guidance_stateless", "plain"),
    ("cve_exploit", "no_module_fallback_statefull", "plain"),
    ("cve_exploit", "no_module_fallback_stateless", "plain"),
    ("supply_chain_cicd", "tools", "template"),
    ("supply_chain_cicd", "repository", "plain"),
    ("supply_chain_cicd", "proof", "plain"),
    ("supply_chain_cicd", "workflow_reader", "plain"),
    ("supply_chain_cicd", "live_check", "plain"),
    ("supply_chain_cicd", "reference", "plain"),
    ("race_condition", "tools", "template"),
    ("race_condition", "method", "plain"),
    ("race_condition", "patterns", "plain"),
    ("race_condition", "burst", "plain"),
    ("race_condition", "batch", "plain"),
    ("race_condition", "value", "plain"),
    ("race_condition", "record", "plain"),
    ("business_logic", "tools", "template"),
    ("business_logic", "method", "plain"),
    ("business_logic", "patterns", "plain"),
    ("business_logic", "paid_features", "plain"),
    ("business_logic", "cart_script", "plain"),
    ("business_logic", "limits", "plain"),
    ("business_logic", "captcha", "plain"),
    ("business_logic", "complete", "plain"),
    ("business_logic", "record", "plain"),
    ("api_protocol_attacks", "tools", "template"),
    ("api_protocol_attacks", "safe_state", "plain"),
    ("api_protocol_attacks", "safe_values", "plain"),
    ("api_protocol_attacks", "proof", "plain"),
    ("api_protocol_attacks", "schema_reader", "plain"),
    ("api_protocol_attacks", "admin_functions", "plain"),
    ("api_protocol_attacks", "more_doors", "plain"),
    ("api_protocol_attacks", "grpc", "plain"),
    ("api_protocol_attacks", "webhooks", "plain"),
    ("api_protocol_attacks", "changes", "plain"),
    ("access_control", "tools", "plain"),
    ("access_control", "safe_values", "plain"),
    ("access_control", "safe_state", "plain"),
    ("access_control", "lifecycle_sweep", "plain"),
    ("access_control", "fail_open", "plain"),
    ("access_control", "step_record", "plain"),
    ("access_control", "orm_nosql_pointer", "plain"),
    ("access_control", "federated_pointer", "plain"),
    ("access_control", "account_takeover_pointer", "plain"),
    ("access_control", "business_logic_pointer", "plain"),
    ("access_control", "race_pointer", "plain"),
    ("access_control", "api_protocol_pointer", "plain"),
    ("access_control", "parser_differential_pointer", "plain"),
    ("access_control", "route_exposure_leads", "plain"),
    ("access_control", "route_exposure_browser_leads", "plain"),
    ("federated_identity", "tools", "template"),
    ("federated_identity", "browser_flow", "plain"),
    ("federated_identity", "redirect_matrix", "plain"),
    ("federated_identity", "browser_checks", "plain"),
    ("federated_identity", "saml_wrapping", "plain"),
    ("federated_identity", "takeover_proof", "plain"),
    ("federated_identity", "account_changes", "plain"),
    ("federated_identity", "proof", "plain"),
    ("account_takeover", "tools", "template"),
    ("account_takeover", "find_flow", "plain"),
    ("account_takeover", "helper", "plain"),
    ("account_takeover", "flow_checks", "plain"),
    ("account_takeover", "reset_flow", "plain"),
    ("account_takeover", "codes", "plain"),
    ("account_takeover", "code_limit", "plain"),
    ("account_takeover", "pre_account", "plain"),
    ("account_takeover", "second_account", "plain"),
    ("account_takeover", "record", "plain"),
    ("web_cache_poisoning", "tools", "template"),
    ("web_cache_poisoning", "safe_state", "plain"),
    ("web_cache_poisoning", "safe_values", "plain"),
    ("web_cache_poisoning", "proof", "plain"),
    ("web_cache_poisoning", "prober", "plain"),
    ("web_cache_poisoning", "inner_store", "plain"),
    ("web_cache_poisoning", "private_page", "plain"),
    ("web_cache_poisoning", "reference", "plain"),
    ("cloud_iam", "tools", "template"),
    ("cloud_iam", "proof", "plain"),
    ("cloud_iam", "reader", "plain"),
    ("cloud_iam", "object", "plain"),
    ("parser_differential", "tools", "template"),
    ("parser_differential", "safe_state", "plain"),
    ("parser_differential", "safe_values", "plain"),
    ("parser_differential", "proof", "plain"),
    ("parser_differential", "reader", "plain"),
    ("parser_differential", "letters", "plain"),
    ("parser_differential", "more_forms", "plain"),
    ("parser_differential", "accounts", "plain"),
    ("parser_differential", "reference", "plain"),
    ("client_side_dom", "tools", "template"),
    ("client_side_dom", "safe_state", "plain"),
    ("client_side_dom", "safe_values", "plain"),
    ("client_side_dom", "proof", "plain"),
    ("client_side_dom", "script", "plain"),
    ("client_side_dom", "answer_source", "plain"),
    ("client_side_dom", "page_state", "plain"),
    ("client_side_dom", "reference", "plain"),
    ("cross_origin_attacks", "tools", "template"),
    ("cross_origin_attacks", "safe_state", "plain"),
    ("cross_origin_attacks", "safe_values", "plain"),
    ("cross_origin_attacks", "proof", "plain"),
    ("cross_origin_attacks", "kit", "plain"),
    ("cross_origin_attacks", "sign_in", "template"),
    ("cross_origin_attacks", "form_look", "plain"),
    ("cross_origin_attacks", "form_change", "plain"),
    ("cross_origin_attacks", "socket", "plain"),
    ("cross_origin_attacks", "markup", "plain"),
    ("cross_origin_attacks", "leaks", "plain"),
    ("cross_origin_attacks", "timing", "plain"),
    ("cross_origin_attacks", "leads", "plain"),
    ("http_request_smuggling", "tools", "plain"),
    ("http_request_smuggling", "zero_cl_step", "plain"),
    ("http_request_smuggling", "expect_step", "plain"),
    ("http_request_smuggling", "mutation_fuzzing_step", "plain"),
    ("http_request_smuggling", "h2_step", "plain"),
    ("http_request_smuggling", "client_side_step", "plain"),
    ("http_request_smuggling", "web_cache_pointer", "plain"),
    ("xxe", "tools", "plain"),
    ("crypto_attack", "tools", "plain"),
    ("crypto_attack", "federated_pointer", "plain"),
    ("crypto_attack", "account_takeover_pointer", "plain"),
    ("crypto_attack", "authenticity_tamper", "plain"),
    ("crypto_attack", "key_reuse", "plain"),
    ("crypto_attack", "spec_gaps", "plain"),
    ("crypto_attack", "hash_policy", "plain"),
    ("crypto_attack", "hash_sample", "plain"),
    ("crypto_attack", "timing_compare", "template"),
    ("crypto_attack", "crypto_record", "plain"),
    ("llm_application_attack", "tools", "template"),
    ("llm_application_attack", "safe_state", "plain"),
    ("llm_application_attack", "safe_values", "plain"),
    ("llm_application_attack", "proof", "plain"),
    ("llm_application_attack", "conversation", "plain"),
    ("llm_application_attack", "classes", "plain"),
    ("llm_application_attack", "rendered_answer", "plain"),
    ("llm_application_attack", "changes", "plain"),
]

EXPECTED_PLACEHOLDERS = {
    "brute_force_credential_guess/tools": {"hydra_flags", "hydra_flags_no_t", "hydra_max_attempts"},
    "denial_of_service/tools": {"dos_assessment_only_block", "dos_connections",
                                "dos_max_attempts", "dos_max_duration"},
    "denial_of_service/vector_selection": {"dos_connections", "dos_max_duration"},
    "sql_injection/tools": {"sqli_level", "sqli_risk", "sqli_tamper_scripts"},
    "orm_nosql_injection/tools": {"orm_nosql_data_handling", "orm_nosql_extraction", "orm_nosql_send_mode"},
    "federated_identity/tools": {"fed_account_changes", "fed_browser", "fed_merge_handover",
                                 "fed_send_mode", "fed_takeover_proof"},
    "account_takeover/tools": {"ato_browser", "ato_code_limit", "ato_flow_tests", "ato_second_account",
                               "ato_send_mode", "ato_squat_handover"},
    "business_logic/tools": {"bl_captcha", "bl_complete", "bl_limits", "bl_login", "bl_pace"},
    "race_condition/tools": {"rc_burst", "rc_login", "rc_loose", "rc_value"},
    "supply_chain_cicd/tools": {"supply_chain_live", "supply_chain_outside", "supply_chain_send"},
    "llm_application_attack/tools": {"llm_app_changes", "llm_app_data_handling", "llm_app_messages"},
    "api_protocol_attacks/tools": {"api_protocol_calls", "api_protocol_changes", "api_protocol_data_handling"},
    "web_cache_poisoning/tools": {"web_cache_inputs", "web_cache_data_handling"},
    "crypto_attack/timing_compare": {"crypto_pause"},
    "cloud_iam/tools": {"cloud_iam_object", "cloud_iam_questions"},
    "parser_differential/tools": {"parser_tests", "parser_accounts", "parser_data_handling"},
    "client_side_dom/tools": {"client_side_tests", "client_side_data_handling"},
    "cross_origin_attacks/tools": {"cross_origin_changes", "cross_origin_data_handling", "cross_origin_tests"},
    "cross_origin_attacks/sign_in": {"cross_origin_kit_sum"},
    "xss/tools": {"xss_blind_callback_enabled", "xss_csp_bypass_enabled", "xss_dalfox_enabled"},
    "ssrf/h2_connect": {"ssrf_connect_ports"},
    "ssrf/tools": {"ssrf_cloud_metadata_enabled", "ssrf_cloud_providers", "ssrf_cloud_section",
                   "ssrf_custom_targets_section", "ssrf_dns_rebinding_enabled",
                   "ssrf_gopher_enabled", "ssrf_internal_ranges", "ssrf_oob_callback_enabled",
                   "ssrf_oob_provider", "ssrf_payload_reference_enabled",
                   "ssrf_port_scan_ports", "ssrf_request_timeout"},
    "path_traversal/tools": {"path_traversal_archive_extraction_enabled",
                             "path_traversal_oob_callback_enabled", "path_traversal_oob_provider",
                             "path_traversal_payload_reference_enabled",
                             "path_traversal_php_wrappers_enabled",
                             "path_traversal_request_timeout"},
    "deserialization/tools": {"deser_exec_gadgets_enabled", "deser_find_sinks_enabled",
                              "deser_oob_callback_enabled", "deser_oob_channel",
                              "deser_oob_provider", "deser_phar_enabled", "deser_runtimes",
                              "deser_timing_channel", "deser_timing_enabled"},
    "deserialization/oob_workflow": {"deser_oob_provider"},
    "template_injection/tools": {"ti_budget", "ti_exec_state", "ti_oob_state", "ti_scanner_state",
                                 "ti_stored_state"},
    "template_injection/oob_workflow": {"ti_oob_provider"},
    "rce/tools": {"rce_aggressive_block", "rce_aggressive_payloads",
                  "rce_deserialization_enabled", "rce_oob_callback_enabled"},
    "path_traversal/exposed_files": {"git_reconstruct", "validate_secrets"},
    "rce/route_exposure_consoles": {"heapdump_analysis"},
}


def _resolve(constant: str):
    module_name, _, attr = constant.rpartition(".")
    return getattr(importlib.import_module(f"prompts.{module_name}"), attr)


def test_parts_and_order_are_the_published_list():
    got = [(p.skill_id, p.part_id, p.kind) for p in skill_parts.all_parts()]
    assert got == EXPECTED
    assert len(got) == 235


def test_text_is_the_module_constant_itself():
    for part in skill_parts.all_parts():
        assert part.text is _resolve(part.constant), part.key


def test_sha256_is_the_digest_of_the_factory_text():
    for part in skill_parts.all_parts():
        assert part.sha256 == hashlib.sha256(part.text.encode("utf-8")).hexdigest(), part.key


def test_template_placeholders_equal_the_formatter_fields():
    for part in skill_parts.all_parts():
        if part.kind == "template":
            fields = {f for _, f, _, _ in string.Formatter().parse(part.text) if f is not None}
            assert part.placeholders == fields == EXPECTED_PLACEHOLDERS[part.key], part.key
        else:
            # Plain parts are appended verbatim; some do not even parse as format strings.
            assert part.placeholders == frozenset(), part.key
    templates = {p.key for p in skill_parts.all_parts() if p.kind == "template"}
    assert templates == set(EXPECTED_PLACEHOLDERS)


def test_every_known_attack_path_has_parts():
    from state import KNOWN_ATTACK_PATHS
    assert set(skill_parts.skill_ids()) == set(KNOWN_ATTACK_PATHS)
    for skill_id in KNOWN_ATTACK_PATHS:
        assert skill_parts.parts_of(skill_id), skill_id


def test_order_is_contiguous_per_skill_and_constants_unique():
    for skill_id in skill_parts.skill_ids():
        assert [p.order for p in skill_parts.parts_of(skill_id)] == list(
            range(1, len(skill_parts.parts_of(skill_id)) + 1))
    constants = [p.constant for p in skill_parts.all_parts()]
    assert len(constants) == len(set(constants))
    assert len({id(p.text) for p in skill_parts.all_parts()}) == len(constants)


def test_every_part_names_its_gate():
    for part in skill_parts.all_parts():
        assert part.gate.strip(), part.key


def test_lookup():
    part = skill_parts.get_part("ssrf", "oob_workflow")
    assert part is skill_parts.get_part_by_key("ssrf/oob_workflow")
    assert part.key == "ssrf/oob_workflow"
    assert skill_parts.get_part("ssrf", "nope") is None
    assert skill_parts.get_part("nope", "tools") is None
    assert skill_parts.get_part_by_key("ssrf") is None
    assert skill_parts.parts_of("nope") == ()


def test_registry_is_built_on_first_use(monkeypatch):
    monkeypatch.setattr(skill_parts, "_registry", None)
    assert skill_parts._registry is None
    skill_parts.all_parts()
    assert skill_parts._registry is not None


def test_prompt_modules_never_import_the_registry_at_module_level():
    """deserialization_prompts reaches the seam inside a function; a module-level import
    would form a cycle with the registry, which imports the prompt modules."""
    import pathlib
    import re
    prompts_dir = pathlib.Path(skill_parts.__file__).parent
    for path in prompts_dir.glob("*_prompts.py"):
        top_level = [line for line in path.read_text(encoding="utf-8").splitlines()
                     if re.match(r"^(from|import)\s", line)]
        assert not any("skill_part" in line for line in top_level), path.name


@pytest.mark.parametrize("skill_id", ["ssrf", "cve_exploit"])
def test_parts_of_is_ordered_and_immutable(skill_id):
    parts = skill_parts.parts_of(skill_id)
    assert isinstance(parts, tuple)
    with pytest.raises(Exception):
        parts[0].text = "changed"
