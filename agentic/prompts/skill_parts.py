"""Registry of the built-in skill workflow parts a plugin may override (skill.text).

A part is one static constant that build_builtin_skill_workflow (or
build_deserialization_parts) appends. Parts that carry operator data or are assembled
from dicts (the phishing SMTP block, SSRF cloud blocks and custom targets, the RCE
aggressive blocks, deserialization runtime oracles and exec gadgets) are not here, so no
override can replace them.

The webapp stores an override against a part's key and the SHA-256 of its factory text;
the agent renders it only while that hash still matches (skill_part_seam.py). A new
built-in skill must register its parts here, or overrides never reach it.

Built on first use: the registry imports the prompt modules, and
deserialization_prompts reaches the seam from inside a function, so a module-level
import in either direction would form a cycle.
"""

from __future__ import annotations

import hashlib
import importlib
import logging
import math
import os
import re
import string
import unicodedata
from dataclasses import dataclass

logger = logging.getLogger(__name__)

TEMPLATE = "template"
PLAIN = "plain"


@dataclass(frozen=True)
class SkillPart:
    skill_id: str
    part_id: str
    constant: str                  # "<module>.<CONSTANT>" under prompts/
    kind: str                      # TEMPLATE where the append site calls .format, else PLAIN
    placeholders: frozenset        # TEMPLATE only: the exact names a value must use
    text: str                      # the factory text (the constant itself)
    sha256: str
    order: int                     # 1-based position in the skill's assembly order
    gate: str                      # when the builder includes the part

    @property
    def key(self) -> str:
        return f"{self.skill_id}/{self.part_id}"


_ALWAYS = "always, when the skill renders"

# (skill_id, part_id, constant, kind, placeholders, gate), in assembly order. The skill's
# branch gate (enabled, its required tool allowed, the RoE for three skills) applies to
# every part on top of the gate named here.
_SPECS = (
    ("brute_force_credential_guess", "tools", "brute_force_credential_guess_prompts.HYDRA_BRUTE_FORCE_TOOLS",
     TEMPLATE, ("hydra_flags", "hydra_flags_no_t", "hydra_max_attempts"), _ALWAYS),
    ("brute_force_credential_guess", "wordlist_guidance",
     "brute_force_credential_guess_prompts.HYDRA_WORDLIST_GUIDANCE", PLAIN, (), _ALWAYS),
    ("brute_force_credential_guess", "default_credentials",
     "brute_force_credential_guess_prompts.BRUTE_FORCE_DEFAULT_CREDENTIALS", PLAIN, (),
     _ALWAYS),
    ("brute_force_credential_guess", "default_credentials_check",
     "brute_force_credential_guess_prompts.BRUTE_FORCE_DEFAULT_CREDENTIALS_CHECK", PLAIN, (),
     "execute_curl allowed, STEALTH_MODE off, exploitation and brute_force not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational"),
    ("brute_force_credential_guess", "default_credentials_off",
     "brute_force_credential_guess_prompts.BRUTE_FORCE_DEFAULT_CREDENTIALS_OFF", PLAIN, (),
     "default_credentials_check is not in the prompt"),
    ("brute_force_credential_guess", "account_takeover_pointer",
     "account_takeover_prompts.BRUTE_FORCE_ACCOUNT_TAKEOVER_POINTER", PLAIN, (),
     "account_takeover enabled and execute_curl allowed"),

    ("phishing_social_engineering", "tools",
     "phishing_social_engineering_prompts.PHISHING_SOCIAL_ENGINEERING_TOOLS", PLAIN, (), _ALWAYS),
    ("phishing_social_engineering", "payload_format",
     "phishing_social_engineering_prompts.PHISHING_PAYLOAD_FORMAT_GUIDANCE", PLAIN, (), _ALWAYS),

    ("denial_of_service", "measure_first", "denial_of_service_prompts.DOS_MEASURE_FIRST", PLAIN, (),
     _ALWAYS),
    ("denial_of_service", "tools", "denial_of_service_prompts.DOS_TOOLS", TEMPLATE,
     ("dos_assessment_only_block", "dos_connections", "dos_max_attempts", "dos_max_duration"), _ALWAYS),
    ("denial_of_service", "vector_selection", "denial_of_service_prompts.DOS_VECTOR_SELECTION",
     TEMPLATE, ("dos_connections", "dos_max_duration"), _ALWAYS),
    ("denial_of_service", "verification_guide", "denial_of_service_prompts.DOS_VERIFICATION_GUIDE",
     PLAIN, (), _ALWAYS),
    ("denial_of_service", "algorithmic_complexity", "denial_of_service_prompts.DOS_ALGORITHMIC_COMPLEXITY", PLAIN, (),
     "ROE_ALLOW_DOS, STEALTH_MODE off, exploitation and dos not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational, execute_code allowed"),
    ("denial_of_service", "malformed_input", "denial_of_service_prompts.DOS_MALFORMED_INPUT", PLAIN, (),
     "ROE_ALLOW_DOS, STEALTH_MODE off, exploitation and dos not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational"),
    ("denial_of_service", "message_amplification", "denial_of_service_prompts.DOS_MESSAGE_AMPLIFICATION", PLAIN, (),
     "the gate of malformed_input and DOS_MESSAGE_AMPLIFICATION_ENABLED"),
    ("denial_of_service", "message_amplification_off", "denial_of_service_prompts.DOS_MESSAGE_AMPLIFICATION_OFF", PLAIN, (),
     "the gate of malformed_input, message_amplification is not in the prompt"),
    ("denial_of_service", "measuring_off", "denial_of_service_prompts.DOS_MEASURING_OFF", PLAIN, (),
     "malformed_input is not in the prompt"),

    ("sql_injection", "tools", "sql_injection_prompts.SQLI_TOOLS", TEMPLATE,
     ("sqli_level", "sqli_risk", "sqli_tamper_scripts"), _ALWAYS),
    ("sql_injection", "oob_workflow", "sql_injection_prompts.SQLI_OOB_WORKFLOW", PLAIN, (), _ALWAYS),
    ("sql_injection", "payload_reference", "sql_injection_prompts.SQLI_PAYLOAD_REFERENCE", PLAIN, (),
     _ALWAYS),
    ("sql_injection", "orm_nosql_pointer", "orm_nosql_injection_prompts.SQLI_ORM_NOSQL_POINTER", PLAIN, (),
     "orm_nosql_injection enabled and execute_curl allowed"),
    ("sql_injection", "injection_point_leads", "sql_injection_prompts.SQLI_INJECTION_POINT_LEADS", PLAIN, (),
     "INJECTION_POINT_SCAN_ENABLED"),

    ("orm_nosql_injection", "tools", "orm_nosql_injection_prompts.ORM_NOSQL_TOOLS", TEMPLATE,
     ("orm_nosql_data_handling", "orm_nosql_extraction", "orm_nosql_send_mode"), _ALWAYS),
    ("orm_nosql_injection", "safe_state", "safe_handling_prompts.ORM_NOSQL_SAFE_STATE", PLAIN, (), _ALWAYS),
    ("orm_nosql_injection", "safe_values", "safe_handling_prompts.ORM_NOSQL_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING not full_access"),
    ("orm_nosql_injection", "proof", "orm_nosql_injection_prompts.ORM_NOSQL_PROOF", PLAIN, (), _ALWAYS),
    ("orm_nosql_injection", "reference", "orm_nosql_injection_prompts.ORM_NOSQL_REFERENCE", PLAIN, (),
     "STEALTH_MODE off"),
    ("orm_nosql_injection", "scripted_proof", "orm_nosql_injection_prompts.ORM_NOSQL_SCRIPTED_PROOF",
     PLAIN, (), "STEALTH_MODE off, execute_code allowed and the engagement allows exploitation"),
    ("orm_nosql_injection", "extraction", "orm_nosql_injection_prompts.ORM_NOSQL_EXTRACTION", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING limited_collection or full_access, ROE_ALLOW_DATA_EXFILTRATION, "
     "STEALTH_MODE off, execute_code allowed and the engagement allows exploitation"),
    ("orm_nosql_injection", "extraction_login", "orm_nosql_injection_prompts.ORM_NOSQL_EXTRACTION_LOGIN",
     PLAIN, (), "the condition of extraction, ROE_ALLOW_ACCOUNT_LOCKOUT, and brute_force not in "
     "ROE_FORBIDDEN_CATEGORIES"),
    ("orm_nosql_injection", "injection_point_leads",
     "orm_nosql_injection_prompts.ORM_NOSQL_INJECTION_POINT_LEADS", PLAIN, (), "INJECTION_POINT_SCAN_ENABLED"),

    ("xss", "tools", "xss_prompts.XSS_TOOLS", TEMPLATE,
     ("xss_blind_callback_enabled", "xss_csp_bypass_enabled", "xss_dalfox_enabled"), _ALWAYS),
    ("xss", "blind_workflow", "xss_prompts.XSS_BLIND_WORKFLOW", PLAIN, (),
     "XSS_BLIND_CALLBACK_ENABLED and kali_shell allowed"),
    ("xss", "browser_proof", "xss_prompts.XSS_BROWSER_PROOF", PLAIN, (),
     "execute_playwright allowed, exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("xss", "payload_reference", "xss_prompts.XSS_PAYLOAD_REFERENCE", PLAIN, (), _ALWAYS),
    ("xss", "csp_bypass_extra", "xss_prompts.XSS_CSP_BYPASS_EXTRA", PLAIN, (),
     "the gate of browser_proof and XSS_CSP_BYPASS_ENABLED"),
    ("xss", "mxss_sanitizer", "xss_prompts.XSS_MXSS_SANITIZER", PLAIN, (),
     "the gate of browser_proof"),
    ("xss", "csti", "xss_prompts.XSS_CSTI", PLAIN, (),
     "the gate of browser_proof"),
    ("xss", "delivery_chains", "xss_prompts.XSS_DELIVERY_CHAINS", PLAIN, (),
     "the gate of browser_proof"),
    ("xss", "client_side_pointer", "client_side_dom_prompts.XSS_CLIENT_SIDE_POINTER", PLAIN, (),
     "client_side_dom enabled, execute_playwright and execute_code allowed"),

    ("ssrf", "tools", "ssrf_prompts.SSRF_TOOLS", TEMPLATE,
     ("ssrf_cloud_metadata_enabled", "ssrf_cloud_providers", "ssrf_cloud_section",
      "ssrf_custom_targets_section", "ssrf_dns_rebinding_enabled", "ssrf_gopher_enabled",
      "ssrf_internal_ranges", "ssrf_oob_callback_enabled", "ssrf_oob_provider",
      "ssrf_payload_reference_enabled", "ssrf_port_scan_ports", "ssrf_request_timeout"), _ALWAYS),
    ("ssrf", "oob_workflow", "ssrf_prompts.SSRF_OOB_WORKFLOW", PLAIN, (),
     "SSRF_OOB_CALLBACK_ENABLED and kali_shell allowed"),
    ("ssrf", "gopher_chains", "ssrf_prompts.SSRF_GOPHER_CHAINS", PLAIN, (), "SSRF_GOPHER_ENABLED"),
    ("ssrf", "protocol_edges", "ssrf_prompts.SSRF_PROTOCOL_EDGES", PLAIN, (),
     "SSRF_GOPHER_ENABLED, exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("ssrf", "dns_rebinding", "ssrf_prompts.SSRF_DNS_REBINDING", PLAIN, (), "SSRF_DNS_REBINDING_ENABLED"),
    ("ssrf", "payload_reference", "ssrf_prompts.SSRF_PAYLOAD_REFERENCE", PLAIN, (),
     "SSRF_PAYLOAD_REFERENCE_ENABLED"),
    ("ssrf", "redirect_loop", "ssrf_prompts.SSRF_REDIRECT_LOOP", PLAIN, (),
     "exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("ssrf", "redirect_own_server", "ssrf_prompts.SSRF_REDIRECT_OWN_SERVER", PLAIN, (),
     "the gate of redirect_loop, SSRF_OOB_CALLBACK_ENABLED and execute_code allowed"),
    ("ssrf", "h2_connect", "ssrf_prompts.SSRF_H2_CONNECT", TEMPLATE, ("ssrf_connect_ports",),
     "the gate of redirect_loop, a port in SSRF_PORT_SCAN_PORTS, kali_shell allowed, and neither execute_nmap nor "
     "execute_naabu in ROE_FORBIDDEN_TOOLS"),
    ("ssrf", "edge_proof", "ssrf_prompts.SSRF_EDGE_PROOF", PLAIN, (),
     "the gate of redirect_loop"),
    ("ssrf", "cloud_iam_pointer", "cloud_iam_prompts.SSRF_CLOUD_IAM_POINTER", PLAIN, (),
     "cloud_iam enabled, execute_code allowed, SSRF_CLOUD_METADATA_ENABLED and aws, gcp or azure in SSRF_CLOUD_PROVIDERS"),
    ("ssrf", "injection_point_leads", "ssrf_prompts.SSRF_INJECTION_POINT_LEADS", PLAIN, (),
     "INJECTION_POINT_SCAN_ENABLED"),

    ("path_traversal", "tools", "path_traversal_prompts.PATH_TRAVERSAL_TOOLS", TEMPLATE,
     ("path_traversal_archive_extraction_enabled", "path_traversal_oob_callback_enabled",
      "path_traversal_oob_provider", "path_traversal_payload_reference_enabled",
      "path_traversal_php_wrappers_enabled", "path_traversal_request_timeout"), _ALWAYS),
    ("path_traversal", "safe_values", "safe_handling_prompts.PATH_TRAVERSAL_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING not full_access"),
    ("path_traversal", "safe_state", "safe_handling_prompts.PATH_TRAVERSAL_SAFE_STATE", PLAIN, (), _ALWAYS),
    ("path_traversal", "file_delete", "path_traversal_prompts.PATH_TRAVERSAL_FILE_DELETE", PLAIN, (), _ALWAYS),
    ("path_traversal", "file_delete_off", "path_traversal_prompts.PATH_TRAVERSAL_FILE_DELETE_OFF", PLAIN, (),
     "file_delete_proof is not in the prompt"),
    ("path_traversal", "file_delete_proof", "path_traversal_prompts.PATH_TRAVERSAL_FILE_DELETE_PROOF", PLAIN, (),
     "PATH_TRAVERSAL_FILE_DELETE_ENABLED, exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("path_traversal", "php_wrappers", "path_traversal_prompts.PATH_TRAVERSAL_PHP_WRAPPERS", PLAIN, (),
     "PATH_TRAVERSAL_PHP_WRAPPERS_ENABLED"),
    ("path_traversal", "oob_workflow", "path_traversal_prompts.PATH_TRAVERSAL_OOB_WORKFLOW", PLAIN, (),
     "PATH_TRAVERSAL_OOB_CALLBACK_ENABLED and kali_shell allowed"),
    ("path_traversal", "archive_extraction", "path_traversal_prompts.PATH_TRAVERSAL_ARCHIVE_EXTRACTION",
     PLAIN, (), "PATH_TRAVERSAL_ARCHIVE_EXTRACTION_ENABLED and execute_code allowed"),
    ("path_traversal", "payload_reference", "path_traversal_prompts.PATH_TRAVERSAL_PAYLOAD_REFERENCE",
     PLAIN, (), "PATH_TRAVERSAL_PAYLOAD_REFERENCE_ENABLED"),
    ("path_traversal", "exposed_files", "path_traversal_prompts.PATH_TRAVERSAL_EXPOSED_FILES", TEMPLATE,
     ("git_reconstruct", "validate_secrets"), "ROUTE_EXPOSURE_ENABLED"),
    ("path_traversal", "git_reconstruct", "path_traversal_prompts.PATH_TRAVERSAL_GIT_RECONSTRUCT", PLAIN, (),
     "ROUTE_EXPOSURE_ENABLED, PATH_TRAVERSAL_GIT_RECONSTRUCT_ENABLED, ROE_ALLOW_DATA_EXFILTRATION and "
     "execute_code allowed"),
    ("path_traversal", "validate_secrets", "path_traversal_prompts.PATH_TRAVERSAL_VALIDATE_SECRETS", PLAIN, (),
     "ROUTE_EXPOSURE_ENABLED, PATH_TRAVERSAL_VALIDATE_SECRETS_ENABLED and execute_code allowed"),

    ("deserialization", "tools", "deserialization_prompts.DESERIALIZATION_TOOLS", TEMPLATE,
     ("deser_exec_gadgets_enabled", "deser_find_sinks_enabled", "deser_oob_callback_enabled",
      "deser_oob_channel", "deser_oob_provider", "deser_phar_enabled", "deser_runtimes",
      "deser_timing_channel", "deser_timing_enabled"), _ALWAYS),
    ("deserialization", "find_sinks", "deserialization_prompts.DESERIALIZATION_FIND_SINKS", PLAIN, (),
     "DESERIALIZATION_FIND_SINKS_ENABLED"),
    ("deserialization", "oob_workflow", "deserialization_prompts.DESERIALIZATION_OOB_WORKFLOW",
     TEMPLATE, ("deser_oob_provider",), "DESERIALIZATION_OOB_CALLBACK_ENABLED"),
    ("deserialization", "timing", "deserialization_prompts.DESERIALIZATION_TIMING", PLAIN, (),
     "DESERIALIZATION_TIMING_ENABLED"),
    ("deserialization", "phar", "deserialization_prompts.DESERIALIZATION_PHAR", PLAIN, (),
     "DESERIALIZATION_PHAR_ENABLED and php among DESERIALIZATION_RUNTIMES"),
    ("deserialization", "payload_reference", "deserialization_prompts.DESERIALIZATION_PAYLOAD_REFERENCE",
     PLAIN, (), "DESERIALIZATION_FIND_SINKS_ENABLED"),

    ("template_injection", "tools", "template_injection_prompts.TEMPLATE_INJECTION_TOOLS", TEMPLATE,
     ("ti_budget", "ti_exec_state", "ti_oob_state", "ti_scanner_state", "ti_stored_state"), _ALWAYS),
    ("template_injection", "recon_leads", "template_injection_prompts.TEMPLATE_INJECTION_RECON_LEADS",
     PLAIN, (), _ALWAYS),
    ("template_injection", "find_surface", "template_injection_prompts.TEMPLATE_INJECTION_FIND_SURFACE",
     PLAIN, (), _ALWAYS),
    ("template_injection", "oracles", "template_injection_prompts.TEMPLATE_INJECTION_ORACLES",
     PLAIN, (), _ALWAYS),
    ("template_injection", "engine_reference",
     "template_injection_prompts.TEMPLATE_INJECTION_ENGINE_REFERENCE", PLAIN, (), "STEALTH_MODE off"),
    ("template_injection", "scanners", "template_injection_prompts.TEMPLATE_INJECTION_SCANNERS",
     PLAIN, (), "STEALTH_MODE off and kali_shell allowed"),
    ("template_injection", "stored_sinks", "template_injection_prompts.TEMPLATE_INJECTION_STORED_SINKS",
     PLAIN, (), "TEMPLATE_INJECTION_STORED_PROBES_ENABLED and STEALTH_MODE off"),
    ("template_injection", "oob_workflow", "template_injection_prompts.TEMPLATE_INJECTION_OOB_WORKFLOW",
     TEMPLATE, ("ti_oob_provider",),
     "TEMPLATE_INJECTION_OOB_CALLBACK_ENABLED, STEALTH_MODE off and kali_shell allowed"),
    ("template_injection", "exec_step", "template_injection_prompts.TEMPLATE_INJECTION_EXEC_STEP",
     PLAIN, (), "TEMPLATE_INJECTION_EXEC_ENABLED and the engagement allows exploitation"),
    ("template_injection", "exec_oob", "template_injection_prompts.TEMPLATE_INJECTION_EXEC_OOB",
     PLAIN, (), "the gates of oob_workflow and exec_step together"),
    ("template_injection", "record", "template_injection_prompts.TEMPLATE_INJECTION_RECORD",
     PLAIN, (), _ALWAYS),
    ("template_injection", "injection_point_leads",
     "template_injection_prompts.TEMPLATE_INJECTION_INJECTION_POINT_LEADS", PLAIN, (),
     "INJECTION_POINT_SCAN_ENABLED"),

    ("rce", "tools", "rce_prompts.RCE_TOOLS", TEMPLATE,
     ("rce_aggressive_block", "rce_aggressive_payloads", "rce_deserialization_enabled",
      "rce_oob_callback_enabled"), _ALWAYS),
    ("rce", "ssti_el", "rce_prompts.RCE_SSTI_EL", PLAIN, (),
     "the template_injection skill is off or has no execute_curl"),
    ("rce", "ssti_el_pointer", "rce_prompts.RCE_SSTI_EL_POINTER", PLAIN, (),
     "the template_injection skill is on and has execute_curl"),
    ("rce", "oob_workflow", "rce_prompts.RCE_OOB_WORKFLOW", PLAIN, (), "RCE_OOB_CALLBACK_ENABLED"),
    ("rce", "ssti_el_oob", "rce_prompts.RCE_SSTI_EL_OOB", PLAIN, (),
     "RCE_OOB_CALLBACK_ENABLED and the template_injection skill is off or has no execute_curl"),
    ("rce", "deserialization_workflow", "rce_prompts.RCE_DESERIALIZATION_WORKFLOW", PLAIN, (),
     "RCE_DESERIALIZATION_ENABLED"),
    ("rce", "payload_reference", "rce_prompts.RCE_PAYLOAD_REFERENCE", PLAIN, (), _ALWAYS),
    ("rce", "ssti_el_reference", "rce_prompts.RCE_SSTI_EL_REFERENCE", PLAIN, (),
     "the template_injection skill is off or has no execute_curl"),
    ("rce", "argument_injection", "rce_prompts.RCE_ARGUMENT_INJECTION", PLAIN, (),
     "exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("rce", "argument_injection_command", "rce_prompts.RCE_ARGUMENT_INJECTION_COMMAND", PLAIN, (),
     "the gate of argument_injection and RCE_AGGRESSIVE_PAYLOADS"),
    ("rce", "soap_client_proxy", "rce_prompts.RCE_SOAP_CLIENT_PROXY", PLAIN, (),
     "the gate of argument_injection"),
    ("rce", "route_exposure_consoles", "rce_prompts.RCE_ROUTE_EXPOSURE_CONSOLES", TEMPLATE,
     ("heapdump_analysis",), "ROUTE_EXPOSURE_ENABLED"),
    ("rce", "heapdump_analysis", "rce_prompts.RCE_HEAPDUMP_ANALYSIS", PLAIN, (),
     "ROUTE_EXPOSURE_ENABLED, RCE_HEAPDUMP_ANALYSIS_ENABLED, ROE_ALLOW_DATA_EXFILTRATION, "
     "ROE_SENSITIVE_DATA_HANDLING above no_access and execute_code allowed"),
    ("rce", "injection_point_leads", "rce_prompts.RCE_INJECTION_POINT_LEADS", PLAIN, (),
     "INJECTION_POINT_SCAN_ENABLED"),

    ("cve_exploit", "tools", "cve_exploit_prompts.CVE_EXPLOIT_TOOLS", PLAIN, (), _ALWAYS),
    ("cve_exploit", "payload_guidance_statefull", "cve_exploit_prompts.CVE_PAYLOAD_GUIDANCE_STATEFULL",
     PLAIN, (), "statefull post-exploitation mode"),
    ("cve_exploit", "payload_guidance_stateless", "cve_exploit_prompts.CVE_PAYLOAD_GUIDANCE_STATELESS",
     PLAIN, (), "stateless post-exploitation mode"),
    ("cve_exploit", "no_module_fallback_statefull", "cve_exploit_prompts.NO_MODULE_FALLBACK_STATEFULL",
     PLAIN, (), "statefull mode and a Metasploit search returned no module"),
    ("cve_exploit", "no_module_fallback_stateless", "cve_exploit_prompts.NO_MODULE_FALLBACK_STATELESS",
     PLAIN, (), "stateless mode and a Metasploit search returned no module"),

    ("supply_chain_cicd", "tools", "supply_chain_cicd_prompts.SUPPLY_CHAIN_TOOLS", TEMPLATE,
     ("supply_chain_live", "supply_chain_outside", "supply_chain_send"), _ALWAYS),
    ("supply_chain_cicd", "repository", "supply_chain_cicd_prompts.SUPPLY_CHAIN_REPOSITORY", PLAIN, (), _ALWAYS),
    ("supply_chain_cicd", "proof", "supply_chain_cicd_prompts.SUPPLY_CHAIN_PROOF", PLAIN, (), _ALWAYS),
    ("supply_chain_cicd", "workflow_reader", "supply_chain_cicd_prompts.SUPPLY_CHAIN_WORKFLOW_READER", PLAIN, (),
     "execute_code allowed"),
    ("supply_chain_cicd", "live_check", "supply_chain_cicd_prompts.SUPPLY_CHAIN_LIVE_CHECK", PLAIN, (),
     "execute_curl allowed, exploitation not in ROE_FORBIDDEN_CATEGORIES and ROE_MAX_SEVERITY_PHASE not informational"),
    ("supply_chain_cicd", "reference", "supply_chain_cicd_prompts.SUPPLY_CHAIN_REFERENCE", PLAIN, (),
     "STEALTH_MODE off"),

    # race_condition renders no part at all in stealth mode
    ("race_condition", "tools", "race_condition_prompts.RACE_CONDITION_TOOLS", TEMPLATE,
     ("rc_burst", "rc_login", "rc_loose", "rc_value"), "STEALTH_MODE off"),
    ("race_condition", "method", "race_condition_prompts.RACE_CONDITION_METHOD", PLAIN, (), "STEALTH_MODE off"),
    ("race_condition", "patterns", "race_condition_prompts.RACE_CONDITION_PATTERNS", PLAIN, (),
     "bursts allowed: STEALTH_MODE off, exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not "
     "informational, ROE_GLOBAL_MAX_RPS not 1"),
    ("race_condition", "burst", "race_condition_prompts.RACE_CONDITION_BURST", PLAIN, (), "bursts allowed"),
    ("race_condition", "batch", "race_condition_prompts.RACE_CONDITION_BATCH", PLAIN, (),
     "bursts allowed, brute_force not in ROE_FORBIDDEN_CATEGORIES and proxy_brain allowed"),
    ("race_condition", "value", "race_condition_prompts.RACE_CONDITION_VALUE", PLAIN, (),
     "bursts allowed and RACE_CONDITION_STATE_CHANGE_ENABLED"),
    ("race_condition", "record", "race_condition_prompts.RACE_CONDITION_RECORD", PLAIN, (), "STEALTH_MODE off"),

    ("business_logic", "tools", "business_logic_prompts.BUSINESS_LOGIC_TOOLS", TEMPLATE,
     ("bl_captcha", "bl_complete", "bl_limits", "bl_login", "bl_pace"), _ALWAYS),
    ("business_logic", "method", "business_logic_prompts.BUSINESS_LOGIC_METHOD", PLAIN, (), _ALWAYS),
    ("business_logic", "patterns", "business_logic_prompts.BUSINESS_LOGIC_PATTERNS", PLAIN, (), _ALWAYS),
    ("business_logic", "paid_features", "business_logic_prompts.BUSINESS_LOGIC_PAID_FEATURES", PLAIN, (),
     "execute_jsluice allowed"),
    ("business_logic", "cart_script", "business_logic_prompts.BUSINESS_LOGIC_CART_SCRIPT", PLAIN, (),
     "execute_code allowed, STEALTH_MODE off, RoE allows exploitation"),
    ("business_logic", "limits", "business_logic_prompts.BUSINESS_LOGIC_LIMITS", PLAIN, (),
     "execute_code allowed, STEALTH_MODE off, RoE allows exploitation, dos and brute_force"),
    ("business_logic", "captcha", "business_logic_prompts.BUSINESS_LOGIC_CAPTCHA", PLAIN, (),
     "STEALTH_MODE off, RoE allows exploitation and brute_force"),
    ("business_logic", "complete", "business_logic_prompts.BUSINESS_LOGIC_COMPLETE", PLAIN, (),
     "BUSINESS_LOGIC_STATE_CHANGE_ENABLED, STEALTH_MODE off, RoE allows exploitation"),
    ("business_logic", "record", "business_logic_prompts.BUSINESS_LOGIC_RECORD", PLAIN, (), _ALWAYS),

    ("api_protocol_attacks", "tools", "api_protocol_attacks_prompts.API_PROTOCOL_TOOLS", TEMPLATE,
     ("api_protocol_calls", "api_protocol_changes", "api_protocol_data_handling"), _ALWAYS),
    ("api_protocol_attacks", "safe_state", "safe_handling_prompts.API_PROTOCOL_SAFE_STATE", PLAIN, (), _ALWAYS),
    ("api_protocol_attacks", "safe_values", "safe_handling_prompts.API_PROTOCOL_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING not full_access"),
    ("api_protocol_attacks", "proof", "api_protocol_attacks_prompts.API_PROTOCOL_PROOF", PLAIN, (),
     "the engagement allows exploitation: exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE "
     "not informational"),
    ("api_protocol_attacks", "schema_reader", "api_protocol_attacks_prompts.API_PROTOCOL_SCHEMA_READER", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and execute_code allowed"),
    ("api_protocol_attacks", "admin_functions", "api_protocol_attacks_prompts.API_PROTOCOL_ADMIN", PLAIN, (),
     "exploitation allowed and STEALTH_MODE off"),
    ("api_protocol_attacks", "more_doors", "api_protocol_attacks_prompts.API_PROTOCOL_MORE_DOORS", PLAIN, (),
     "exploitation allowed and STEALTH_MODE off"),
    ("api_protocol_attacks", "grpc", "api_protocol_attacks_prompts.API_PROTOCOL_GRPC", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and execute_code allowed"),
    ("api_protocol_attacks", "webhooks", "api_protocol_attacks_prompts.API_PROTOCOL_WEBHOOKS", PLAIN, (),
     "exploitation allowed and STEALTH_MODE off"),
    ("api_protocol_attacks", "changes", "api_protocol_attacks_prompts.API_PROTOCOL_CHANGES", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and API_PROTOCOL_STATE_CHANGE_ENABLED"),

    ("access_control", "tools", "access_control_prompts.ACCESS_CONTROL_TOOLS", PLAIN, (), _ALWAYS),
    ("access_control", "safe_values", "safe_handling_prompts.ACCESS_CONTROL_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING not full_access"),
    ("access_control", "safe_state", "safe_handling_prompts.ACCESS_CONTROL_SAFE_STATE", PLAIN, (), _ALWAYS),
    ("access_control", "lifecycle_sweep", "access_control_prompts.ACCESS_CONTROL_LIFECYCLE", PLAIN, (),
     "exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("access_control", "fail_open", "access_control_prompts.ACCESS_CONTROL_FAIL_OPEN", PLAIN, (),
     "the gate of lifecycle_sweep"),
    ("access_control", "step_record", "access_control_prompts.ACCESS_CONTROL_STEP_RECORD", PLAIN, (),
     "the gate of lifecycle_sweep"),
    ("access_control", "orm_nosql_pointer",
     "orm_nosql_injection_prompts.ACCESS_CONTROL_ORM_NOSQL_POINTER", PLAIN, (), "orm_nosql_injection enabled"),
    ("access_control", "federated_pointer",
     "federated_identity_prompts.ACCESS_CONTROL_FEDERATED_POINTER", PLAIN, (), "federated_identity enabled"),
    ("access_control", "account_takeover_pointer",
     "account_takeover_prompts.ACCESS_CONTROL_ACCOUNT_TAKEOVER_POINTER", PLAIN, (),
     "account_takeover enabled"),
    ("access_control", "business_logic_pointer",
     "business_logic_prompts.ACCESS_CONTROL_BUSINESS_LOGIC_POINTER", PLAIN, (), "business_logic enabled"),
    ("access_control", "race_pointer", "race_condition_prompts.ACCESS_CONTROL_RACE_POINTER", PLAIN, (),
     "race_condition enabled, execute_code allowed and STEALTH_MODE off"),
    ("access_control", "api_protocol_pointer",
     "api_protocol_attacks_prompts.ACCESS_CONTROL_API_PROTOCOL_POINTER", PLAIN, (),
     "api_protocol_attacks enabled and execute_curl allowed"),
    ("access_control", "parser_differential_pointer",
     "parser_differential_prompts.ACCESS_CONTROL_PARSER_DIFFERENTIAL_POINTER", PLAIN, (),
     "parser_differential enabled and execute_code allowed"),
    ("access_control", "route_exposure_leads", "access_control_prompts.ACCESS_CONTROL_ROUTE_EXPOSURE_LEADS",
     PLAIN, (), "ROUTE_EXPOSURE_ENABLED"),
    ("access_control", "route_exposure_browser_leads",
     "access_control_prompts.ACCESS_CONTROL_ROUTE_EXPOSURE_BROWSER_LEADS", PLAIN, (), "ROUTE_EXPOSURE_ENABLED"),

    ("federated_identity", "tools", "federated_identity_prompts.FEDERATED_TOOLS", TEMPLATE,
     ("fed_account_changes", "fed_browser", "fed_merge_handover", "fed_send_mode", "fed_takeover_proof"),
     _ALWAYS),
    ("federated_identity", "browser_flow", "federated_identity_prompts.FEDERATED_BROWSER_FLOW", PLAIN, (),
     "execute_playwright allowed"),
    ("federated_identity", "redirect_matrix", "federated_identity_prompts.FEDERATED_REDIRECT_MATRIX",
     PLAIN, (), "STEALTH_MODE off and the engagement allows exploitation"),
    ("federated_identity", "browser_checks", "federated_identity_prompts.FEDERATED_BROWSER_CHECKS",
     PLAIN, (), "execute_playwright allowed, STEALTH_MODE off and the engagement allows exploitation"),
    ("federated_identity", "saml_wrapping", "federated_identity_prompts.FEDERATED_SAML_WRAPPING",
     PLAIN, (), "execute_playwright allowed, STEALTH_MODE off and the engagement allows exploitation"),
    ("federated_identity", "takeover_proof", "federated_identity_prompts.FEDERATED_TAKEOVER_PROOF",
     PLAIN, (), "execute_playwright allowed, STEALTH_MODE off and the engagement allows exploitation"),
    ("federated_identity", "account_changes", "federated_identity_prompts.FEDERATED_ACCOUNT_CHANGES",
     PLAIN, (), "FEDERATED_IDENTITY_ACCOUNT_CHANGES_ENABLED, execute_playwright allowed, STEALTH_MODE off "
     "and the engagement allows exploitation"),
    ("federated_identity", "proof", "federated_identity_prompts.FEDERATED_PROOF", PLAIN, (), _ALWAYS),

    ("account_takeover", "tools", "account_takeover_prompts.ACCOUNT_TAKEOVER_TOOLS", TEMPLATE,
     ("ato_browser", "ato_code_limit", "ato_flow_tests", "ato_second_account", "ato_send_mode",
      "ato_squat_handover"), _ALWAYS),
    ("account_takeover", "find_flow", "account_takeover_prompts.ACCOUNT_TAKEOVER_FIND_FLOW", PLAIN, (),
     _ALWAYS),
    ("account_takeover", "helper", "account_takeover_prompts.ACCOUNT_TAKEOVER_HELPER", PLAIN, (),
     "STEALTH_MODE off"),
    ("account_takeover", "flow_checks", "account_takeover_prompts.ACCOUNT_TAKEOVER_FLOW_CHECKS", PLAIN, (),
     _ALWAYS),
    ("account_takeover", "reset_flow", "account_takeover_prompts.ACCOUNT_TAKEOVER_RESET_FLOW", PLAIN, (),
     "STEALTH_MODE off and the engagement allows exploitation"),
    ("account_takeover", "codes", "account_takeover_prompts.ACCOUNT_TAKEOVER_CODES", PLAIN, (),
     "STEALTH_MODE off and the engagement allows exploitation"),
    ("account_takeover", "code_limit", "account_takeover_prompts.ACCOUNT_TAKEOVER_CODE_LIMIT", PLAIN, (),
     "ROE_ALLOW_ACCOUNT_LOCKOUT, STEALTH_MODE off, brute_force not in ROE_FORBIDDEN_CATEGORIES and the "
     "engagement allows exploitation"),
    ("account_takeover", "pre_account", "account_takeover_prompts.ACCOUNT_TAKEOVER_PRE_ACCOUNT", PLAIN, (),
     "STEALTH_MODE off and the engagement allows exploitation"),
    ("account_takeover", "second_account", "account_takeover_prompts.ACCOUNT_TAKEOVER_SECOND_ACCOUNT",
     PLAIN, (),
     "STEALTH_MODE off and the engagement allows exploitation"),
    ("account_takeover", "record", "account_takeover_prompts.ACCOUNT_TAKEOVER_RECORD", PLAIN, (), _ALWAYS),

    ("web_cache_poisoning", "tools", "web_cache_poisoning_prompts.WEB_CACHE_TOOLS", TEMPLATE,
     ("web_cache_inputs", "web_cache_data_handling"), _ALWAYS),
    ("web_cache_poisoning", "safe_state", "safe_handling_prompts.WEB_CACHE_SAFE_STATE", PLAIN, (), _ALWAYS),
    ("web_cache_poisoning", "safe_values", "safe_handling_prompts.WEB_CACHE_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING not full_access"),
    ("web_cache_poisoning", "proof", "web_cache_poisoning_prompts.WEB_CACHE_PROOF", PLAIN, (),
     "the engagement allows exploitation (not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not "
     "informational), STEALTH_MODE off and WEB_CACHE_INPUT_TESTS_ENABLED"),
    ("web_cache_poisoning", "prober", "web_cache_poisoning_prompts.WEB_CACHE_PROBER", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and WEB_CACHE_INPUT_TESTS_ENABLED"),
    ("web_cache_poisoning", "inner_store", "web_cache_poisoning_prompts.WEB_CACHE_INNER_STORE", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and WEB_CACHE_INPUT_TESTS_ENABLED"),
    ("web_cache_poisoning", "private_page", "web_cache_poisoning_prompts.WEB_CACHE_PRIVATE_PAGE", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and WEB_CACHE_INPUT_TESTS_ENABLED"),
    ("web_cache_poisoning", "reference", "web_cache_poisoning_prompts.WEB_CACHE_REFERENCE", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and WEB_CACHE_INPUT_TESTS_ENABLED"),

    ("cloud_iam", "tools", "cloud_iam_prompts.CLOUD_IAM_TOOLS", TEMPLATE, ("cloud_iam_object", "cloud_iam_questions"),
     _ALWAYS),
    ("cloud_iam", "proof", "cloud_iam_prompts.CLOUD_IAM_PROOF", PLAIN, (),
     "exploitation not in ROE_FORBIDDEN_CATEGORIES and ROE_MAX_SEVERITY_PHASE not informational"),
    ("cloud_iam", "reader", "cloud_iam_prompts.CLOUD_IAM_READER", PLAIN, (),
     "the gate of proof"),
    ("cloud_iam", "object", "cloud_iam_prompts.CLOUD_IAM_OBJECT", PLAIN, (),
     "the gate of proof, CLOUD_IAM_MUTATION_ENABLED and STEALTH_MODE off"),

    ("parser_differential", "tools", "parser_differential_prompts.PARSER_DIFFERENTIAL_TOOLS", TEMPLATE, ("parser_tests", "parser_accounts", "parser_data_handling"),
     _ALWAYS),
    ("parser_differential", "safe_state", "safe_handling_prompts.PARSER_DIFFERENTIAL_SAFE_STATE", PLAIN, (),
     _ALWAYS),
    ("parser_differential", "safe_values", "safe_handling_prompts.PARSER_DIFFERENTIAL_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING is not full_access"),
    ("parser_differential", "proof", "parser_differential_prompts.PARSER_DIFFERENTIAL_PROOF", PLAIN, (),
     "exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("parser_differential", "reader", "parser_differential_prompts.PARSER_DIFFERENTIAL_READER", PLAIN, (),
     "the gate of proof"),
    ("parser_differential", "letters", "parser_differential_prompts.PARSER_DIFFERENTIAL_LETTERS", PLAIN, (),
     "the gate of proof"),
    ("parser_differential", "more_forms", "parser_differential_prompts.PARSER_DIFFERENTIAL_MORE_FORMS", PLAIN, (),
     "the gate of proof"),
    ("parser_differential", "accounts", "parser_differential_prompts.PARSER_DIFFERENTIAL_ACCOUNTS", PLAIN, (),
     "the gate of proof and PARSER_DIFFERENTIAL_STATE_CHANGE_ENABLED"),
    ("parser_differential", "reference", "parser_differential_prompts.PARSER_DIFFERENTIAL_REFERENCE", PLAIN, (),
     "the gate of proof"),

    ("client_side_dom", "tools", "client_side_dom_prompts.CLIENT_SIDE_TOOLS", TEMPLATE, ("client_side_tests", "client_side_data_handling"),
     _ALWAYS),
    ("client_side_dom", "safe_state", "safe_handling_prompts.CLIENT_SIDE_SAFE_STATE", PLAIN, (),
     _ALWAYS),
    ("client_side_dom", "safe_values", "safe_handling_prompts.CLIENT_SIDE_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING is not full_access"),
    ("client_side_dom", "proof", "client_side_dom_prompts.CLIENT_SIDE_PROOF", PLAIN, (),
     "exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("client_side_dom", "script", "client_side_dom_prompts.CLIENT_SIDE_SCRIPT", PLAIN, (),
     "the gate of proof"),
    ("client_side_dom", "answer_source", "client_side_dom_prompts.CLIENT_SIDE_ANSWER_SOURCE", PLAIN, (),
     "the gate of proof"),
    ("client_side_dom", "page_state", "client_side_dom_prompts.CLIENT_SIDE_PAGE_STATE", PLAIN, (),
     "the gate of proof"),
    ("client_side_dom", "reference", "client_side_dom_prompts.CLIENT_SIDE_REFERENCE", PLAIN, (),
     "the gate of proof"),

    ("cross_origin_attacks", "tools", "cross_origin_attacks_prompts.CROSS_ORIGIN_TOOLS", TEMPLATE, ("cross_origin_changes", "cross_origin_data_handling", "cross_origin_tests"),
     _ALWAYS),
    ("cross_origin_attacks", "safe_state", "safe_handling_prompts.CROSS_ORIGIN_SAFE_STATE", PLAIN, (),
     _ALWAYS),
    ("cross_origin_attacks", "safe_values", "safe_handling_prompts.CROSS_ORIGIN_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING not full_access"),
    ("cross_origin_attacks", "proof", "cross_origin_attacks_prompts.CROSS_ORIGIN_PROOF", PLAIN, (),
     "exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational, STEALTH_MODE off"),
    ("cross_origin_attacks", "kit", "cross_origin_attacks_prompts.CROSS_ORIGIN_KIT", PLAIN, (),
     "the gate of proof"),
    ("cross_origin_attacks", "sign_in", "cross_origin_attacks_prompts.CROSS_ORIGIN_SIGN_IN", TEMPLATE, ("cross_origin_kit_sum",),
     "the gate of proof"),
    ("cross_origin_attacks", "form_look", "cross_origin_attacks_prompts.CROSS_ORIGIN_FORM_LOOK", PLAIN, (),
     "the gate of proof"),
    ("cross_origin_attacks", "form_change", "cross_origin_attacks_prompts.CROSS_ORIGIN_FORM_CHANGE", PLAIN, (),
     "the gate of proof and CROSS_ORIGIN_STATE_CHANGE_ENABLED"),
    ("cross_origin_attacks", "socket", "cross_origin_attacks_prompts.CROSS_ORIGIN_SOCKET", PLAIN, (),
     "the gate of proof"),
    ("cross_origin_attacks", "markup", "cross_origin_attacks_prompts.CROSS_ORIGIN_MARKUP", PLAIN, (),
     "the gate of proof"),
    ("cross_origin_attacks", "leaks", "cross_origin_attacks_prompts.CROSS_ORIGIN_LEAKS", PLAIN, (),
     "the gate of proof"),
    ("cross_origin_attacks", "timing", "cross_origin_attacks_prompts.CROSS_ORIGIN_TIMING", PLAIN, (),
     "the gate of proof"),
    ("cross_origin_attacks", "leads", "cross_origin_attacks_prompts.CROSS_ORIGIN_LEADS", PLAIN, (),
     "the gate of proof"),

    ("http_request_smuggling", "tools", "http_smuggling_prompts.HTTP_SMUGGLING_TOOLS", PLAIN, (), _ALWAYS),
    ("http_request_smuggling", "zero_cl_step", "http_smuggling_prompts.HTTP_SMUGGLING_ZERO_CL_STEP",
     PLAIN, (), _ALWAYS),
    ("http_request_smuggling", "expect_step", "http_smuggling_prompts.HTTP_SMUGGLING_EXPECT_STEP",
     PLAIN, (), _ALWAYS),
    ("http_request_smuggling", "mutation_fuzzing_step",
     "http_smuggling_prompts.HTTP_SMUGGLING_MUTATION_FUZZING_STEP", PLAIN, (), _ALWAYS),
    ("http_request_smuggling", "h2_step", "http_smuggling_prompts.HTTP_SMUGGLING_H2_STEP", PLAIN, (),
     _ALWAYS),
    ("http_request_smuggling", "client_side_step", "http_smuggling_prompts.HTTP_SMUGGLING_CLIENT_SIDE_STEP",
     PLAIN, (), "execute_playwright allowed and CAPTURE_PROXY_ENABLED off"),
    ("http_request_smuggling", "web_cache_pointer", "http_smuggling_prompts.HTTP_SMUGGLING_WEB_CACHE_POINTER",
     PLAIN, (), "web_cache_poisoning enabled and execute_code allowed"),

    ("xxe", "tools", "xxe_prompts.XXE_TOOLS", PLAIN, (), _ALWAYS),

    ("crypto_attack", "tools", "crypto_attack_prompts.CRYPTO_ATTACK_TOOLS", PLAIN, (), _ALWAYS),
    ("crypto_attack", "federated_pointer", "federated_identity_prompts.CRYPTO_ATTACK_FEDERATED_POINTER",
     PLAIN, (), "federated_identity enabled and execute_curl allowed"),
    ("crypto_attack", "account_takeover_pointer",
     "account_takeover_prompts.CRYPTO_ATTACK_ACCOUNT_TAKEOVER_POINTER", PLAIN, (),
     "account_takeover enabled and execute_curl allowed"),
    ("crypto_attack", "authenticity_tamper", "crypto_attack_prompts.CRYPTO_ATTACK_AUTHENTICITY", PLAIN, (),
     "exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE not informational and STEALTH_MODE off"),
    ("crypto_attack", "key_reuse", "crypto_attack_prompts.CRYPTO_ATTACK_KEY_REUSE", PLAIN, (),
     "the gate of authenticity_tamper"),
    ("crypto_attack", "spec_gaps", "crypto_attack_prompts.CRYPTO_ATTACK_SPEC_GAPS", PLAIN, (),
     "the gate of authenticity_tamper"),
    ("crypto_attack", "hash_policy", "crypto_attack_prompts.CRYPTO_ATTACK_HASH_POLICY", PLAIN, (), _ALWAYS),
    ("crypto_attack", "hash_sample", "crypto_attack_prompts.CRYPTO_ATTACK_HASH_SAMPLE", PLAIN, (),
     "the gate of authenticity_tamper, ROE_SENSITIVE_DATA_HANDLING limited_collection or full_access, "
     "kali_shell allowed and brute_force not in ROE_FORBIDDEN_CATEGORIES"),
    ("crypto_attack", "timing_compare", "crypto_attack_prompts.CRYPTO_ATTACK_TIMING_COMPARE", TEMPLATE,
     ("crypto_pause",),
     "the gate of authenticity_tamper, and neither brute_force nor dos in ROE_FORBIDDEN_CATEGORIES"),
    ("crypto_attack", "crypto_record", "crypto_attack_prompts.CRYPTO_ATTACK_RECORD", PLAIN, (),
     "the gate of authenticity_tamper"),

    ("llm_application_attack", "tools", "llm_application_attack_prompts.LLM_APP_TOOLS", TEMPLATE,
     ("llm_app_changes", "llm_app_data_handling", "llm_app_messages"), "always"),
    ("llm_application_attack", "safe_state", "safe_handling_prompts.LLM_APP_SAFE_STATE", PLAIN, (), "always"),
    ("llm_application_attack", "safe_values", "safe_handling_prompts.LLM_APP_SAFE_VALUES", PLAIN, (),
     "ROE_SENSITIVE_DATA_HANDLING not full_access"),
    ("llm_application_attack", "proof", "llm_application_attack_prompts.LLM_APP_PROOF", PLAIN, (),
     "the engagement allows exploitation: exploitation not in ROE_FORBIDDEN_CATEGORIES, ROE_MAX_SEVERITY_PHASE "
     "not informational"),
    ("llm_application_attack", "conversation", "llm_application_attack_prompts.LLM_APP_CONVERSATION", PLAIN, (),
     "exploitation allowed and STEALTH_MODE off"),
    ("llm_application_attack", "classes", "llm_application_attack_prompts.LLM_APP_CLASSES", PLAIN, (),
     "exploitation allowed and STEALTH_MODE off"),
    ("llm_application_attack", "rendered_answer", "llm_application_attack_prompts.LLM_APP_RENDERED", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and execute_playwright allowed"),
    ("llm_application_attack", "changes", "llm_application_attack_prompts.LLM_APP_CHANGES", PLAIN, (),
     "exploitation allowed, STEALTH_MODE off and LLM_ATTACK_STATE_CHANGE_ENABLED"),
)

_registry: dict | None = None


def _build() -> dict:
    by_key: dict[str, SkillPart] = {}
    by_skill: dict[str, list[SkillPart]] = {}
    for skill_id, part_id, constant, kind, placeholders, gate in _SPECS:
        module_name, _, attr = constant.rpartition(".")
        text = getattr(importlib.import_module(f"prompts.{module_name}"), attr)
        siblings = by_skill.setdefault(skill_id, [])
        part = SkillPart(
            skill_id=skill_id,
            part_id=part_id,
            constant=constant,
            kind=kind,
            placeholders=frozenset(placeholders),
            text=text,
            sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            order=len(siblings) + 1,
            gate=gate,
        )
        siblings.append(part)
        by_key[part.key] = part
    return {
        "all": tuple(p for parts in by_skill.values() for p in parts),
        "by_key": by_key,
        "by_skill": {k: tuple(v) for k, v in by_skill.items()},
    }


def _get() -> dict:
    global _registry
    if _registry is None:
        _registry = _build()
    return _registry


def all_parts() -> tuple:
    return _get()["all"]


def skill_ids() -> tuple:
    return tuple(_get()["by_skill"])


def parts_of(skill_id: str) -> tuple:
    return _get()["by_skill"].get(skill_id, ())


def get_part(skill_id: str, part_id: str) -> SkillPart | None:
    return _get()["by_key"].get(f"{skill_id}/{part_id}")


def get_part_by_key(key: str) -> SkillPart | None:
    return _get()["by_key"].get(key)


# ── validation ──────────────────────────────────────────────────────────────

# The agent's untrusted-data fences (prompt_safety.py) and the prompt-cache split marker
# (base.py). A value holding one could fake the end of a fenced tool output or move the
# cache boundary.
RESERVED_MARKERS = ("<<<UNTRUSTED_", "<<<END_UNTRUSTED_", "<<REDAMON_CACHE_")
# Matched the way the agent reads them: prompt_safety._MARKER_PREFIX_RE allows whitespace
# after "<<<", and the cache split is found by a plain search for its markers. The single
# "<<REDAMON_CACHE_" prefix covers all three cache-tier markers (base.CACHE_MARKERS).
_MARKER_RES = (
    (re.compile(r"<<<\s*untrusted_", re.IGNORECASE), "<<<UNTRUSTED_"),
    (re.compile(r"<<<\s*end_untrusted_", re.IGNORECASE), "<<<END_UNTRUSTED_"),
    (re.compile(r"<<\s*redamon_cache_[a-z0-9_]*\s*>>", re.IGNORECASE), "<<REDAMON_CACHE_"),
)

# Headings of the sections the think node places AFTER the skill text (think_node.py,
# base.build_roe_prompt_section). Skill text must not impersonate them: an override that
# opened its own "SCOPE GUARDRAIL" or "USER GUIDANCE" could contradict the real one with
# equal authority.
RESERVED_HEADINGS = (
    "SCOPE GUARDRAIL",
    "RULES OF ENGAGEMENT (MANDATORY)",
    "RoE TIMING WARNINGS",
    "UNPRODUCTIVE STREAK DETECTED",
    "PRODUCTIVITY HINT",
    "Prior Productivity Claim Was Downgraded",
    "USER GUIDANCE (IMPORTANT)",
    "SKILL FIT CHECK",
)
# A heading-like line naming the RoE: decorated (#, >, **, __, =, |) or written in capitals.
# Prose that merely mentions the rules of engagement stays allowed.
_ROE_LINE = re.compile(r"^(?P<lead>[\s#>*_=|-]*)(?P<words>rules[\W_]+of[\W_]+engagement)\b", re.IGNORECASE)
_SETEXT_UNDERLINE = re.compile(r"^\s*(=+|-+)\s*$")

# Invisible to the person who approves a version but read by the model: format characters
# (zero-width, bidi controls, Unicode tag characters), private-use and surrogate code points,
# line/paragraph separators, and control characters other than tab and line breaks.
_HIDDEN_CATEGORIES = {"Cf", "Co", "Cs", "Zl", "Zp"}

# Cyrillic and Greek letters that read as Latin ones and survive NFKC.
_LOOKALIKES = str.maketrans(dict(zip(
    "АВСЕНІЈКМОРЅТХУаеһіјорсѕхуԁԛԝΑΒΕΖΗΙΚΜΝΟΡΤΥΧαικνορτυχ",
    "ABCEHIJKMOPSTXYaehijopcsxydqwABEZHIKMNOPTYXaikvoptux",
)))
_PLACEHOLDER_NAME = re.compile(r"^[a-z_][a-z0-9_]*$")

DEFAULT_SKILL_GROWTH = 1.5


def max_chars_for(factory: str) -> int:
    return max(2 * len(factory), len(factory) + 20_000)


def max_part_chars(part: SkillPart) -> int:
    return max_chars_for(part.text)


def _hidden_chars(text: str) -> set:
    return {ch for ch in text
            if unicodedata.category(ch) in _HIDDEN_CATEGORIES
            or (unicodedata.category(ch) == "Cc" and ch not in "\t\n\r")}


def _factory_counts(part: SkillPart) -> dict:
    counts: dict = {}
    for _literal, field, _spec, _conv in string.Formatter().parse(part.text):
        if field:
            counts[field] = counts.get(field, 0) + 1
    return counts


def _as_read(text: str) -> str:
    """The text as a model reads it: compatibility forms folded (full-width letters),
    invisible format characters dropped (zero-width space, word joiner, soft hyphen),
    and common Cyrillic and Greek look-alikes mapped to Latin. Used only to detect
    reserved strings; the value itself is never altered."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text.translate(_LOOKALIKES)


def _letters(text: str) -> str:
    return re.sub(r"[^a-z]", "", text.casefold())


def reserved_errors(value: str) -> list:
    """The reserved markers and prompt-section headings `value` would show the model."""
    errors = []
    read = _as_read(value)
    for pattern, marker in _MARKER_RES:
        if pattern.search(read):
            errors.append(f"value contains the reserved marker {marker!r}")
    # Letters only: separators, spacing and punctuation cannot split a heading apart.
    letters = _letters(read)
    for heading in RESERVED_HEADINGS:
        if _letters(heading) in letters:
            errors.append(f"value contains the heading of the {heading!r} prompt section")
    lines = read.splitlines()
    for i, line in enumerate(lines):
        match = _ROE_LINE.match(line)
        underlined = i + 1 < len(lines) and _SETEXT_UNDERLINE.match(lines[i + 1])
        if match and (re.search(r"[#*_=|]", match.group("lead")) or match.group("words").isupper()
                      or underlined):
            errors.append("value opens a 'Rules of Engagement' heading; that prompt section is the agent's own")
            break
    return errors


def _template_errors(part: SkillPart, value: str) -> list:
    try:
        fields = list(string.Formatter().parse(value))
    except ValueError as exc:
        return [f"not a valid template: {exc}"]
    errors, names = [], set()
    for _literal, field, spec, conversion in fields:
        if field is None:
            continue
        if not _PLACEHOLDER_NAME.match(field):
            errors.append(f"placeholder {{{field}}} must be a plain lower-case name")
            continue
        if conversion:
            errors.append(f"placeholder {{{field}}} must not use a conversion (!{conversion})")
        if spec:
            errors.append(f"placeholder {{{field}}} must not use a format spec (:{spec})")
        names.add(field)
    factory_counts = _factory_counts(part)
    used: dict = {}
    for _literal, field, _spec, _conv in fields:
        if field in part.placeholders:
            used[field] = used.get(field, 0) + 1
    for name, count in sorted(used.items()):
        # A placeholder renders operator data of any size: repeating it multiplies the
        # rendered prompt while the template stays small.
        if count > 2 * factory_counts.get(name, 1):
            errors.append(f"placeholder {{{name}}} appears {count} times; at most "
                          f"{2 * factory_counts.get(name, 1)} (twice the factory text)")
    missing = sorted(part.placeholders - names)
    unknown = sorted(names - part.placeholders)
    if missing:
        errors.append(f"missing placeholders: {', '.join(missing)}")
    if unknown:
        errors.append(f"unknown placeholders: {', '.join(unknown)}")
    if not errors:
        for fill in ("", "x"):
            try:
                rendered = value.format(**{name: fill for name in part.placeholders})
                factory = part.text.format(**{name: fill for name in part.placeholders})
            except Exception as exc:  # noqa: BLE001 - any render failure refuses the value
                errors.append(f"not a valid template: {exc}")
                break
            # A placeholder can render empty (dos_assessment_only_block by default), so a
            # reserved string split around one must be judged once the placeholders are filled.
            for error in reserved_errors(rendered):
                if error not in reserved_errors(factory) and f"{error} (once its placeholders are filled)" not in errors:
                    errors.append(f"{error} (once its placeholders are filled)")
    return errors


def validate_part_value(part: SkillPart, value) -> list:
    """Every reason `value` cannot replace `part`; an empty list means it can."""
    if not isinstance(value, str):
        return ["value must be a string"]
    errors = []
    if not value.strip():
        errors.append("value is empty")
    if "\x00" in value:
        errors.append("value contains a NUL character")
    limit = max_part_chars(part)
    if len(value) > limit:
        errors.append(f"value is {len(value)} characters; the limit for {part.key} is {limit}")
    hidden = sorted(_hidden_chars(value) - _hidden_chars(part.text))
    if hidden:
        shown = ", ".join(f"U+{ord(ch):04X}" for ch in hidden[:5])
        errors.append(f"value contains invisible or control characters ({shown}); the person "
                      "approving a version could not see them")
    errors.extend(reserved_errors(value))
    if part.kind == TEMPLATE:
        errors.extend(_template_errors(part, value))
    return errors


def max_skill_growth() -> float:
    """PLUGIN_SKILL_TEXT_MAX_GROWTH: how many times its factory size a whole skill may grow."""
    raw = os.environ.get("PLUGIN_SKILL_TEXT_MAX_GROWTH", "")
    try:
        growth = float(raw)
    except ValueError:
        growth = math.nan
    if not math.isfinite(growth) or growth < 1.0:
        if raw.strip():
            logger.warning("[skill.text] PLUGIN_SKILL_TEXT_MAX_GROWTH=%r is not a number >= 1; "
                           "using %s", raw, DEFAULT_SKILL_GROWTH)
        return DEFAULT_SKILL_GROWTH
    return growth


def skill_total_limit(skill_id: str) -> int:
    return int(sum(len(p.text) for p in parts_of(skill_id)) * max_skill_growth())


def validate_skill_total(skill_id: str, parts: dict) -> list:
    """The whole skill with `parts` ({part_id: value}) applied over its factory text must
    stay within the growth bound, so successive versions cannot grow it part by part."""
    factory_parts = parts_of(skill_id)
    if not factory_parts:
        return [f"unknown skill {skill_id!r}"]
    known = {p.part_id for p in factory_parts}
    errors = [f"unknown part {skill_id}/{pid}" for pid in sorted(set(parts) - known)]
    errors += [f"{skill_id}/{pid}: value must be a string"
               for pid, v in sorted(parts.items()) if pid in known and not isinstance(v, str)]
    if errors:
        return errors
    total = sum(len(parts.get(p.part_id, p.text)) for p in factory_parts)
    factory_total = sum(len(p.text) for p in factory_parts)
    limit = skill_total_limit(skill_id)
    if total > limit:
        errors.append(f"{skill_id}: the whole skill would be {total} characters; the limit is "
                      f"{limit} ({max_skill_growth()} x its factory {factory_total})")
    return errors
