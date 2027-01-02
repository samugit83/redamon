"""
RedAmon Agent Prompts Package

System prompts for the ReAct agent orchestrator.
Includes phase-aware reasoning, tool descriptions, and structured output formats.
"""

import logging
import math

import core_plugins

# Re-export from base
from .base import (
    TOOL_REGISTRY,
    MODE_DECISION_MATRIX,
    REACT_SYSTEM_PROMPT,
    PENDING_OUTPUT_ANALYSIS_SECTION,
    PENDING_PLAN_OUTPUTS_SECTION,
    RESPONSE_CLASS_TAXONOMY_BLOCK,
    PHASE_TRANSITION_MESSAGE,
    USER_QUESTION_MESSAGE,
    FINAL_REPORT_PROMPT,
    CONVERSATIONAL_RESPONSE_PROMPT,
    SUMMARY_RESPONSE_PROMPT,
    determine_response_tier,
    TEXT_TO_CYPHER_SYSTEM,
    # Dynamic prompt builders
    build_tool_availability_table,
    build_informational_tool_descriptions,
    build_compact_tool_list,
    FOCUSED_SKILLS,
    build_focus_rules,
    build_informational_guidance,
    build_attack_path_behavior,
    build_tool_args_section,
    build_tool_name_enum,
    build_phase_definitions,
    build_kali_install_prompt,
    DEEP_THINK_PROMPT,
    DEEP_THINK_SECTION,
    DEEP_THINK_SELF_REQUEST_INSTRUCTION,
)

# Re-export from classification
from .classification import ATTACK_PATH_CLASSIFICATION_PROMPT, build_classification_prompt

# Re-export from CVE exploit prompts
from .cve_exploit_prompts import (
    CVE_EXPLOIT_TOOLS,
    CVE_PAYLOAD_GUIDANCE_STATEFULL,
    CVE_PAYLOAD_GUIDANCE_STATELESS,
    NO_MODULE_FALLBACK_STATEFULL,
    NO_MODULE_FALLBACK_STATELESS,
)

# Re-export from CI/CD and supply chain prompts
from .supply_chain_cicd_prompts import (
    SUPPLY_CHAIN_TOOLS,
    SUPPLY_CHAIN_REPOSITORY,
    SUPPLY_CHAIN_PROOF,
    SUPPLY_CHAIN_WORKFLOW_READER,
    SUPPLY_CHAIN_LIVE_CHECK,
    SUPPLY_CHAIN_REFERENCE,
    build_supply_chain_cicd_parts,
)

# Re-export from Hydra brute force prompts
from .brute_force_credential_guess_prompts import (
    HYDRA_BRUTE_FORCE_TOOLS,
    HYDRA_WORDLIST_GUIDANCE,
    BRUTE_FORCE_DEFAULT_CREDENTIALS,
    BRUTE_FORCE_DEFAULT_CREDENTIALS_CHECK,
    BRUTE_FORCE_DEFAULT_CREDENTIALS_OFF,
)

# Re-export from phishing / social engineering prompts
from .phishing_social_engineering_prompts import (
    PHISHING_SOCIAL_ENGINEERING_TOOLS,
    PHISHING_PAYLOAD_FORMAT_GUIDANCE,
)

# Re-export from denial of service prompts
from .denial_of_service_prompts import (
    DOS_TOOLS,
    DOS_VECTOR_SELECTION,
    DOS_VERIFICATION_GUIDE,
    DOS_MEASURE_FIRST,
    DOS_ALGORITHMIC_COMPLEXITY,
    DOS_MALFORMED_INPUT,
    DOS_MESSAGE_AMPLIFICATION,
    DOS_MESSAGE_AMPLIFICATION_OFF,
    DOS_MEASURING_OFF,
)

# Re-export from SQL injection prompts
from .sql_injection_prompts import (
    SQLI_TOOLS,
    SQLI_OOB_WORKFLOW,
    SQLI_PAYLOAD_REFERENCE,
    SQLI_INJECTION_POINT_LEADS,
)

# Re-export from XSS prompts
from .xss_prompts import (
    XSS_TOOLS,
    XSS_BLIND_WORKFLOW,
    XSS_PAYLOAD_REFERENCE,
    XSS_BROWSER_PROOF,
    XSS_CSP_BYPASS_EXTRA,
    XSS_MXSS_SANITIZER,
    XSS_CSTI,
    XSS_DELIVERY_CHAINS,
)

# Re-export from SSRF prompts
from .ssrf_prompts import (
    SSRF_TOOLS,
    SSRF_OOB_WORKFLOW,
    SSRF_GOPHER_CHAINS,
    SSRF_DNS_REBINDING,
    SSRF_PAYLOAD_REFERENCE,
    SSRF_PROTOCOL_EDGES,
    SSRF_REDIRECT_LOOP,
    SSRF_REDIRECT_OWN_SERVER,
    SSRF_H2_CONNECT,
    SSRF_EDGE_PROOF,
    SSRF_INJECTION_POINT_LEADS,
    SSRF_CLOUD_PROVIDER_BLOCKS,
    SSRF_CLOUD_DISABLED_STUB,
)

# Re-export from RCE prompts
from .rce_prompts import (
    RCE_TOOLS,
    RCE_AGGRESSIVE_DISABLED,
    RCE_AGGRESSIVE_ENABLED,
    RCE_OOB_WORKFLOW,
    RCE_DESERIALIZATION_WORKFLOW,
    RCE_PAYLOAD_REFERENCE,
    RCE_SSTI_EL,
    RCE_SSTI_EL_POINTER,
    RCE_SSTI_EL_OOB,
    RCE_SSTI_EL_REFERENCE,
    RCE_ARGUMENT_INJECTION,
    RCE_ARGUMENT_INJECTION_COMMAND,
    RCE_SOAP_CLIENT_PROXY,
    RCE_ROUTE_EXPOSURE_CONSOLES,
    RCE_HEAPDUMP_ANALYSIS,
    RCE_INJECTION_POINT_LEADS,
)

# Re-export from Path Traversal / LFI / RFI prompts
from .deserialization_prompts import (
    DESERIALIZATION_TOOLS,
    DESERIALIZATION_OOB_WORKFLOW,
    DESERIALIZATION_PAYLOAD_REFERENCE,
    build_deserialization_parts,
)
from .federated_identity_prompts import (
    FEDERATED_TOOLS,
    FEDERATED_BROWSER_FLOW,
    FEDERATED_REDIRECT_MATRIX,
    FEDERATED_BROWSER_CHECKS,
    FEDERATED_SAML_WRAPPING,
    FEDERATED_TAKEOVER_PROOF,
    FEDERATED_ACCOUNT_CHANGES,
    FEDERATED_PROOF,
    ACCESS_CONTROL_FEDERATED_POINTER,
    CRYPTO_ATTACK_FEDERATED_POINTER,
    build_federated_identity_parts,
)
from .account_takeover_prompts import (
    ACCOUNT_TAKEOVER_TOOLS,
    ACCOUNT_TAKEOVER_FIND_FLOW,
    ACCOUNT_TAKEOVER_HELPER,
    ACCOUNT_TAKEOVER_FLOW_CHECKS,
    ACCOUNT_TAKEOVER_RESET_FLOW,
    ACCOUNT_TAKEOVER_CODES,
    ACCOUNT_TAKEOVER_CODE_LIMIT,
    ACCOUNT_TAKEOVER_PRE_ACCOUNT,
    ACCOUNT_TAKEOVER_SECOND_ACCOUNT,
    ACCOUNT_TAKEOVER_RECORD,
    ACCESS_CONTROL_ACCOUNT_TAKEOVER_POINTER,
    CRYPTO_ATTACK_ACCOUNT_TAKEOVER_POINTER,
    BRUTE_FORCE_ACCOUNT_TAKEOVER_POINTER,
    build_account_takeover_parts,
)
from .template_injection_prompts import (
    TEMPLATE_INJECTION_TOOLS,
    TEMPLATE_INJECTION_RECON_LEADS,
    TEMPLATE_INJECTION_FIND_SURFACE,
    TEMPLATE_INJECTION_ORACLES,
    TEMPLATE_INJECTION_ENGINE_REFERENCE,
    TEMPLATE_INJECTION_SCANNERS,
    TEMPLATE_INJECTION_STORED_SINKS,
    TEMPLATE_INJECTION_OOB_WORKFLOW,
    TEMPLATE_INJECTION_EXEC_STEP,
    TEMPLATE_INJECTION_EXEC_OOB,
    TEMPLATE_INJECTION_RECORD,
    TEMPLATE_INJECTION_INJECTION_POINT_LEADS,
    build_template_injection_parts,
)
from .orm_nosql_injection_prompts import (
    ORM_NOSQL_TOOLS,
    ORM_NOSQL_PROOF,
    ORM_NOSQL_REFERENCE,
    ORM_NOSQL_SCRIPTED_PROOF,
    ORM_NOSQL_EXTRACTION,
    ORM_NOSQL_EXTRACTION_LOGIN,
    ORM_NOSQL_INJECTION_POINT_LEADS,
    ACCESS_CONTROL_ORM_NOSQL_POINTER,
    SQLI_ORM_NOSQL_POINTER,
    build_orm_nosql_parts,
)
from .path_traversal_prompts import (
    PATH_TRAVERSAL_TOOLS,
    PATH_TRAVERSAL_FILE_DELETE,
    PATH_TRAVERSAL_FILE_DELETE_OFF,
    PATH_TRAVERSAL_FILE_DELETE_PROOF,
    PATH_TRAVERSAL_PHP_WRAPPERS,
    PATH_TRAVERSAL_OOB_WORKFLOW,
    PATH_TRAVERSAL_ARCHIVE_EXTRACTION,
    PATH_TRAVERSAL_PAYLOAD_REFERENCE,
    PATH_TRAVERSAL_EXPOSED_FILES,
    PATH_TRAVERSAL_GIT_RECONSTRUCT,
    PATH_TRAVERSAL_VALIDATE_SECRETS,
)

# Re-export from HTTP request smuggling prompts
from .http_smuggling_prompts import (
    HTTP_SMUGGLING_TOOLS,
    HTTP_SMUGGLING_ZERO_CL_STEP,
    HTTP_SMUGGLING_EXPECT_STEP,
    HTTP_SMUGGLING_MUTATION_FUZZING_STEP,
    HTTP_SMUGGLING_H2_STEP,
    HTTP_SMUGGLING_CLIENT_SIDE_STEP,
    HTTP_SMUGGLING_WEB_CACHE_POINTER,
)

# Re-export from web cache poisoning prompts
from .web_cache_poisoning_prompts import (
    WEB_CACHE_TOOLS,
    WEB_CACHE_PROOF,
    WEB_CACHE_PROBER,
    WEB_CACHE_INNER_STORE,
    WEB_CACHE_PRIVATE_PAGE,
    WEB_CACHE_REFERENCE,
    build_web_cache_parts,
)

# Re-export from Cloud IAM prompts
from .cloud_iam_prompts import (
    CLOUD_IAM_TOOLS,
    CLOUD_IAM_PROOF,
    CLOUD_IAM_READER,
    CLOUD_IAM_OBJECT,
    SSRF_CLOUD_IAM_POINTER,
    build_cloud_iam_parts,
)

# Re-export from Parser Differentials prompts
from .parser_differential_prompts import (
    PARSER_DIFFERENTIAL_TOOLS,
    PARSER_DIFFERENTIAL_PROOF,
    PARSER_DIFFERENTIAL_READER,
    PARSER_DIFFERENTIAL_LETTERS,
    PARSER_DIFFERENTIAL_MORE_FORMS,
    PARSER_DIFFERENTIAL_ACCOUNTS,
    PARSER_DIFFERENTIAL_REFERENCE,
    ACCESS_CONTROL_PARSER_DIFFERENTIAL_POINTER,
    build_parser_differential_parts,
)

# Re-export from Client-Side DOM Attacks prompts
from .client_side_dom_prompts import (
    CLIENT_SIDE_TOOLS,
    CLIENT_SIDE_PROOF,
    CLIENT_SIDE_SCRIPT,
    CLIENT_SIDE_ANSWER_SOURCE,
    CLIENT_SIDE_PAGE_STATE,
    CLIENT_SIDE_REFERENCE,
    XSS_CLIENT_SIDE_POINTER,
    build_client_side_parts,
)

# Re-export from Cross-Origin Attacks prompts
from .cross_origin_attacks_prompts import (
    CROSS_ORIGIN_TOOLS,
    CROSS_ORIGIN_PROOF,
    CROSS_ORIGIN_KIT,
    CROSS_ORIGIN_SIGN_IN,
    CROSS_ORIGIN_FORM_LOOK,
    CROSS_ORIGIN_FORM_CHANGE,
    CROSS_ORIGIN_SOCKET,
    CROSS_ORIGIN_MARKUP,
    CROSS_ORIGIN_LEAKS,
    CROSS_ORIGIN_TIMING,
    CROSS_ORIGIN_LEADS,
    build_cross_origin_parts,
)

# Re-export from XML External Entity (XXE) injection prompts
from .xxe_prompts import XXE_TOOLS
from .crypto_attack_prompts import (
    CRYPTO_ATTACK_TOOLS,
    CRYPTO_ATTACK_AUTHENTICITY,
    CRYPTO_ATTACK_KEY_REUSE,
    CRYPTO_ATTACK_SPEC_GAPS,
    CRYPTO_ATTACK_HASH_POLICY,
    CRYPTO_ATTACK_HASH_SAMPLE,
    CRYPTO_ATTACK_TIMING_COMPARE,
    CRYPTO_ATTACK_RECORD,
)
from .llm_application_attack_prompts import (
    LLM_APP_TOOLS,
    LLM_APP_PROOF,
    LLM_APP_CONVERSATION,
    LLM_APP_CLASSES,
    LLM_APP_RENDERED,
    LLM_APP_CHANGES,
    build_llm_application_parts,
)

# Re-export from unclassified attack path prompts
from .unclassified_prompts import UNCLASSIFIED_EXPLOIT_TOOLS

# Re-export from Broken Access Control / Authorization Bypass prompts
from .race_condition_prompts import (
    RACE_CONDITION_TOOLS,
    RACE_CONDITION_METHOD,
    RACE_CONDITION_PATTERNS,
    RACE_CONDITION_BURST,
    RACE_CONDITION_BATCH,
    RACE_CONDITION_VALUE,
    RACE_CONDITION_RECORD,
    ACCESS_CONTROL_RACE_POINTER,
    build_race_condition_parts,
)
from .business_logic_prompts import (
    BUSINESS_LOGIC_TOOLS,
    BUSINESS_LOGIC_METHOD,
    BUSINESS_LOGIC_PATTERNS,
    BUSINESS_LOGIC_PAID_FEATURES,
    BUSINESS_LOGIC_CART_SCRIPT,
    BUSINESS_LOGIC_LIMITS,
    BUSINESS_LOGIC_CAPTCHA,
    BUSINESS_LOGIC_COMPLETE,
    BUSINESS_LOGIC_RECORD,
    ACCESS_CONTROL_BUSINESS_LOGIC_POINTER,
    build_business_logic_parts,
)
from .api_protocol_attacks_prompts import (
    API_PROTOCOL_TOOLS,
    API_PROTOCOL_PROOF,
    API_PROTOCOL_SCHEMA_READER,
    API_PROTOCOL_ADMIN,
    API_PROTOCOL_MORE_DOORS,
    API_PROTOCOL_GRPC,
    API_PROTOCOL_WEBHOOKS,
    API_PROTOCOL_CHANGES,
    ACCESS_CONTROL_API_PROTOCOL_POINTER,
    build_api_protocol_parts,
)
from .access_control_prompts import (
    ACCESS_CONTROL_LIFECYCLE, ACCESS_CONTROL_FAIL_OPEN, ACCESS_CONTROL_STEP_RECORD,
    ACCESS_CONTROL_TOOLS, ACCESS_CONTROL_ROUTE_EXPOSURE_LEADS, ACCESS_CONTROL_ROUTE_EXPOSURE_BROWSER_LEADS,
)
from .safe_handling_prompts import (
    CROSS_ORIGIN_SAFE_STATE,
    CROSS_ORIGIN_SAFE_VALUES,
    CLIENT_SIDE_SAFE_STATE,
    CLIENT_SIDE_SAFE_VALUES,
    PARSER_DIFFERENTIAL_SAFE_STATE,
    PARSER_DIFFERENTIAL_SAFE_VALUES,
    ACCESS_CONTROL_SAFE_STATE,
    ACCESS_CONTROL_SAFE_VALUES,
    LLM_APP_SAFE_STATE,
    LLM_APP_SAFE_VALUES,
    API_PROTOCOL_SAFE_STATE,
    API_PROTOCOL_SAFE_VALUES,
    WEB_CACHE_SAFE_STATE,
    WEB_CACHE_SAFE_VALUES,
    ORM_NOSQL_SAFE_STATE,
    ORM_NOSQL_SAFE_VALUES,
    PATH_TRAVERSAL_SAFE_STATE,
    PATH_TRAVERSAL_SAFE_VALUES,
)

# Re-export from post-exploitation prompts
from .post_exploitation import (
    POST_EXPLOITATION_TOOLS_STATEFULL,
    POST_EXPLOITATION_TOOLS_STATELESS,
)

# Re-export from stealth rules
from .stealth_rules import STEALTH_MODE_RULES

# Import utilities
from utils import get_session_config_prompt
from project_settings import get_setting, get_allowed_tools_for_phase, get_hydra_flags_from_settings, get_dos_settings_dict

# Called as _seam.resolve_skill_part(...) so one patch of the module reaches every site.
from . import skill_part_seam as _seam

logger = logging.getLogger(__name__)

USER_SKILL_PREFIX = "user_skill:"


def resolve_user_skill(attack_path_type) -> dict | None:
    """The enabled user skill whose text a `user_skill:<id>` label renders, or None.

    The skill itself while it is enabled. Otherwise the enabled skill whose `supersedes`
    lists the id: the webapp marks, per project, which turned-off versions of a skill
    each enabled version replaces, so a session labelled with an older version (an
    approval, answer or tool-confirmation resume keeps its label) renders the version
    the person switched to. Only the rendered text follows the successor: the label,
    the chain graph and the phase stay as they are. Never raises.
    """
    try:
        if not isinstance(attack_path_type, str) or not attack_path_type.startswith(USER_SKILL_PREFIX):
            return None
        skill_id = attack_path_type[len(USER_SKILL_PREFIX):]
        if not skill_id:
            return None
        from project_settings import get_enabled_user_skills
        enabled = get_enabled_user_skills()
        skill = next((s for s in enabled if s["id"] == skill_id), None)
        if skill is None:
            # The webapp gives each superseded id to one enabled version only; when two
            # claim it anyway, the first in the enabled order wins.
            skill = next((s for s in enabled
                          if isinstance(s.get("supersedes"), list) and skill_id in s["supersedes"]),
                         None)
        return skill
    except Exception as exc:  # noqa: BLE001 - a lookup failure renders no user skill
        logger.warning("user skill for %r not resolved: %s", attack_path_type, exc)
        return None


def _msf_search_failed(execution_trace: list) -> bool:
    """Check if a Metasploit `search` command returned no results in the trace."""
    for step in execution_trace:
        if step.get("tool_name") != "metasploit_console":
            continue
        output = step.get("tool_output") or ""
        args = step.get("tool_args") or {}
        command = args.get("command", "") if isinstance(args, dict) else str(args)
        # Only match actual search commands, not other msf commands
        if "search " in command.lower() and (
            "No results" in output
            or "0 results" in output
            or "did not match" in output.lower()
        ):
            return True
    return False


def _roe_forbids_exploitation(get_setting) -> bool:
    """The engagement allows no exploitation: by category, or by a phase ceiling.

    For the skill builders. Both fields are read directly, never through ROE_ENABLED: that one is
    derived, and off on a project whose only limit is one of these two."""
    return ('exploitation' in (get_setting('ROE_FORBIDDEN_CATEGORIES', []) or [])
            or get_setting('ROE_MAX_SEVERITY_PHASE', 'post_exploitation') == 'informational')


#: The CONNECT part asks each port once. The setting may name any number of them, the part takes this many.
_SSRF_CONNECT_MAX_PORTS = 12


def _ssrf_connect_ports(setting) -> str:
    """The ports of SSRF_PORT_SCAN_PORTS for a loop in a shell. Whole numbers only: the setting is free text."""
    ports = []
    for word in str(setting or '').split(','):
        word = word.strip()
        if word.isascii() and word.isdigit() and len(word) <= 5 and 1 <= int(word) <= 65535 and word not in ports:
            ports.append(word)
    return ' '.join(ports[:_SSRF_CONNECT_MAX_PORTS])


def _crypto_pause(get_setting) -> str:
    """Seconds between two requests of the timing series: ten a second at most, slower when the engagement says so.

    Rounded up, so that the series is never faster than ROE_GLOBAL_MAX_RPS."""
    per_second = int(get_setting('ROE_GLOBAL_MAX_RPS', 0) or 0)
    return f"{max(0.1, math.ceil(100 / per_second) / 100) if per_second > 0 else 0.1:g}"


def build_builtin_skill_workflow(
    attack_path_type: str,
    allowed_tools,
    is_statefull: bool = False,
    execution_trace: list = None,
) -> list:
    """Build the built-in skill workflow prompt parts for an attack path.

    Returns the list of workflow strings (payload playbook, OOB/deser sub-
    workflows, payload reference) for the active attack_path_type when it
    matches an enabled built-in skill and its required tools are allowed;
    an empty list otherwise. Single source of truth shared by get_phase_tools
    (full think-node prompt) and LATS expand (grounded probe proposal), so the
    two never drift on which technique playbook a class gets.

    Each static part goes through the skill.text seam, which may substitute an
    approved plugin override; the version rendered is recorded for phase_update.
    """
    parts = _build_builtin_skill_workflow_parts(
        attack_path_type, allowed_tools, is_statefull, execution_trace)
    _seam.record_applied(attack_path_type if parts else None)
    return parts


def _build_builtin_skill_workflow_parts(
    attack_path_type: str,
    allowed_tools,
    is_statefull: bool = False,
    execution_trace: list = None,
) -> list:
    parts = []
    from project_settings import get_enabled_builtin_skills
    enabled_builtins = get_enabled_builtin_skills()
    plugin_workflow = core_plugins.skill_workflow(attack_path_type, enabled_builtins, allowed_tools)
    if plugin_workflow:
        return [plugin_workflow]

    if (attack_path_type == "brute_force_credential_guess"
            and "brute_force_credential_guess" in enabled_builtins
            and "execute_hydra" in allowed_tools
            and not (get_setting('ROE_ENABLED', False) and not get_setting('ROE_ALLOW_ACCOUNT_LOCKOUT', False))):
        # Hydra-based brute force workflow
        hydra_flags = get_hydra_flags_from_settings()
        import re as _re
        hydra_flags_no_t = _re.sub(r'-t\s+\d+\s*', '', hydra_flags).strip()
        parts.append(_seam.resolve_skill_part(
            "brute_force_credential_guess", "tools", HYDRA_BRUTE_FORCE_TOOLS, dict(
                hydra_max_attempts=get_setting('HYDRA_MAX_WORDLIST_ATTEMPTS', 3),
                hydra_flags=hydra_flags,
                hydra_flags_no_t=hydra_flags_no_t,
            )))
        parts.append(_seam.resolve_skill_part(
            "brute_force_credential_guess", "wordlist_guidance", HYDRA_WORDLIST_GUIDANCE))
        parts.append(_seam.resolve_skill_part(
            "brute_force_credential_guess", "default_credentials", BRUTE_FORCE_DEFAULT_CREDENTIALS))
        if ("execute_curl" in allowed_tools
                and not get_setting('STEALTH_MODE', False)
                and not _roe_forbids_exploitation(get_setting)
                and 'brute_force' not in (get_setting('ROE_FORBIDDEN_CATEGORIES', []) or [])):
            parts.append(_seam.resolve_skill_part(
                "brute_force_credential_guess", "default_credentials_check",
                BRUTE_FORCE_DEFAULT_CREDENTIALS_CHECK))
        else:
            parts.append(_seam.resolve_skill_part(
                "brute_force_credential_guess", "default_credentials_off",
                BRUTE_FORCE_DEFAULT_CREDENTIALS_OFF))
        if "account_takeover" in enabled_builtins and "execute_curl" in allowed_tools:
            parts.append(_seam.resolve_skill_part(
                "brute_force_credential_guess", "account_takeover_pointer",
                BRUTE_FORCE_ACCOUNT_TAKEOVER_POINTER))
        return parts
    elif (attack_path_type == "phishing_social_engineering"
            and "phishing_social_engineering" in enabled_builtins
            and not (get_setting('ROE_ENABLED', False) and not get_setting('ROE_ALLOW_SOCIAL_ENGINEERING', False))):
        parts.append(_seam.resolve_skill_part(
            "phishing_social_engineering", "tools", PHISHING_SOCIAL_ENGINEERING_TOOLS))
        parts.append(_seam.resolve_skill_part(
            "phishing_social_engineering", "payload_format", PHISHING_PAYLOAD_FORMAT_GUIDANCE))
        smtp_config = get_setting('PHISHING_SMTP_CONFIG', '')
        if smtp_config:
            parts.append(
                f"## Pre-Configured SMTP Settings\n\n"
                f"Use these for email delivery via execute_code (Python smtplib):\n{smtp_config}\n"
            )
        return parts
    elif (attack_path_type == "denial_of_service"
            and "denial_of_service" in enabled_builtins
            and not (get_setting('ROE_ENABLED', False) and not get_setting('ROE_ALLOW_DOS', False))):
        dos_settings = get_dos_settings_dict()
        assessment_only = get_setting('DOS_ASSESSMENT_ONLY', False)
        dos_assessment_block = (
            "\n## ASSESSMENT ONLY MODE (ACTIVE)\n"
            "You are in ASSESSMENT-ONLY mode. Do NOT execute any DoS attack.\n"
            "Only research and report whether the target is VULNERABLE to DoS:\n"
            "- Never run `nmap --script dos` or `nuclei -tags dos`: they hold the attacks themselves\n"
            "- One safe check, on a web server: nmap `--script http-slowloris-check`\n"
            "- The MEASURING sections of this prompt are allowed in this mode, unless one says OFF\n"
            "- Research known DoS CVEs for detected service versions\n"
            '- Report findings with action="complete"\n'
        ) if assessment_only else ""
        # In front: a measuring task must not start the attack workflow below.
        parts.append(_seam.resolve_skill_part("denial_of_service", "measure_first", DOS_MEASURE_FIRST))
        parts.append(_seam.resolve_skill_part(
            "denial_of_service", "tools", DOS_TOOLS,
            {**dos_settings, "dos_assessment_only_block": dos_assessment_block}))
        parts.append(_seam.resolve_skill_part(
            "denial_of_service", "vector_selection", DOS_VECTOR_SELECTION, dict(dos_settings)))
        parts.append(_seam.resolve_skill_part(
            "denial_of_service", "verification_guide", DOS_VERIFICATION_GUIDE))
        # ROE_ALLOW_DOS is read here: the gate of this branch counts it only when ROE_ENABLED is on.
        dos_measuring = (get_setting('ROE_ALLOW_DOS', False)
                         and not get_setting('STEALTH_MODE', False)
                         and not _roe_forbids_exploitation(get_setting)
                         and 'dos' not in (get_setting('ROE_FORBIDDEN_CATEGORIES', []) or []))
        if not dos_measuring:
            parts.append(_seam.resolve_skill_part("denial_of_service", "measuring_off", DOS_MEASURING_OFF))
            return parts
        if "execute_code" in allowed_tools:
            parts.append(_seam.resolve_skill_part(
                "denial_of_service", "algorithmic_complexity", DOS_ALGORITHMIC_COMPLEXITY))
        parts.append(_seam.resolve_skill_part("denial_of_service", "malformed_input", DOS_MALFORMED_INPUT))
        if get_setting('DOS_MESSAGE_AMPLIFICATION_ENABLED', False):
            parts.append(_seam.resolve_skill_part(
                "denial_of_service", "message_amplification", DOS_MESSAGE_AMPLIFICATION))
        else:
            parts.append(_seam.resolve_skill_part(
                "denial_of_service", "message_amplification_off", DOS_MESSAGE_AMPLIFICATION_OFF))
        return parts
    elif (attack_path_type == "sql_injection"
            and "sql_injection" in enabled_builtins
            and "kali_shell" in allowed_tools):
        sqli_settings = {
            'sqli_level': get_setting('SQLI_LEVEL', 1),
            'sqli_risk': get_setting('SQLI_RISK', 1),
            'sqli_tamper_scripts': get_setting('SQLI_TAMPER_SCRIPTS', '') or 'none configured',
        }
        parts.append(_seam.resolve_skill_part("sql_injection", "tools", SQLI_TOOLS, sqli_settings))
        parts.append(_seam.resolve_skill_part("sql_injection", "oob_workflow", SQLI_OOB_WORKFLOW))
        parts.append(_seam.resolve_skill_part(
            "sql_injection", "payload_reference", SQLI_PAYLOAD_REFERENCE))
        # orm_nosql_injection renders nothing where execute_curl is not allowed.
        if "orm_nosql_injection" in enabled_builtins and "execute_curl" in allowed_tools:
            parts.append(_seam.resolve_skill_part(
                "sql_injection", "orm_nosql_pointer", SQLI_ORM_NOSQL_POINTER))
        if get_setting('INJECTION_POINT_SCAN_ENABLED', False):
            parts.append(_seam.resolve_skill_part(
                "sql_injection", "injection_point_leads", SQLI_INJECTION_POINT_LEADS))
        return parts
    elif (attack_path_type == "orm_nosql_injection"
            and "orm_nosql_injection" in enabled_builtins
            and "execute_curl" in allowed_tools):
        parts.extend(build_orm_nosql_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "xss"
            and "xss" in enabled_builtins
            and "execute_curl" in allowed_tools):
        xss_settings = {
            'xss_dalfox_enabled': get_setting('XSS_DALFOX_ENABLED', True),
            'xss_blind_callback_enabled': get_setting('XSS_BLIND_CALLBACK_ENABLED', False),
            'xss_csp_bypass_enabled': get_setting('XSS_CSP_BYPASS_ENABLED', True),
        }
        parts.append(_seam.resolve_skill_part("xss", "tools", XSS_TOOLS, xss_settings))
        if xss_settings['xss_blind_callback_enabled'] and "kali_shell" in allowed_tools:
            parts.append(_seam.resolve_skill_part("xss", "blind_workflow", XSS_BLIND_WORKFLOW))
        # Read the engagement's limits here, never through ROE_ENABLED: a project may have only one of them.
        xss_browser = ("execute_playwright" in allowed_tools
                       and not _roe_forbids_exploitation(get_setting)
                       and not get_setting('STEALTH_MODE', False))
        if xss_browser:
            parts.append(_seam.resolve_skill_part("xss", "browser_proof", XSS_BROWSER_PROOF))
        parts.append(_seam.resolve_skill_part("xss", "payload_reference", XSS_PAYLOAD_REFERENCE))
        if xss_browser:
            # Behind the table of payload_reference: it corrects rows of that table.
            if xss_settings['xss_csp_bypass_enabled']:
                parts.append(_seam.resolve_skill_part("xss", "csp_bypass_extra", XSS_CSP_BYPASS_EXTRA))
            parts.append(_seam.resolve_skill_part("xss", "mxss_sanitizer", XSS_MXSS_SANITIZER))
            parts.append(_seam.resolve_skill_part("xss", "csti", XSS_CSTI))
            parts.append(_seam.resolve_skill_part("xss", "delivery_chains", XSS_DELIVERY_CHAINS))
        # client_side_dom renders nothing where one of its two tools is not allowed.
        if "client_side_dom" in enabled_builtins and {"execute_playwright", "execute_code"} <= set(allowed_tools):
            parts.append(_seam.resolve_skill_part("xss", "client_side_pointer", XSS_CLIENT_SIDE_POINTER))
        return parts
    elif (attack_path_type == "ssrf"
            and "ssrf" in enabled_builtins
            and "execute_curl" in allowed_tools):
        ssrf_oob_enabled = get_setting('SSRF_OOB_CALLBACK_ENABLED', True)
        ssrf_cloud_enabled = get_setting('SSRF_CLOUD_METADATA_ENABLED', True)
        ssrf_gopher_enabled = get_setting('SSRF_GOPHER_ENABLED', True)
        ssrf_rebind_enabled = get_setting('SSRF_DNS_REBINDING_ENABLED', True)
        ssrf_payref_enabled = get_setting('SSRF_PAYLOAD_REFERENCE_ENABLED', True)
        # Read the engagement's limits here, never through ROE_ENABLED: a project may have only one of them.
        ssrf_edges = (not _roe_forbids_exploitation(get_setting)
                      and not get_setting('STEALTH_MODE', False))

        # Build cloud section: filter SSRF_CLOUD_PROVIDER_BLOCKS by enabled
        # providers if cloud-metadata is on, else inject the disabled stub.
        if ssrf_cloud_enabled:
            providers_csv = get_setting('SSRF_CLOUD_PROVIDERS', 'aws,gcp,azure,digitalocean,alibaba')
            requested = [p.strip().lower() for p in providers_csv.split(',') if p.strip()]
            cloud_blocks = [SSRF_CLOUD_PROVIDER_BLOCKS[p] for p in requested if p in SSRF_CLOUD_PROVIDER_BLOCKS]
            ssrf_cloud_section = "\n".join(cloud_blocks) if cloud_blocks else SSRF_CLOUD_DISABLED_STUB
        else:
            ssrf_cloud_section = SSRF_CLOUD_DISABLED_STUB

        # Build custom-targets section from free-text setting
        custom_targets = (get_setting('SSRF_CUSTOM_INTERNAL_TARGETS', '') or '').strip()
        if custom_targets:
            ssrf_custom_targets_section = (
                "## SITE-SPECIFIC INTERNAL TARGETS\n\n"
                "The operator has flagged these internal hosts/IPs for prioritized probing:\n\n"
                f"```\n{custom_targets}\n```\n\n"
                "Probe these alongside the generic loopback / RFC1918 sweep in Step 3."
            )
        else:
            ssrf_custom_targets_section = ""

        ssrf_settings = {
            'ssrf_oob_callback_enabled': ssrf_oob_enabled,
            'ssrf_cloud_metadata_enabled': ssrf_cloud_enabled,
            'ssrf_gopher_enabled': ssrf_gopher_enabled,
            'ssrf_dns_rebinding_enabled': ssrf_rebind_enabled,
            'ssrf_payload_reference_enabled': ssrf_payref_enabled,
            'ssrf_request_timeout': get_setting('SSRF_REQUEST_TIMEOUT', 10),
            'ssrf_port_scan_ports': get_setting('SSRF_PORT_SCAN_PORTS',
                '22,80,443,2375,3306,5432,6379,8080,8500,9200,27017'),
            'ssrf_internal_ranges': get_setting('SSRF_INTERNAL_RANGES',
                '127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16'),
            'ssrf_oob_provider': get_setting('SSRF_OOB_PROVIDER', 'oast.fun'),
            'ssrf_cloud_providers': get_setting('SSRF_CLOUD_PROVIDERS',
                'aws,gcp,azure,digitalocean,alibaba') if ssrf_cloud_enabled else 'disabled',
            'ssrf_cloud_section': ssrf_cloud_section,
            'ssrf_custom_targets_section': ssrf_custom_targets_section,
        }
        parts.append(_seam.resolve_skill_part("ssrf", "tools", SSRF_TOOLS, ssrf_settings))
        if ssrf_oob_enabled and "kali_shell" in allowed_tools:
            parts.append(_seam.resolve_skill_part("ssrf", "oob_workflow", SSRF_OOB_WORKFLOW))
        if ssrf_gopher_enabled:
            parts.append(_seam.resolve_skill_part("ssrf", "gopher_chains", SSRF_GOPHER_CHAINS))
            if ssrf_edges:
                parts.append(_seam.resolve_skill_part("ssrf", "protocol_edges", SSRF_PROTOCOL_EDGES))
        if ssrf_rebind_enabled:
            parts.append(_seam.resolve_skill_part("ssrf", "dns_rebinding", SSRF_DNS_REBINDING))
        if ssrf_payref_enabled:
            parts.append(_seam.resolve_skill_part("ssrf", "payload_reference", SSRF_PAYLOAD_REFERENCE))
        if ssrf_edges:
            parts.append(_seam.resolve_skill_part("ssrf", "redirect_loop", SSRF_REDIRECT_LOOP))
            if ssrf_oob_enabled and "execute_code" in allowed_tools:
                parts.append(_seam.resolve_skill_part("ssrf", "redirect_own_server", SSRF_REDIRECT_OWN_SERVER))
            # No RoE field says "no scans": an engagement that forbids a port scanner means it.
            scans_forbidden = {"execute_nmap", "execute_naabu"} & set(get_setting('ROE_FORBIDDEN_TOOLS', []) or [])
            connect_ports = _ssrf_connect_ports(ssrf_settings['ssrf_port_scan_ports'])
            if connect_ports and not scans_forbidden and "kali_shell" in allowed_tools:
                parts.append(_seam.resolve_skill_part(
                    "ssrf", "h2_connect", SSRF_H2_CONNECT, {'ssrf_connect_ports': connect_ports}))
            parts.append(_seam.resolve_skill_part("ssrf", "edge_proof", SSRF_EDGE_PROOF))
        # cloud_iam renders nothing where execute_code is not allowed.
        if ("cloud_iam" in enabled_builtins and "execute_code" in allowed_tools
                and any(SSRF_CLOUD_PROVIDER_BLOCKS[p] in ssrf_cloud_section for p in ("aws", "gcp", "azure"))):
            parts.append(_seam.resolve_skill_part("ssrf", "cloud_iam_pointer", SSRF_CLOUD_IAM_POINTER))
        if get_setting('INJECTION_POINT_SCAN_ENABLED', False):
            parts.append(_seam.resolve_skill_part(
                "ssrf", "injection_point_leads", SSRF_INJECTION_POINT_LEADS))
        return parts
    elif (attack_path_type == "path_traversal"
            and "path_traversal" in enabled_builtins
            and "execute_curl" in allowed_tools):
        pt_oob_enabled = get_setting('PATH_TRAVERSAL_OOB_CALLBACK_ENABLED', True)
        pt_php_enabled = get_setting('PATH_TRAVERSAL_PHP_WRAPPERS_ENABLED', True)
        pt_archive_enabled = get_setting('PATH_TRAVERSAL_ARCHIVE_EXTRACTION_ENABLED', False)
        pt_payref_enabled = get_setting('PATH_TRAVERSAL_PAYLOAD_REFERENCE_ENABLED', True)
        pt_settings = {
            'path_traversal_oob_callback_enabled': pt_oob_enabled,
            'path_traversal_php_wrappers_enabled': pt_php_enabled,
            'path_traversal_archive_extraction_enabled': pt_archive_enabled,
            'path_traversal_payload_reference_enabled': pt_payref_enabled,
            'path_traversal_request_timeout': get_setting('PATH_TRAVERSAL_REQUEST_TIMEOUT', 10),
            'path_traversal_oob_provider': get_setting('PATH_TRAVERSAL_OOB_PROVIDER', 'oast.fun'),
        }
        parts.append(_seam.resolve_skill_part(
            "path_traversal", "tools", PATH_TRAVERSAL_TOOLS, pt_settings))
        if get_setting('ROE_SENSITIVE_DATA_HANDLING', 'no_access') != 'full_access':
            parts.append(_seam.resolve_skill_part(
                "path_traversal", "safe_values", PATH_TRAVERSAL_SAFE_VALUES))
        parts.append(_seam.resolve_skill_part(
            "path_traversal", "safe_state", PATH_TRAVERSAL_SAFE_STATE))
        # Before the payload lists: these functions lose the file before they answer. A random name can empty a
        # folder too, so without the switch nothing at all goes there.
        parts.append(_seam.resolve_skill_part("path_traversal", "file_delete", PATH_TRAVERSAL_FILE_DELETE))
        if (get_setting('PATH_TRAVERSAL_FILE_DELETE_ENABLED', False) and not _roe_forbids_exploitation(get_setting)
                and not get_setting('STEALTH_MODE', False)):
            parts.append(_seam.resolve_skill_part(
                "path_traversal", "file_delete_proof", PATH_TRAVERSAL_FILE_DELETE_PROOF))
        else:
            parts.append(_seam.resolve_skill_part("path_traversal", "file_delete_off", PATH_TRAVERSAL_FILE_DELETE_OFF))
        if pt_php_enabled:
            parts.append(_seam.resolve_skill_part(
                "path_traversal", "php_wrappers", PATH_TRAVERSAL_PHP_WRAPPERS))
        if pt_oob_enabled and "kali_shell" in allowed_tools:
            parts.append(_seam.resolve_skill_part(
                "path_traversal", "oob_workflow", PATH_TRAVERSAL_OOB_WORKFLOW))
        if pt_archive_enabled and "execute_code" in allowed_tools:
            parts.append(_seam.resolve_skill_part(
                "path_traversal", "archive_extraction", PATH_TRAVERSAL_ARCHIVE_EXTRACTION))
        if pt_payref_enabled:
            parts.append(_seam.resolve_skill_part(
                "path_traversal", "payload_reference", PATH_TRAVERSAL_PAYLOAD_REFERENCE))
        if get_setting('ROUTE_EXPOSURE_ENABLED', False):
            # Recon's route exposure findings; the risky impact steps are omitted
            # unless their switch AND the RoE allow them.
            git_ok = (get_setting('PATH_TRAVERSAL_GIT_RECONSTRUCT_ENABLED', False)
                      and get_setting('ROE_ALLOW_DATA_EXFILTRATION', False)
                      and "execute_code" in allowed_tools)
            val_ok = (get_setting('PATH_TRAVERSAL_VALIDATE_SECRETS_ENABLED', False)
                      and "execute_code" in allowed_tools)
            parts.append(_seam.resolve_skill_part(
                "path_traversal", "exposed_files", PATH_TRAVERSAL_EXPOSED_FILES,
                {"git_reconstruct": "ENABLED" if git_ok else "DISABLED",
                 "validate_secrets": "ENABLED" if val_ok else "DISABLED"}))
            if git_ok:
                parts.append(_seam.resolve_skill_part(
                    "path_traversal", "git_reconstruct", PATH_TRAVERSAL_GIT_RECONSTRUCT))
            if val_ok:
                parts.append(_seam.resolve_skill_part(
                    "path_traversal", "validate_secrets", PATH_TRAVERSAL_VALIDATE_SECRETS))
        return parts
    elif (attack_path_type == "deserialization"
            and "deserialization" in enabled_builtins
            and "kali_shell" in allowed_tools):
        parts.extend(build_deserialization_parts(get_setting))
        return parts
    elif (attack_path_type == "template_injection"
            and "template_injection" in enabled_builtins
            and "execute_curl" in allowed_tools):
        parts.extend(build_template_injection_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "rce"
            and "rce" in enabled_builtins
            and "kali_shell" in allowed_tools):
        rce_oob_enabled = get_setting('RCE_OOB_CALLBACK_ENABLED', True)
        rce_deser_enabled = get_setting('RCE_DESERIALIZATION_ENABLED', True)
        rce_aggressive = get_setting('RCE_AGGRESSIVE_PAYLOADS', False)
        rce_aggressive_block = RCE_AGGRESSIVE_ENABLED if rce_aggressive else RCE_AGGRESSIVE_DISABLED
        rce_settings = {
            'rce_oob_callback_enabled': rce_oob_enabled,
            'rce_deserialization_enabled': rce_deser_enabled,
            'rce_aggressive_payloads': rce_aggressive,
            'rce_aggressive_block': rce_aggressive_block,
        }
        # template_injection owns templates and expression languages; a project that runs rce
        # without it keeps the whole class here. That skill renders nothing where execute_curl is
        # not allowed (its own branch above): then the class stays here as well.
        rce_owns_templates = ("template_injection" not in enabled_builtins
                              or "execute_curl" not in allowed_tools)
        parts.append(_seam.resolve_skill_part("rce", "tools", RCE_TOOLS, rce_settings))
        if rce_owns_templates:
            parts.append(_seam.resolve_skill_part("rce", "ssti_el", RCE_SSTI_EL))
        else:
            parts.append(_seam.resolve_skill_part("rce", "ssti_el_pointer", RCE_SSTI_EL_POINTER))
        if rce_oob_enabled:
            parts.append(_seam.resolve_skill_part("rce", "oob_workflow", RCE_OOB_WORKFLOW))
            if rce_owns_templates:
                parts.append(_seam.resolve_skill_part("rce", "ssti_el_oob", RCE_SSTI_EL_OOB))
        if rce_deser_enabled:
            parts.append(_seam.resolve_skill_part(
                "rce", "deserialization_workflow", RCE_DESERIALIZATION_WORKFLOW))
        parts.append(_seam.resolve_skill_part("rce", "payload_reference", RCE_PAYLOAD_REFERENCE))
        if rce_owns_templates:
            parts.append(_seam.resolve_skill_part("rce", "ssti_el_reference", RCE_SSTI_EL_REFERENCE))
        # Up to 14 requests on a field: not in stealth mode. The payload reference says what to do without them.
        if not _roe_forbids_exploitation(get_setting) and not get_setting('STEALTH_MODE', False):
            parts.append(_seam.resolve_skill_part("rce", "argument_injection", RCE_ARGUMENT_INJECTION))
            if rce_aggressive:
                parts.append(_seam.resolve_skill_part(
                    "rce", "argument_injection_command", RCE_ARGUMENT_INJECTION_COMMAND))
            parts.append(_seam.resolve_skill_part("rce", "soap_client_proxy", RCE_SOAP_CLIENT_PROXY))
        if get_setting('ROUTE_EXPOSURE_ENABLED', False):
            hd_ok = (get_setting('RCE_HEAPDUMP_ANALYSIS_ENABLED', False)
                     and get_setting('ROE_ALLOW_DATA_EXFILTRATION', False)
                     and get_setting('ROE_SENSITIVE_DATA_HANDLING', 'no_access') != 'no_access'
                     and "execute_code" in allowed_tools)
            parts.append(_seam.resolve_skill_part(
                "rce", "route_exposure_consoles", RCE_ROUTE_EXPOSURE_CONSOLES,
                {"heapdump_analysis": "ENABLED" if hd_ok else "DISABLED"}))
            if hd_ok:
                parts.append(_seam.resolve_skill_part("rce", "heapdump_analysis", RCE_HEAPDUMP_ANALYSIS))
        if get_setting('INJECTION_POINT_SCAN_ENABLED', False):
            parts.append(_seam.resolve_skill_part("rce", "injection_point_leads", RCE_INJECTION_POINT_LEADS))
        return parts
    elif ("cve_exploit" == attack_path_type
            and "cve_exploit" in enabled_builtins
            and "metasploit_console" in allowed_tools):
        parts.append(_seam.resolve_skill_part("cve_exploit", "tools", CVE_EXPLOIT_TOOLS))
        if is_statefull:
            parts.append(_seam.resolve_skill_part(
                "cve_exploit", "payload_guidance_statefull", CVE_PAYLOAD_GUIDANCE_STATEFULL))
        else:
            parts.append(_seam.resolve_skill_part(
                "cve_exploit", "payload_guidance_stateless", CVE_PAYLOAD_GUIDANCE_STATELESS))
        if _msf_search_failed(execution_trace or []):
            if is_statefull:
                parts.append(_seam.resolve_skill_part(
                    "cve_exploit", "no_module_fallback_statefull", NO_MODULE_FALLBACK_STATEFULL))
            else:
                parts.append(_seam.resolve_skill_part(
                    "cve_exploit", "no_module_fallback_stateless", NO_MODULE_FALLBACK_STATELESS))
        return parts
    elif (attack_path_type == "supply_chain_cicd"
            and "supply_chain_cicd" in enabled_builtins
            and "kali_shell" in allowed_tools):
        parts.extend(build_supply_chain_cicd_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "race_condition"
            and "race_condition" in enabled_builtins
            and "execute_code" in allowed_tools):
        parts.extend(build_race_condition_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "business_logic"
            and "business_logic" in enabled_builtins
            and "execute_curl" in allowed_tools):
        parts.extend(build_business_logic_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "api_protocol_attacks"
            and "api_protocol_attacks" in enabled_builtins
            and "execute_curl" in allowed_tools):
        parts.extend(build_api_protocol_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "access_control"
            and "access_control" in enabled_builtins
            and "execute_curl" in allowed_tools):
        parts.append(_seam.resolve_skill_part("access_control", "tools", ACCESS_CONTROL_TOOLS))
        if get_setting('ROE_SENSITIVE_DATA_HANDLING', 'no_access') != 'full_access':
            parts.append(_seam.resolve_skill_part(
                "access_control", "safe_values", ACCESS_CONTROL_SAFE_VALUES))
        parts.append(_seam.resolve_skill_part(
            "access_control", "safe_state", ACCESS_CONTROL_SAFE_STATE))
        # They end an access and send broken tokens: exploitation, and never in stealth mode.
        if not _roe_forbids_exploitation(get_setting) and not get_setting('STEALTH_MODE', False):
            parts.append(_seam.resolve_skill_part("access_control", "lifecycle_sweep", ACCESS_CONTROL_LIFECYCLE))
            parts.append(_seam.resolve_skill_part("access_control", "fail_open", ACCESS_CONTROL_FAIL_OPEN))
            parts.append(_seam.resolve_skill_part("access_control", "step_record", ACCESS_CONTROL_STEP_RECORD))
        if "orm_nosql_injection" in enabled_builtins:
            parts.append(_seam.resolve_skill_part(
                "access_control", "orm_nosql_pointer", ACCESS_CONTROL_ORM_NOSQL_POINTER))
        if "federated_identity" in enabled_builtins:
            parts.append(_seam.resolve_skill_part(
                "access_control", "federated_pointer", ACCESS_CONTROL_FEDERATED_POINTER))
        if "account_takeover" in enabled_builtins:
            parts.append(_seam.resolve_skill_part(
                "access_control", "account_takeover_pointer", ACCESS_CONTROL_ACCOUNT_TAKEOVER_POINTER))
        if "business_logic" in enabled_builtins:
            parts.append(_seam.resolve_skill_part(
                "access_control", "business_logic_pointer", ACCESS_CONTROL_BUSINESS_LOGIC_POINTER))
        # race_condition renders nothing in stealth mode or where execute_code is not allowed.
        if ("race_condition" in enabled_builtins and "execute_code" in allowed_tools
                and not get_setting('STEALTH_MODE', False)):
            parts.append(_seam.resolve_skill_part("access_control", "race_pointer", ACCESS_CONTROL_RACE_POINTER))
        if "api_protocol_attacks" in enabled_builtins:
            parts.append(_seam.resolve_skill_part(
                "access_control", "api_protocol_pointer", ACCESS_CONTROL_API_PROTOCOL_POINTER))
        # parser_differential renders nothing where execute_code is not allowed.
        if "parser_differential" in enabled_builtins and "execute_code" in allowed_tools:
            parts.append(_seam.resolve_skill_part(
                "access_control", "parser_differential_pointer", ACCESS_CONTROL_PARSER_DIFFERENTIAL_POINTER))
        if get_setting('ROUTE_EXPOSURE_ENABLED', False):
            parts.append(_seam.resolve_skill_part(
                "access_control", "route_exposure_leads", ACCESS_CONTROL_ROUTE_EXPOSURE_LEADS))
            parts.append(_seam.resolve_skill_part(
                "access_control", "route_exposure_browser_leads",
                ACCESS_CONTROL_ROUTE_EXPOSURE_BROWSER_LEADS))
        return parts
    elif (attack_path_type == "federated_identity"
            and "federated_identity" in enabled_builtins
            and "execute_curl" in allowed_tools):
        parts.extend(build_federated_identity_parts(get_setting, allowed_tools, enabled_builtins))
        return parts
    elif (attack_path_type == "account_takeover"
            and "account_takeover" in enabled_builtins
            and "execute_curl" in allowed_tools):
        parts.extend(build_account_takeover_parts(get_setting, allowed_tools, enabled_builtins))
        return parts
    elif (attack_path_type == "web_cache_poisoning"
            and "web_cache_poisoning" in enabled_builtins
            and "execute_code" in allowed_tools):
        parts.extend(build_web_cache_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "cloud_iam"
            and "cloud_iam" in enabled_builtins
            and "execute_code" in allowed_tools):
        parts.extend(build_cloud_iam_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "parser_differential"
            and "parser_differential" in enabled_builtins
            and "execute_code" in allowed_tools):
        parts.extend(build_parser_differential_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "client_side_dom"
            and "client_side_dom" in enabled_builtins
            and "execute_playwright" in allowed_tools
            and "execute_code" in allowed_tools):
        parts.extend(build_client_side_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "cross_origin_attacks"
            and "cross_origin_attacks" in enabled_builtins
            and "execute_playwright" in allowed_tools
            and "execute_code" in allowed_tools):
        parts.extend(build_cross_origin_parts(get_setting, allowed_tools))
        return parts
    elif (attack_path_type == "http_request_smuggling"
            and "http_request_smuggling" in enabled_builtins
            and "execute_code" in allowed_tools):
        parts.append(_seam.resolve_skill_part("http_request_smuggling", "tools", HTTP_SMUGGLING_TOOLS))
        # CL.0 / 0.CL is the 2025 desync shape with no TE header to probe; it rides
        # the same raw-socket execute_code path, so append it unconditionally here.
        parts.append(_seam.resolve_skill_part(
            "http_request_smuggling", "zero_cl_step", HTTP_SMUGGLING_ZERO_CL_STEP))
        # Expect/100-continue is observed with the CL.0 oracle; the mutation-fuzzing
        # loop generalises Step 2's obfuscation list. Both ride the same execute_code
        # raw-socket path.
        parts.append(_seam.resolve_skill_part(
            "http_request_smuggling", "expect_step", HTTP_SMUGGLING_EXPECT_STEP))
        parts.append(_seam.resolve_skill_part(
            "http_request_smuggling", "mutation_fuzzing_step", HTTP_SMUGGLING_MUTATION_FUZZING_STEP))
        # H2 downgrade: gated by a prompt runtime-capability note, NOT an injection
        # check -- the prompt renders in the agent image but h2 installs in
        # kali-sandbox, so the agent process cannot see kali's h2 (plan 9.2/10.2 c3).
        parts.append(_seam.resolve_skill_part(
            "http_request_smuggling", "h2_step", HTTP_SMUGGLING_H2_STEP))
        # Client-side desync is browser-driven and REQUIRES capture off (the capture
        # proxy re-originates connections and destroys the reuse the attack is). Gate
        # in-branch on execute_playwright + capture disabled (get_setting resolves per
        # run via ContextVar; CAPTURE_PROXY_ENABLED defaults False).
        if ("execute_playwright" in allowed_tools
                and get_setting('CAPTURE_PROXY_ENABLED', True) is False):
            parts.append(_seam.resolve_skill_part(
                "http_request_smuggling", "client_side_step", HTTP_SMUGGLING_CLIENT_SIDE_STEP))
        if "web_cache_poisoning" in enabled_builtins:
            parts.append(_seam.resolve_skill_part(
                "http_request_smuggling", "web_cache_pointer", HTTP_SMUGGLING_WEB_CACHE_POINTER))
        return parts
    elif (attack_path_type == "xxe"
            and "xxe" in enabled_builtins
            and "execute_curl" in allowed_tools):
        parts.append(_seam.resolve_skill_part("xxe", "tools", XXE_TOOLS))
        return parts
    elif (attack_path_type == "crypto_attack"
            and "crypto_attack" in enabled_builtins
            and "execute_code" in allowed_tools):
        parts.append(_seam.resolve_skill_part("crypto_attack", "tools", CRYPTO_ATTACK_TOOLS))
        if "federated_identity" in enabled_builtins and "execute_curl" in allowed_tools:
            parts.append(_seam.resolve_skill_part(
                "crypto_attack", "federated_pointer", CRYPTO_ATTACK_FEDERATED_POINTER))
        if "account_takeover" in enabled_builtins and "execute_curl" in allowed_tools:
            parts.append(_seam.resolve_skill_part(
                "crypto_attack", "account_takeover_pointer", CRYPTO_ATTACK_ACCOUNT_TAKEOVER_POINTER))
        # Read the engagement's limits here, never through ROE_ENABLED: a project may have only one of them.
        crypto_tests = (not _roe_forbids_exploitation(get_setting)
                        and not get_setting('STEALTH_MODE', False))
        crypto_forbidden = set(get_setting('ROE_FORBIDDEN_CATEGORIES', []) or [])
        if crypto_tests:
            parts.append(_seam.resolve_skill_part("crypto_attack", "authenticity_tamper", CRYPTO_ATTACK_AUTHENTICITY))
            parts.append(_seam.resolve_skill_part("crypto_attack", "key_reuse", CRYPTO_ATTACK_KEY_REUSE))
            parts.append(_seam.resolve_skill_part("crypto_attack", "spec_gaps", CRYPTO_ATTACK_SPEC_GAPS))
        parts.append(_seam.resolve_skill_part("crypto_attack", "hash_policy", CRYPTO_ATTACK_HASH_POLICY))
        if (crypto_tests and "kali_shell" in allowed_tools and "brute_force" not in crypto_forbidden
                and get_setting('ROE_SENSITIVE_DATA_HANDLING', 'no_access') in ('limited_collection', 'full_access')):
            parts.append(_seam.resolve_skill_part("crypto_attack", "hash_sample", CRYPTO_ATTACK_HASH_SAMPLE))
        if crypto_tests and not crypto_forbidden & {"brute_force", "dos"}:
            parts.append(_seam.resolve_skill_part(
                "crypto_attack", "timing_compare", CRYPTO_ATTACK_TIMING_COMPARE,
                {'crypto_pause': _crypto_pause(get_setting)}))
        if crypto_tests:
            parts.append(_seam.resolve_skill_part("crypto_attack", "crypto_record", CRYPTO_ATTACK_RECORD))
        return parts
    elif (attack_path_type == "llm_application_attack"
            and "llm_application_attack" in enabled_builtins
            and "execute_code" in allowed_tools):
        parts.extend(build_llm_application_parts(get_setting, allowed_tools))
        return parts
    return parts


def session_config_needed(phase: str, is_statefull: bool, attack_path_type: str) -> bool:
    """Whether the LHOST/LPORT/tunnel payload-settings block applies.

    Shared by get_phase_tools (which renders it inline when
    include_session_config=True) and think_node (which renders it in the
    uncached suffix). Keeping the gate in one place prevents the two call sites
    from drifting. Conditions:
      1. exploitation phase + statefull mode (CVE exploit, brute force)
      2. post-exploitation phase + statefull mode: `sessions -u` and local
         exploits start handlers of their own and need the same LHOST/LPORT
      3. phishing attack path in ANY phase — payloads are generated before the
         exploitation phase (msfvenom during informational; the "exploitation"
         in phishing is when the target opens the file)
    """
    return (
        (phase in ("exploitation", "post_exploitation") and is_statefull)
        or attack_path_type == "phishing_social_engineering"
    )


#: Built-in skills whose out-of-band steps serve a file for the target to fetch (an XXE
#: DTD, an RFI payload) and send the agent to the payload-settings block for the port.
_SERVES_TO_TARGET = ("xxe", "path_traversal")


def reachable_port_note_needed(phase: str, is_statefull: bool, attack_path_type: str) -> bool:
    """Whether a run without the full payload-settings block still gets its one-line
    summary (utils.get_reachable_port_note): the block is off (stateless mode, or before
    exploitation), yet the agent may exploit, or its skill names the block for the port a
    target can reach."""
    if session_config_needed(phase, is_statefull, attack_path_type):
        return False
    if phase in ("exploitation", "post_exploitation") or attack_path_type in _SERVES_TO_TARGET:
        return True
    skill = resolve_user_skill(attack_path_type)
    return bool(skill) and "Payload Settings" in (skill.get("content") or "")


def get_phase_tools(
    phase: str,
    activate_post_expl: bool = True,
    post_expl_type: str = "stateless",
    attack_path_type: str = "",
    execution_trace: list = None,
    tool_filter: set = None,
    include_session_config: bool = True,
) -> str:
    """Get tool descriptions for the current phase with attack path-specific guidance.

    All tool references are dynamically filtered based on the DB TOOL_PHASE_MAP,
    so the LLM only sees tools that are actually allowed in the current phase.

    Args:
        phase: Current agent phase (informational, exploitation, post_exploitation)
        activate_post_expl: If True, post-exploitation phase is available.
                           If False, exploitation is the final phase.
        post_expl_type: "statefull" for Meterpreter sessions, "stateless" for single commands.
        attack_path_type: Type of attack path ("cve_exploit", "brute_force_credential_guess", "phishing_social_engineering", "denial_of_service", "sql_injection")
        execution_trace: List of execution steps (used to detect MSF search failures).
        tool_filter: Optional whitelist of tool names. When set, the rendered output is
                     restricted to the intersection of phase-allowed tools and this set.
                     Used by fireteam members to render a "primary tools" view limited
                     to their declared `tools`. None means no filtering (full phase view).

    Returns:
        Concatenated tool descriptions appropriate for the phase, mode, and attack path.
    """
    parts = []
    is_statefull = post_expl_type == "statefull"
    # Phases and paths that never reach the workflow builder render no playbook.
    _seam.applied_skill_workflow.set(None)

    # Stealth mode header — reminds LLM that stealth constraints apply to all tools below
    if get_setting('STEALTH_MODE', False):
        parts.append(
            "## STEALTH MODE ACTIVE\n\n"
            "All tools below MUST be used with stealth constraints. "
            "See STEALTH MODE rules above for per-tool restrictions.\n"
        )

    # Add phase-specific custom system prompt if configured
    informational_prompt = get_setting('INFORMATIONAL_SYSTEM_PROMPT', '')
    expl_prompt = get_setting('EXPL_SYSTEM_PROMPT', '')
    post_expl_prompt = get_setting('POST_EXPL_SYSTEM_PROMPT', '')

    if phase == "informational" and informational_prompt:
        parts.append(f"## Custom Instructions\n\n{informational_prompt}\n")
    elif phase == "exploitation" and expl_prompt:
        parts.append(f"## Custom Instructions\n\n{expl_prompt}\n")
    elif phase == "post_exploitation" and post_expl_prompt:
        parts.append(f"## Custom Instructions\n\n{post_expl_prompt}\n")

    # Determine allowed tools for current phase (dynamic from TOOL_PHASE_MAP in DB)
    phase_allowed_unfiltered = get_allowed_tools_for_phase(phase)
    # Optional fireteam-member filter: render only the intersection with the
    # member's declared `tools`, so the "primary tools" view stays focused.
    # Phase-allowlisting still applies — filter is a SUBSET operation, never a
    # superset.
    if tool_filter is not None:
        allowed_tools = [t for t in phase_allowed_unfiltered if t in tool_filter]
    else:
        allowed_tools = phase_allowed_unfiltered

    # Kali shell library installation rules (prompt-based control).
    # IMPORTANT: check the UNFILTERED phase allowlist. A fireteam member may
    # render the "primary tools" view without kali_shell in its declared
    # `tools`, but kali_shell still appears in the member's fallback toolbox
    # and is callable. The install constraints must be communicated regardless
    # of which view we're rendering — otherwise the model may try `apt install`
    # via a fallback kali_shell call without seeing the warning.
    if "kali_shell" in phase_allowed_unfiltered:
        parts.append(build_kali_install_prompt())

    # Dynamic tool availability table — render in EVERY phase so the LLM
    # always sees the same purpose + when_to_use columns for any allowed
    # tool. Phase toggles control whether a tool appears at all (via
    # allowed_tools), not which fields render.
    #
    # When a tool_filter is active (fireteam member primary view), suppress
    # the "Current phase allows: ..." summary line — the filtered list is
    # NOT what the phase fully allows, and emitting it as such would lie to
    # the model and could discourage legitimate fallback-tool calls.
    parts.append(build_tool_availability_table(
        phase, allowed_tools,
        show_phase_allows_line=(tool_filter is None),
    ))

    # Add mode decision matrix for exploitation only (not needed in post-expl, mode already determined)
    if phase == "exploitation" and attack_path_type == "cve_exploit":
        # Mode context
        target_types = "Dropper/Staged/Meterpreter" if is_statefull else "Command/In-Memory/Exec"
        post_expl_note = "Interactive session commands available" if is_statefull else "Re-run exploit with different CMD values"

        parts.append(MODE_DECISION_MATRIX.format(
            mode=post_expl_type,
            target_types=target_types,
            post_expl_note=post_expl_note
        ))

    # Pre-configured payload settings (LHOST/LPORT/tunnel: ngrok or chisel).
    # The gate lives in session_config_needed() so think_node can reuse it. The
    # tunnel config is queried live, so the think node renders it in the uncached
    # suffix (include_session_config=False) to keep it out of the cached tools
    # block; other callers (e.g. fireteam members) keep the default and get it
    # inline here.
    if include_session_config and session_config_needed(phase, is_statefull, attack_path_type):
        session_config = get_session_config_prompt()
        if session_config:
            parts.append(session_config)

    # The same skill in every phase: the label's own, or the version that supersedes it.
    user_skill = resolve_user_skill(attack_path_type)
    user_skill_block = (f"## User Attack Skill: {user_skill['name']}\n\n{user_skill['content']}"
                        if user_skill else None)

    def _record_user_skill() -> None:
        _seam.record_applied_user(user_skill["id"], user_skill["content"])

    # Helper: inject built-in skill workflow prompts (used in both informational and exploitation).
    # Delegates to the module-level build_builtin_skill_workflow so LATS expand shares the same playbook.
    def _inject_builtin_skill_workflow() -> bool:
        _wf = build_builtin_skill_workflow(
            attack_path_type, allowed_tools, is_statefull, execution_trace)
        parts.extend(_wf)
        return bool(_wf)

    # Tool descriptions: render in EVERY phase for every allowed tool.
    # Phase toggle = enable/disable per phase, NOT field selection. If a
    # tool is in allowed_tools for the current phase, the LLM sees all
    # four fields (purpose, when_to_use, args_format, description) — same
    # contract across the three phases.
    parts.append(build_informational_tool_descriptions(allowed_tools))
    parts.extend(core_plugins.prompt_text(phase))
    # Where the skill's playbook starts: the library's line for the skill goes right before it.
    skill_at = len(parts)

    # Skill workflows are now ADDITIVE on top of the descriptions, not
    # replacements. The descriptions teach the LLM what each tool does;
    # the skill workflow tells it the playbook for the current attack.
    if phase == "informational":
        if user_skill_block:
            parts.append(
                user_skill_block + "\n\n"
                "**Current phase is informational.** Follow the skill's reconnaissance "
                "steps to gather target info, then request transition to exploitation."
            )
            _record_user_skill()
        else:
            _inject_builtin_skill_workflow()

    elif phase == "exploitation":
        # Built-in skill workflows have curated tool playbooks for known
        # attack paths (CVE exploit, brute force, etc.). They append to
        # — not replace — the generic tool descriptions above.
        if not _inject_builtin_skill_workflow():
            if attack_path_type.startswith(USER_SKILL_PREFIX):
                if user_skill_block:
                    parts.append(user_skill_block)
                    # After the built-in attempt, which recorded None for this label.
                    _record_user_skill()
                else:
                    parts.append(UNCLASSIFIED_EXPLOIT_TOOLS)
            elif attack_path_type.endswith("-unclassified"):
                parts.append(UNCLASSIFIED_EXPLOIT_TOOLS)
            # else: descriptions above are sufficient

        if not activate_post_expl:
            parts.append("\n**NOTE:** Post-exploitation phase is DISABLED. Complete exploitation and use action='complete'.\n")

    elif phase == "post_exploitation":
        if user_skill_block:
            parts.append(
                user_skill_block + "\n\n"
                "**Current phase is post-exploitation.** Follow the skill's "
                "post-exploitation steps if defined, or use available tools."
            )
            _record_user_skill()
        elif "metasploit_console" in allowed_tools:
            if is_statefull:
                parts.append(POST_EXPLOITATION_TOOLS_STATEFULL)
            else:
                parts.append(POST_EXPLOITATION_TOOLS_STATELESS)
        # else: descriptions above are sufficient

    # Tradecraft (Q5): the library's line for the chosen skill, where its tools are offered, just
    # before the skill's playbook (owner decision 2026-11-17: at its end, after hundreds of lines,
    # it went unread). A run with no active resource binds no coverage, so its prompt has none.
    if "tradecraft_lookup" in allowed_tools or "tradecraft_search" in allowed_tools:
        from tradecraft.library.coverage import skill_line
        _tc_line = skill_line(attack_path_type)
        if _tc_line:
            parts.insert(skill_at, _tc_line)

    return "\n".join(parts)


# Export list for explicit imports
__all__ = [
    # Tool registry and builders
    "TOOL_REGISTRY",
    "build_tool_availability_table",
    "build_informational_tool_descriptions",
    "build_compact_tool_list",
    "FOCUSED_SKILLS",
    "build_focus_rules",
    "build_informational_guidance",
    "build_attack_path_behavior",
    "build_tool_args_section",
    "build_tool_name_enum",
    "build_phase_definitions",
    # Base prompts
    "MODE_DECISION_MATRIX",
    "REACT_SYSTEM_PROMPT",
    "PENDING_OUTPUT_ANALYSIS_SECTION",
    "PENDING_PLAN_OUTPUTS_SECTION",
    "RESPONSE_CLASS_TAXONOMY_BLOCK",
    "PHASE_TRANSITION_MESSAGE",
    "USER_QUESTION_MESSAGE",
    "FINAL_REPORT_PROMPT",
    "CONVERSATIONAL_RESPONSE_PROMPT",
    "SUMMARY_RESPONSE_PROMPT",
    "determine_response_tier",
    "TEXT_TO_CYPHER_SYSTEM",
    # Classification
    "ATTACK_PATH_CLASSIFICATION_PROMPT",
    "build_classification_prompt",
    # CVE exploit
    "CVE_EXPLOIT_TOOLS",
    "CVE_PAYLOAD_GUIDANCE_STATEFULL",
    "CVE_PAYLOAD_GUIDANCE_STATELESS",
    "NO_MODULE_FALLBACK_STATEFULL",
    "NO_MODULE_FALLBACK_STATELESS",
    # CI/CD and supply chain
    "SUPPLY_CHAIN_TOOLS",
    "SUPPLY_CHAIN_REPOSITORY",
    "SUPPLY_CHAIN_PROOF",
    "SUPPLY_CHAIN_WORKFLOW_READER",
    "SUPPLY_CHAIN_LIVE_CHECK",
    "SUPPLY_CHAIN_REFERENCE",
    "build_supply_chain_cicd_parts",
    # Hydra brute force
    "HYDRA_BRUTE_FORCE_TOOLS",
    "HYDRA_WORDLIST_GUIDANCE",
    "BRUTE_FORCE_DEFAULT_CREDENTIALS",
    "BRUTE_FORCE_DEFAULT_CREDENTIALS_CHECK",
    "BRUTE_FORCE_DEFAULT_CREDENTIALS_OFF",
    # Phishing / Social Engineering
    "PHISHING_SOCIAL_ENGINEERING_TOOLS",
    "PHISHING_PAYLOAD_FORMAT_GUIDANCE",
    # Denial of Service
    "DOS_TOOLS",
    "DOS_VECTOR_SELECTION",
    "DOS_VERIFICATION_GUIDE",
    "DOS_MEASURE_FIRST",
    "DOS_ALGORITHMIC_COMPLEXITY",
    "DOS_MALFORMED_INPUT",
    "DOS_MESSAGE_AMPLIFICATION",
    "DOS_MESSAGE_AMPLIFICATION_OFF",
    "DOS_MEASURING_OFF",
    # SQL Injection
    "SQLI_TOOLS",
    "SQLI_OOB_WORKFLOW",
    "SQLI_PAYLOAD_REFERENCE",
    "SQLI_INJECTION_POINT_LEADS",
    # XSS
    "XSS_TOOLS",
    "XSS_BLIND_WORKFLOW",
    "XSS_PAYLOAD_REFERENCE",
    "XSS_BROWSER_PROOF",
    "XSS_CSP_BYPASS_EXTRA",
    "XSS_MXSS_SANITIZER",
    "XSS_CSTI",
    "XSS_DELIVERY_CHAINS",
    # SSRF
    "SSRF_TOOLS",
    "SSRF_OOB_WORKFLOW",
    "SSRF_GOPHER_CHAINS",
    "SSRF_DNS_REBINDING",
    "SSRF_PAYLOAD_REFERENCE",
    "SSRF_PROTOCOL_EDGES",
    "SSRF_REDIRECT_LOOP",
    "SSRF_REDIRECT_OWN_SERVER",
    "SSRF_H2_CONNECT",
    "SSRF_EDGE_PROOF",
    "SSRF_INJECTION_POINT_LEADS",
    "SSRF_CLOUD_PROVIDER_BLOCKS",
    "SSRF_CLOUD_DISABLED_STUB",
    # RCE
    "RCE_TOOLS",
    "RCE_AGGRESSIVE_DISABLED",
    "RCE_AGGRESSIVE_ENABLED",
    "RCE_OOB_WORKFLOW",
    "RCE_DESERIALIZATION_WORKFLOW",
    "RCE_PAYLOAD_REFERENCE",
    "RCE_SSTI_EL",
    "RCE_SSTI_EL_POINTER",
    "RCE_SSTI_EL_OOB",
    "RCE_SSTI_EL_REFERENCE",
    "RCE_ARGUMENT_INJECTION",
    "RCE_ARGUMENT_INJECTION_COMMAND",
    "RCE_SOAP_CLIENT_PROXY",
    "RCE_ROUTE_EXPOSURE_CONSOLES",
    "RCE_HEAPDUMP_ANALYSIS",
    "RCE_INJECTION_POINT_LEADS",
    # Insecure Deserialization
    "DESERIALIZATION_TOOLS",
    "DESERIALIZATION_OOB_WORKFLOW",
    "DESERIALIZATION_PAYLOAD_REFERENCE",
    "build_deserialization_parts",
    # Template and expression injection
    "TEMPLATE_INJECTION_TOOLS",
    "TEMPLATE_INJECTION_RECON_LEADS",
    "TEMPLATE_INJECTION_FIND_SURFACE",
    "TEMPLATE_INJECTION_ORACLES",
    "TEMPLATE_INJECTION_ENGINE_REFERENCE",
    "TEMPLATE_INJECTION_SCANNERS",
    "TEMPLATE_INJECTION_STORED_SINKS",
    "TEMPLATE_INJECTION_OOB_WORKFLOW",
    "TEMPLATE_INJECTION_EXEC_STEP",
    "TEMPLATE_INJECTION_EXEC_OOB",
    "TEMPLATE_INJECTION_RECORD",
    "TEMPLATE_INJECTION_INJECTION_POINT_LEADS",
    "build_template_injection_parts",
    # ORM leak and NoSQL operator injection
    "ORM_NOSQL_TOOLS",
    "ORM_NOSQL_PROOF",
    "ORM_NOSQL_REFERENCE",
    "ORM_NOSQL_SCRIPTED_PROOF",
    "ORM_NOSQL_EXTRACTION",
    "ORM_NOSQL_EXTRACTION_LOGIN",
    "ORM_NOSQL_INJECTION_POINT_LEADS",
    "ACCESS_CONTROL_ORM_NOSQL_POINTER",
    "SQLI_ORM_NOSQL_POINTER",
    "build_orm_nosql_parts",
    "ORM_NOSQL_SAFE_STATE",
    "ORM_NOSQL_SAFE_VALUES",
    # OAuth / OIDC / SAML sign-ins
    "FEDERATED_TOOLS",
    "FEDERATED_BROWSER_FLOW",
    "FEDERATED_REDIRECT_MATRIX",
    "FEDERATED_BROWSER_CHECKS",
    "FEDERATED_SAML_WRAPPING",
    "FEDERATED_TAKEOVER_PROOF",
    "FEDERATED_ACCOUNT_CHANGES",
    "FEDERATED_PROOF",
    "ACCESS_CONTROL_FEDERATED_POINTER",
    "CRYPTO_ATTACK_FEDERATED_POINTER",
    "build_federated_identity_parts",
    # Account takeover: sign-in and recovery flows
    "ACCOUNT_TAKEOVER_TOOLS",
    "ACCOUNT_TAKEOVER_FIND_FLOW",
    "ACCOUNT_TAKEOVER_HELPER",
    "ACCOUNT_TAKEOVER_FLOW_CHECKS",
    "ACCOUNT_TAKEOVER_RESET_FLOW",
    "ACCOUNT_TAKEOVER_CODES",
    "ACCOUNT_TAKEOVER_CODE_LIMIT",
    "ACCOUNT_TAKEOVER_PRE_ACCOUNT",
    "ACCOUNT_TAKEOVER_SECOND_ACCOUNT",
    "ACCOUNT_TAKEOVER_RECORD",
    "ACCESS_CONTROL_ACCOUNT_TAKEOVER_POINTER",
    "CRYPTO_ATTACK_ACCOUNT_TAKEOVER_POINTER",
    "BRUTE_FORCE_ACCOUNT_TAKEOVER_POINTER",
    "build_account_takeover_parts",
    # Race conditions
    "RACE_CONDITION_TOOLS",
    "RACE_CONDITION_METHOD",
    "RACE_CONDITION_PATTERNS",
    "RACE_CONDITION_BURST",
    "RACE_CONDITION_BATCH",
    "RACE_CONDITION_VALUE",
    "RACE_CONDITION_RECORD",
    "ACCESS_CONTROL_RACE_POINTER",
    "build_race_condition_parts",
    # Business logic and payment abuse
    "BUSINESS_LOGIC_TOOLS",
    "BUSINESS_LOGIC_METHOD",
    "BUSINESS_LOGIC_PATTERNS",
    "BUSINESS_LOGIC_PAID_FEATURES",
    "BUSINESS_LOGIC_CART_SCRIPT",
    "BUSINESS_LOGIC_LIMITS",
    "BUSINESS_LOGIC_CAPTCHA",
    "BUSINESS_LOGIC_COMPLETE",
    "BUSINESS_LOGIC_RECORD",
    "ACCESS_CONTROL_BUSINESS_LOGIC_POINTER",
    "build_business_logic_parts",
    # GraphQL, gRPC and webhooks
    "API_PROTOCOL_TOOLS",
    "API_PROTOCOL_PROOF",
    "API_PROTOCOL_SCHEMA_READER",
    "API_PROTOCOL_ADMIN",
    "API_PROTOCOL_MORE_DOORS",
    "API_PROTOCOL_GRPC",
    "API_PROTOCOL_WEBHOOKS",
    "API_PROTOCOL_CHANGES",
    "ACCESS_CONTROL_API_PROTOCOL_POINTER",
    "build_api_protocol_parts",
    "API_PROTOCOL_SAFE_STATE",
    "API_PROTOCOL_SAFE_VALUES",
    # Path Traversal / LFI / RFI
    "PATH_TRAVERSAL_TOOLS",
    "PATH_TRAVERSAL_FILE_DELETE",
    "PATH_TRAVERSAL_FILE_DELETE_OFF",
    "PATH_TRAVERSAL_FILE_DELETE_PROOF",
    "PATH_TRAVERSAL_PHP_WRAPPERS",
    "PATH_TRAVERSAL_OOB_WORKFLOW",
    "PATH_TRAVERSAL_ARCHIVE_EXTRACTION",
    "PATH_TRAVERSAL_PAYLOAD_REFERENCE",
    "PATH_TRAVERSAL_EXPOSED_FILES",
    "PATH_TRAVERSAL_GIT_RECONSTRUCT",
    "PATH_TRAVERSAL_VALIDATE_SECRETS",
    # Unclassified attack path
    "UNCLASSIFIED_EXPLOIT_TOOLS",
    "ACCESS_CONTROL_TOOLS",
    "ACCESS_CONTROL_LIFECYCLE",
    "ACCESS_CONTROL_FAIL_OPEN",
    "ACCESS_CONTROL_STEP_RECORD",
    "ACCESS_CONTROL_ROUTE_EXPOSURE_LEADS",
    "ACCESS_CONTROL_ROUTE_EXPOSURE_BROWSER_LEADS",
    "ACCESS_CONTROL_SAFE_VALUES",
    "ACCESS_CONTROL_SAFE_STATE",
    "PATH_TRAVERSAL_SAFE_VALUES",
    "PATH_TRAVERSAL_SAFE_STATE",
    "HTTP_SMUGGLING_TOOLS",
    "HTTP_SMUGGLING_ZERO_CL_STEP",
    "HTTP_SMUGGLING_EXPECT_STEP",
    "HTTP_SMUGGLING_MUTATION_FUZZING_STEP",
    "HTTP_SMUGGLING_H2_STEP",
    "HTTP_SMUGGLING_CLIENT_SIDE_STEP",
    "HTTP_SMUGGLING_WEB_CACHE_POINTER",
    # Web cache poisoning and deception
    "WEB_CACHE_TOOLS",
    "WEB_CACHE_PROOF",
    "WEB_CACHE_PROBER",
    "WEB_CACHE_INNER_STORE",
    "WEB_CACHE_PRIVATE_PAGE",
    "WEB_CACHE_REFERENCE",
    "build_web_cache_parts",
    "WEB_CACHE_SAFE_STATE",
    "WEB_CACHE_SAFE_VALUES",
    # XML External Entity (XXE) injection
    "XXE_TOOLS",
    "CRYPTO_ATTACK_TOOLS",
    "CRYPTO_ATTACK_AUTHENTICITY",
    "CRYPTO_ATTACK_KEY_REUSE",
    "CRYPTO_ATTACK_SPEC_GAPS",
    "CRYPTO_ATTACK_HASH_POLICY",
    "CRYPTO_ATTACK_HASH_SAMPLE",
    "CRYPTO_ATTACK_TIMING_COMPARE",
    "CRYPTO_ATTACK_RECORD",
    # AI feature of the target
    "LLM_APP_TOOLS",
    "LLM_APP_PROOF",
    "LLM_APP_CONVERSATION",
    "LLM_APP_CLASSES",
    "LLM_APP_RENDERED",
    "LLM_APP_CHANGES",
    "build_llm_application_parts",
    "LLM_APP_SAFE_STATE",
    "LLM_APP_SAFE_VALUES",
    # Cloud IAM
    "CLOUD_IAM_TOOLS",
    "CLOUD_IAM_PROOF",
    "CLOUD_IAM_READER",
    "CLOUD_IAM_OBJECT",
    "SSRF_CLOUD_IAM_POINTER",
    "build_cloud_iam_parts",
    # Parser Differentials
    "PARSER_DIFFERENTIAL_TOOLS",
    "PARSER_DIFFERENTIAL_PROOF",
    "PARSER_DIFFERENTIAL_READER",
    "PARSER_DIFFERENTIAL_LETTERS",
    "PARSER_DIFFERENTIAL_MORE_FORMS",
    "PARSER_DIFFERENTIAL_ACCOUNTS",
    "PARSER_DIFFERENTIAL_REFERENCE",
    "ACCESS_CONTROL_PARSER_DIFFERENTIAL_POINTER",
    "build_parser_differential_parts",
    "PARSER_DIFFERENTIAL_SAFE_STATE",
    "PARSER_DIFFERENTIAL_SAFE_VALUES",
    # Client-Side DOM Attacks
    "CLIENT_SIDE_TOOLS",
    "CLIENT_SIDE_PROOF",
    "CLIENT_SIDE_SCRIPT",
    "CLIENT_SIDE_ANSWER_SOURCE",
    "CLIENT_SIDE_PAGE_STATE",
    "CLIENT_SIDE_REFERENCE",
    "XSS_CLIENT_SIDE_POINTER",
    "build_client_side_parts",
    "CLIENT_SIDE_SAFE_STATE",
    "CLIENT_SIDE_SAFE_VALUES",
    # Cross-Origin Attacks
    "CROSS_ORIGIN_TOOLS",
    "CROSS_ORIGIN_PROOF",
    "CROSS_ORIGIN_KIT",
    "CROSS_ORIGIN_SIGN_IN",
    "CROSS_ORIGIN_FORM_LOOK",
    "CROSS_ORIGIN_FORM_CHANGE",
    "CROSS_ORIGIN_SOCKET",
    "CROSS_ORIGIN_MARKUP",
    "CROSS_ORIGIN_LEAKS",
    "CROSS_ORIGIN_TIMING",
    "CROSS_ORIGIN_LEADS",
    "build_cross_origin_parts",
    "CROSS_ORIGIN_SAFE_STATE",
    "CROSS_ORIGIN_SAFE_VALUES",
    # Post-exploitation
    "POST_EXPLOITATION_TOOLS_STATEFULL",
    "POST_EXPLOITATION_TOOLS_STATELESS",
    # Stealth rules
    "STEALTH_MODE_RULES",
    # Deep Think
    "DEEP_THINK_PROMPT",
    "DEEP_THINK_SECTION",
    "DEEP_THINK_SELF_REQUEST_INSTRUCTION",
    # Function
    "get_phase_tools",
    "resolve_user_skill",
]
