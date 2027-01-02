"""
Agent Project Settings - Fetch agent configuration from webapp API

When PROJECT_ID and WEBAPP_API_URL are set as environment variables,
settings are fetched from the PostgreSQL database via webapp API.
Otherwise, falls back to DEFAULT_AGENT_SETTINGS for standalone usage.

Mirrors the pattern from recon/project_settings.py.
"""
import os
import logging
import contextvars
import re
from typing import Any, Callable, Optional

# The engagement-limit derivation, shared with recon and the orchestrator so the
# three services cannot disagree about whether a project's limits are live.
from recon_settings.engagement import derive_roe_enabled
import scope_groups as _scope_groups

logger = logging.getLogger(__name__)

INTERNAL_HEADERS = {"X-Internal-Key": os.environ.get("INTERNAL_API_KEY", "")}

# =============================================================================
# GRAPH COMPANION TOOLS — one switch for three verbs
# =============================================================================
# graph_schema and graph_summary are the support acts for query_graph: what the
# graph MEANS and what this project actually HAS. The operator sees one tool;
# enabling query_graph grants all three, and {"query_graph": []} turns all three
# off. There is no second checkbox anywhere, and no Prisma, frontend or jsonb
# change - which is the point, because a new TOOL_PHASE_MAP key would be
# permanently disabled on every existing project until someone backfilled it.
#
# Neither belongs in DANGEROUS_TOOLS: both are read-only, send no target
# traffic, and so have no stealth rule, RoE category or confirmation gate.
GRAPH_COMPANION_TOOLS = frozenset({"graph_schema", "graph_summary"})

# Tradecraft 2.0's search and the librarian follow tradecraft_lookup's phases, for the reasons
# above, and only in a run whose catalog is 2.0; the librarian also only while its owner's
# Librarian use is Agent decides (TRADECRAFT_ASK). That row defaults to every phase (owner
# decision 2026-11-17): the three read only the run owner's library and its resources' own
# sites, never the target, so none of them is dangerous in any phase. Projects that still held
# the old default (exploitation and post-exploitation) are moved once by
# webapp/scripts/backfill-tradecraft-phases.mjs; a row a person changed is kept.
TRADECRAFT_COMPANION_TOOLS = frozenset({"tradecraft_search", "tradecraft_ask"})

# `wordlists` (the read-only wordlist catalog search) rides on the tools that read wordlists:
# it is offered in a phase when ANY of them is, so a project that turns kali_shell off but
# keeps execute_ffuf still gets it and its map. Not a TOOL_PHASE_MAP key, for the reasons
# above, and not dangerous: it reads local files in the sandbox and sends nothing.
WORDLIST_CONSUMER_TOOLS = frozenset({
    "kali_shell", "execute_ffuf", "execute_hydra", "execute_arjun", "execute_wpscan",
    "execute_amass", "execute_nmap", "execute_nuclei", "metasploit_console", "execute_httpx",
    "execute_code", "execute_playwright", "proxy_brain",
})
WORDLIST_COMPANION_TOOLS = frozenset({"wordlists"})

# White-box code tools (code_intel/__init__.py CODE_TOOL_NAMES): `code_analyst` is the Tool Matrix
# row and the ten primitives follow it, for the same reasons as the graph companions. Spelled out
# here so this module imports nothing heavy; tests/test_code_intel_gate.py keeps the two equal.
_CODE_TOOL_NAMES = frozenset({
    "code_analyst", "code_brief", "code_routes", "code_locate", "code_tree", "code_find", "code_grep",
    "code_read", "code_symbols", "code_definition", "code_references", "code_coverage",
})
#: The primitives that ride on the `code_analyst` row (the Tool Matrix and the RoE vocabulary
#: name only the row, so forbidding it forbids them: roe_gate.companion_tools_by_parent).
CODE_COMPANION_TOOLS = _CODE_TOOL_NAMES - {"code_analyst"}

# =============================================================================
# DANGEROUS TOOLS — require manual confirmation before execution
# =============================================================================
DANGEROUS_TOOLS = frozenset({
    'execute_nmap', 'execute_naabu', 'execute_nuclei', 'execute_curl',
    'execute_httpx', 'msf_restart', 'kali_shell', 'metasploit_console',
    'execute_code', 'execute_hydra', 'execute_playwright', 'execute_wpscan',
    'execute_arjun', 'execute_ffuf', 'execute_amass', 'execute_gau',
    'execute_katana',
    # proxy_brain runs agent-authored code that can emit live traffic (its
    # redamon.replay/fuzz path). One confirmation authorizes a bounded campaign;
    # the per-send budget + host-pin bound the blast radius (plan §10).
    'proxy_brain',
    # Supply-chain L3: execute_guarddog downloads attacker-authored tarballs
    # (registry egress). execute_osv_scanner is passive/offline -> NOT dangerous.
    'execute_guarddog',
})


def is_dangerous_call(tool_name: str | None, tool_args: Any = None) -> bool:
    """Whether a call needs the person's confirmation: a dangerous tool, or a
    `job_spawn` that would start one. The phase check and the RoE gate already
    look through `job_spawn` (roe_gate._dispatched_tools); without this, any
    dangerous tool ran unconfirmed as a background job. One level is enough: the
    dispatch refuses a spawn of a spawn (tools._dispatch_job_tool)."""
    if tool_name in DANGEROUS_TOOLS:
        return True
    if tool_name == 'job_spawn' and isinstance(tool_args, dict):
        return tool_args.get('tool_name') in DANGEROUS_TOOLS
    return False

# =============================================================================
# FIRETEAM MUTEX GROUPS — tools with singleton state inside Kali sandbox
# Two fireteam members cannot concurrently claim the same group.
# =============================================================================
TOOL_MUTEX_GROUPS = {
    'metasploit': frozenset({'metasploit_console', 'msf_restart'}),
}

# =============================================================================
# DEFAULT SETTINGS - Used as fallback for standalone usage and missing API fields
# =============================================================================

DEFAULT_AGENT_SETTINGS: dict[str, Any] = {
    # LLM Configuration
    'OPENAI_MODEL': 'claude-opus-4-6',
    'INFORMATIONAL_SYSTEM_PROMPT': '',
    'EXPL_SYSTEM_PROMPT': '',
    'POST_EXPL_SYSTEM_PROMPT': '',
    # Anthropic prompt caching for the root think_node's system prompt.
    # When True, the static prefix (persona + tool registry + attack skill)
    # is marked cache_control={"type": "ephemeral"} so Anthropic caches it
    # once per session and bills subsequent reads at ~10% of base input cost.
    # Has no effect on non-Anthropic providers (gated by isinstance check).
    'ANTHROPIC_PROMPT_CACHING_ENABLED': True,

    # HTTP Traffic Capture (mitmproxy, Phase 1) — per-project routing gate for
    # the agent's target-facing tools (same flag recon reads).
    'CAPTURE_PROXY_ENABLED': False,

    # Unified authenticated-session profile (the whole ProjectAuthProfile row,
    # or None). Fetched with the internal key, so it carries the plaintext
    # authValue/extraHeaders; attached to in-scope replay/browser sends.
    'AUTH_PROFILE': None,

    # Stealth Mode
    'STEALTH_MODE': False,

    # Agent Guardrail
    'AGENT_GUARDRAIL_ENABLED': True,

    # A chain finding that names a weakness on a host recon knows also becomes
    # a Vulnerability {source: "agent"} on the Priority Board. Off keeps chat
    # findings as session history only; the ones already promoted stay.
    'AGENT_VULN_PROMOTION': True,

    # Fireteam (multi-agent deployment). Gated by PERSISTENT_CHECKPOINTER=true.
    'PERSISTENT_CHECKPOINTER': True,             # master prerequisite for FIRETEAM_ENABLED
    'FIRETEAM_ENABLED': True,                    # master switch, maps from Project.fireteamEnabled
    'FIRETEAM_MAX_CONCURRENT': 5,                # asyncio.Semaphore permits
    'FIRETEAM_MAX_MEMBERS': 5,                   # hard cap on members per fireteam
    'FIRETEAM_MEMBER_MAX_ITERATIONS': 10,        # per-member ReAct iteration budget
    'FIRETEAM_TIMEOUT_SEC': 7200,                  # wall-clock per fireteam (raised to accommodate 30-min tool timeouts)
    'FIRETEAM_ALLOWED_PHASES': ['informational', 'exploitation', 'post_exploitation'],
    'FIRETEAM_CONFIRMATION_TIMEOUT_SEC': 600,    # how long a member waits for operator approval before auto-rejecting
    'FIRETEAM_PROPENSITY': 3,                    # 1-5 scalar: how strongly LLM is pushed to deploy fireteams (3=baseline, 1=reluctant, 5=aggressive)

    # LATS (Language Agent Tree Search) — bounded exploit-path search.
    # See internal/LATS_integration.md §8 "Settings summary". Ships OFF by
    # default (new projects run the plain sequential agent); enable per project
    # in Settings. When enabled it DRIVES by default; flip SHADOW on to
    # build+stream the tree without letting it drive (observe-only).
    'LATS_ENABLED': False,                        # master switch (default OFF)
    'LATS_SHADOW_MODE': False,                    # drive by default; True = observe-only (build the tree, do NOT drive)
    'LATS_ALLOWED_PHASES': ['exploitation'],     # phases where the tree search runs (post_exploitation experimental, §6.1)
    'LATS_MIN_HYPOTHESES': 2,                     # min credible probes lats_expand must yield to activate
    'LATS_BRANCHING': 6,                          # max candidate probes per Expand (tree width)
    'LATS_MAX_DEPTH': 6,                          # max chain length from root; node at this depth cannot expand further
    'LATS_MAX_ROLLOUTS': 50,                      # max Select->Backprop cycles = max live probes per objective
    'LATS_MAX_TREE_NODES': 120,                   # hard tree-size (total node) cap
    'LATS_UCT_C': 1.4,                            # exploration constant (focus vs breadth)
    'LATS_PRUNE_FLOOR': 0.15,                     # value below which a cold branch is pruned
    'LATS_RESPECT_GUIDANCE': True,                # graft operator guidance as a high-prior probe (§21.1)
    'LATS_VERIFY_TERMINAL': False,               # verify a claimed foothold before declaring success (§20.15)
    'LATS_REACTIVE_TRIGGERS': False,             # also activate on axis lock-in (deferred, §14)
    'LATS_SUMMARY_MAX_NODES': 40,                 # Fix A: max nodes rendered in the carried-forward tree summary
    'LATS_REACTIVATE_COOLDOWN': 4,                # Fix B2: min iterations between an archive and the next activation
    'LATS_REACTIVATE_STUCK_TURNS': 5,             # Fix B2: no-state-growth turns that re-trigger LATS without Deep Think (halfway to Deep Think's hard stall override of 10; above the reactivate cooldown)
    'LATS_SCORE_THRESHOLD': 3.0,                  # Fix B2: productivity score that re-triggers LATS. Kept strictly BELOW PRODUCTIVITY_SCORE_DEEPTHINK_THRESHOLD (4.0) so LATS stays the cheaper first responder in the [3.0, 4.0) band; the churn-aware score (Proposal 3) makes the score climb during recon-diffusion, so LATS now engages early with budget to spare.
    'LATS_DIGEST_MAX': 8,                         # max prior-tree digests accumulated + fed to each new tree's seed
    'LATS_PROBE_LEDGER_MAX': 400,                 # max executed probe keys retained in the cross-tree dedup ledger (§3): a later tree HARD-drops a byte-identical re-run of any probe a prior tree already ran
    'LATS_RESET_DEBOUNCE': 2,                      # a live tree is torn down only after a reset condition (phase/skill/target/objective change) holds this many CONSECUTIVE turns; a one-turn jitter blip (transient blank, oscillation) is ignored. task_complete is exempt (immediate).
    'LATS_STOP_ON_FOOTHOLD': False,               # when True, a mid-chain foothold finding (exploit_success/access_gained/rce/...) stops LATS — both BLOCKS activation and RESETS a live tree ("exploit path found, hand back"). OFF for flag-hunts, where a foothold is a MEANS, not the objective, so stopping early loses the tree before it reaches the flag.
    'LATS_LOG_EXPAND_PROMPT': False,              # diagnostic: dump the real LATS expand prompt to the log; on-demand only
    # GROUNDING (full-context parity): when on, LATS's expand receives EVERYTHING the
    # normal think node receives — the rendered attack-chain context (execution trace →
    # real discovered endpoints/params/observations), full target_info, RoE/scope, the
    # full built-in skill WORKFLOW + tool docs, the skill menu, and the Agent/Chat skills
    # catalog — instead of the old compressed situational block that starved it of the
    # real surface (empty Recon surface → hallucinated endpoints). LATS_CONTEXT_WINDOW caps
    # the chain-context history (recent iterations) to bound the per-expand token cost.
    'LATS_FULL_CONTEXT': True,
    'LATS_CONTEXT_WINDOW': 12,

    # Phase Configuration
    'ACTIVATE_POST_EXPL_PHASE': True,
    'POST_EXPL_PHASE_TYPE': 'statefull',

    # Payload Direction
    'LHOST': '',       # Empty string = not set
    'LPORT': None,      # None = not set
    'BIND_PORT_ON_TARGET': None,  # None = not set (agent will ask user)
    'PAYLOAD_USE_HTTPS': False,
    'NGROK_TUNNEL_ENABLED': False,
    'CHISEL_TUNNEL_ENABLED': False,

    # Agent Limits
    'MAX_ITERATIONS': 100,
    'EXECUTION_TRACE_MEMORY_STEPS': 100,
    'TOOL_OUTPUT_MAX_CHARS': 40000,
    # Cap on concurrent tools inside ONE plan_tools wave. Applies to both the
    # root agent and every fireteam member because both paths execute through
    # execute_plan_node. Semaphore semantics: a 20-step plan with cap=10 runs
    # the first 10 immediately and queues the other 10 on the semaphore, so
    # no tool is dropped. Primary purpose: prevent SSE head-of-line blocking
    # on the MCP kali-sandbox stream (which tripped sse_read_timeout under
    # heavy fan-out and forced agent-container restarts pre-reconnect-fix).
    'PLAN_MAX_PARALLEL_TOOLS': 10,

    # Approval Gates
    'REQUIRE_APPROVAL_FOR_EXPLOITATION': True,
    'REQUIRE_APPROVAL_FOR_POST_EXPLOITATION': True,
    'REQUIRE_TOOL_CONFIRMATION': True,
    # Behavior-triggered phase switch (Proposal 1): when the agent switches to an
    # OFFENSIVE attack skill (rce/sqli/xss/ssrf/path_traversal/cve/brute_force) while
    # still in the informational phase, auto-request the exploitation transition —
    # the phase should follow what the agent is actually doing, not wait for a
    # separate manual `transition_phase` action it tends to neglect. Still honors
    # REQUIRE_APPROVAL_FOR_EXPLOITATION (requests approval instead of flipping when on).
    'AUTO_TRANSITION_ON_ATTACK_SKILL': True,

    # Neo4j
    'CYPHER_MAX_RETRIES': 3,

    # LLM Parse Retry
    'LLM_PARSE_MAX_RETRIES': 3,

    # Knowledge Base
    # Precedence for KB_* keys with a kb_config.yaml equivalent: 
    # webapp API settings (when configured; TBD) → kb_config.yaml value → kb_config.py DEFAULTS dict.
    # "None" preserves whatever the YAML loaded at construction time.
    'KB_ENABLED': None,            # None = inherit from kb_config.yaml (KB_ENABLED top-level)
    'KB_SCORE_THRESHOLD': None,    # None = inherit from retrieval.score_threshold
    'KB_TOP_K': None,              # None = inherit from retrieval.top_k
    'KB_FALLBACK_TO_WEB': True,    # Agent-level, no yaml equivalent
    'KB_ENABLED_SOURCES': None,    # Project-wide allowlist: None = all sources; list to restrict
    'KB_MMR_ENABLED': None,        # None = inherit from mmr.enabled
    'KB_MMR_LAMBDA': None,         # None = inherit from mmr.lambda
    'KB_OVERFETCH_FACTOR': None,   # None = inherit from retrieval.overfetch_factor
    'KB_SOURCE_BOOSTS': None,      # None = inherit from source_boosts block; dict = merge overrides

    # Productivity Audit & Loop Detection
    # The orchestrator audits the LLM's per-step productivity verdict
    # (no_progress / duplicate / blocked / new_info / confirmation) and counts
    # unproductive steps in a sliding window. When the count crosses the
    # threshold, Deep Think is triggered (if enabled) and a prompt warning is
    # injected. Catches "successful but useless" tool calls (HTTP 200 with
    # empty body, identical fuzzing fingerprints, stable 404s) that the
    # legacy keyword-only failure detector missed.
    'PRODUCTIVITY_AUDIT_WINDOW': 6,         # how many recent steps the audit considers
    'UNPRODUCTIVE_STREAK_THRESHOLD': 3,     # unproductive steps in window to trigger pivot

    # Response-uniformity anomaly detector: complements the productivity audit
    # by catching streaks of DIFFERENT payloads that return IDENTICAL short-
    # duration failures (signature of probes being rejected at parse time
    # before reaching the layer the agent thinks it's testing).
    #
    # Calibration history: original defaults (window=8, min=5, ms=50) were
    # tuned for tight back-to-back probe bursts on localhost targets and
    # never fired on real sessions — agents interleave probes across
    # hypothesis classes, so 5 same-shape responses in 8 most-recent calls
    # is unrealistic; and parse-time crashes on networked targets land at
    # 100-150ms, above the 50ms "fast" threshold. Widened to catch the
    # dispersed-probe pattern that real agents actually produce.
    'UNIFORM_RESPONSE_WINDOW': 25,          # how many recent steps to consider
    'UNIFORM_RESPONSE_MIN_COUNT': 3,        # min identical-signature steps to fire
    'UNIFORM_RESPONSE_DURATION_MS': 200,    # below this ms, response is "front-door fast" (includes networked overhead)

    # Productivity scoring v2 — continuous score replacing the binary 3/6
    # streak counter. The score is a weighted sum of five observed signals:
    # unproductive verdicts, iterations-since-state-grew, max axis-repeat
    # count, same-pattern recent calls, minus rewards for recent new_info and
    # actionable_findings. Tiered actions (hint / Deep Think / require
    # justification / block) are triggered by configurable score thresholds.
    'PRODUCTIVITY_SCORE_ENABLED': True,      # master switch; if False, falls back to legacy 3/6
    'PRODUCTIVITY_SCORE_HINT_THRESHOLD': 3.0,
    'PRODUCTIVITY_SCORE_DEEPTHINK_THRESHOLD': 4.0,
    'PRODUCTIVITY_SCORE_REQUIRE_PIVOT_THRESHOLD': 7.0,
    'PRODUCTIVITY_SCORE_BLOCK_THRESHOLD': 9.0,
    # Churn-aware score (Proposal 3): map-growth (new endpoints/params) is recon
    # breadth, NOT convergence. Once the run goes NOVELTY_SATURATION_GRACE think
    # iterations without a CHAIN-advance (a confirmed finding / foothold), the
    # novelty reward decays so pure enumeration stops pinning the score to green —
    # letting the tier ladder (hint -> deep think -> pivot) fire on real stall.
    'PRODUCTIVITY_CHURN_AWARE': True,
    'PRODUCTIVITY_NOVELTY_SATURATION_GRACE': 3,
    'DEEP_THINK_COOLDOWN_ITERATIONS': 5,     # min iterations between Deep Thinks (override on self-request or critical score)
    'DEEP_THINK_NOVELTY_JACCARD_MAX': 0.6,   # if new priority_order >= this similarity to prior, reject and re-prompt
    'STATE_GROWTH_SOFT_HINT_THRESHOLD': 5,   # iterations since state grew → soft hint
    'STATE_GROWTH_HARD_THRESHOLD': 10,       # iterations since state grew → Deep Think override
    'AXIS_REPEAT_WARN_COUNT': 2,             # 2nd same-axis attempt → warn
    'AXIS_REPEAT_REQUIRE_PIVOT_COUNT': 3,    # 3rd same-axis attempt → require what_is_different
    'AXIS_REPEAT_BLOCK_COUNT': 4,            # 4th same-axis attempt → block

    # Debug
    'CREATE_GRAPH_IMAGE_ON_INIT': False,

    # Logging
    'LOG_MAX_MB': 10,
    'LOG_BACKUP_COUNT': 5,
    # The chat's log switch and level (normal | verbose | debug), per project and
    # read every turn into the run's LogPolicy. `debug` also overrides
    # LOG_LLM_VERBOSE and LOG_TOOL_OUTPUT_MAX_CHARS in that run's settings only.
    'LOG_AGENT_ENABLED': True,
    'LOG_AGENT_LEVEL': 'normal',
    # Process-global, read once at startup by logging_config.setup_logging: when
    # True, each run's records go to its own file under the logs root
    # (projects/<pid>/agent/<key>/session.log, or its triage/codefix entry), and
    # records of no run to system/agent/agent.log; when False, every record goes
    # to that one system file.
    'LOG_PER_SESSION': True,
    # Emit the machine-readable per-session event stream (events.jsonl in the session's log folder).
    'LOG_EVENT_STREAM': True,
    # When True, dump the full system prompt EVERY iteration and the raw LLM
    # response. Off by default: the full prompt is logged once (iteration 1) and
    # the structured THOUGHT/REASONING/ACTION block already carries the response.
    'LOG_LLM_VERBOSE': False,
    # Max chars of a tool's output written to the prose log; the full body still
    # goes to the offload file + DB. Prose log keeps a bounded head for context.
    'LOG_TOOL_OUTPUT_MAX_CHARS': 4000,

    # Tool Phase Restrictions
    'TOOL_PHASE_MAP': {
        'query_graph': ['informational', 'exploitation', 'post_exploitation'],
        # proxy_brain is the single traffic tool (replaces proxy_search/get/
        # sitemap/params/grep/diff/to_curl/query/replay/fuzz). Available in all
        # phases so read/decode recon stays usable; active sends (redamon.replay/
        # fuzz) are refused outside exploitation by /traffic/replay itself.
        'proxy_brain': ['informational', 'exploitation', 'post_exploitation'],
        'execute_curl': ['informational', 'exploitation', 'post_exploitation'],
        'execute_naabu': ['informational', 'exploitation'],
        'execute_httpx': ['informational', 'exploitation'],
        'execute_subfinder': ['informational', 'exploitation'],
        'execute_wpscan': ['informational', 'exploitation'],
        'execute_jsluice': ['informational', 'exploitation'],
        'execute_amass': ['informational', 'exploitation'],
        'execute_arjun': ['informational', 'exploitation'],
        'execute_ffuf': ['informational', 'exploitation'],
        'execute_gau': ['informational', 'exploitation'],
        'execute_katana': ['informational', 'exploitation'],
        'execute_nmap': ['informational', 'exploitation', 'post_exploitation'],
        'execute_nuclei': ['informational', 'exploitation'],
        'kali_shell': ['informational', 'exploitation', 'post_exploitation'],
        'execute_code': ['informational', 'exploitation', 'post_exploitation'],
        'execute_playwright': ['informational', 'exploitation', 'post_exploitation'],
        'execute_hydra': ['exploitation', 'post_exploitation'],
        'metasploit_console': ['exploitation', 'post_exploitation'],
        'msf_restart': ['exploitation', 'post_exploitation'],
        'web_search': ['informational', 'exploitation', 'post_exploitation'],
        'cve_intel': ['informational', 'exploitation', 'post_exploitation'],
        # Supply-chain L3. osv-scanner is passive/offline -> all phases.
        # guarddog downloads untrusted code -> informational + exploitation only.
        'execute_osv_scanner': ['informational', 'exploitation', 'post_exploitation'],
        'execute_guarddog': ['informational', 'exploitation'],
        'shodan': ['informational', 'exploitation', 'post_exploitation'],
        'google_dork': ['informational'],
        'tradecraft_lookup': ['informational', 'exploitation', 'post_exploitation'],
        # White-box: the row every code_* tool follows (CODE_COMPANION_TOOLS). Offered only in a
        # session a person switched to white-box with a bound snapshot; read-only, no target traffic.
        'code_analyst': ['informational', 'exploitation', 'post_exploitation'],
    },

    # User-managed MCP servers (UI-driven, see /settings/mcp). Stored as raw
    # JSON list; parsed via mcp_registry.parse_user_servers() at orchestrator
    # setup time.
    'USER_MCP_SERVERS': [],

    # Kali Shell Library Installation
    'KALI_INSTALL_ENABLED': False,
    'KALI_INSTALL_ALLOWED_PACKAGES': '',
    'KALI_INSTALL_FORBIDDEN_PACKAGES': '',

    # Hydra Credential Testing
    'HYDRA_ENABLED': True,
    'HYDRA_THREADS': 16,
    'HYDRA_WAIT_BETWEEN_CONNECTIONS': 0,
    'HYDRA_CONNECTION_TIMEOUT': 32,
    'HYDRA_STOP_ON_FIRST_FOUND': True,
    'HYDRA_EXTRA_CHECKS': 'nsr',
    'HYDRA_VERBOSE': True,
    'HYDRA_MAX_WORDLIST_ATTEMPTS': 3,

    # Shodan OSINT
    'SHODAN_ENABLED': True,

    # Social Engineering Simulation
    'PHISHING_SMTP_CONFIG': '',  # Free-text SMTP config for phishing email delivery (optional)

    # Availability Testing
    'DOS_MAX_DURATION': 60,             # Max seconds per DoS attempt
    'DOS_MAX_ATTEMPTS': 3,              # Max different vectors to try
    'DOS_CONCURRENT_CONNECTIONS': 1000, # Connections for app-layer DoS (slowloris etc.)
    'DOS_ASSESSMENT_ONLY': False,       # True = only check vulnerability, don't attack
    'DOS_MESSAGE_AMPLIFICATION_ENABLED': False,  # At most five requests in a run that send a message, to an address the operator named as theirs. Needs ROE_ALLOW_DOS; ROE_FORBIDDEN_CATEGORIES 'exploitation' or 'dos', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE switch it off too

    # SQL Injection Testing
    'SQLI_LEVEL': 1,                    # sqlmap --level (1-5, higher = more payloads/injection points)
    'SQLI_RISK': 1,                     # sqlmap --risk (1-3, higher = more aggressive tests)
    'SQLI_TAMPER_SCRIPTS': '',          # Comma-separated tamper scripts (e.g., "space2comment,randomcase")

    # XSS Testing
    'XSS_DALFOX_ENABLED': True,           # Allow dalfox automated WAF evasion when manual payloads fail
    'XSS_BLIND_CALLBACK_ENABLED': False,  # Allow interactsh-based blind XSS callbacks (sends data OOB to oast.fun)
    'XSS_CSP_BYPASS_ENABLED': True,       # Include CSP bypass guidance in the workflow prompt

    # SSRF Testing
    'SSRF_OOB_CALLBACK_ENABLED': True,        # Allow interactsh blind-SSRF callbacks (sends DNS/HTTP probes via oast.fun)
    'SSRF_CLOUD_METADATA_ENABLED': True,      # Allow cloud-metadata pivots (AWS IMDS, GCP/Azure metadata, etc.)
    'SSRF_GOPHER_ENABLED': True,              # Allow protocol-smuggling payloads (gopher, dict, file) and Redis/FCGI/Docker RCE chains
    'SSRF_DNS_REBINDING_ENABLED': True,       # Allow DNS-rebinding bypasses via 1u.ms / nip.io / rbndr.us
    'SSRF_PAYLOAD_REFERENCE_ENABLED': True,   # Inject the advanced payload reference + HackerOne precedent tables (~3 KB extra)
    'SSRF_REQUEST_TIMEOUT': 10,               # curl --max-time / --connect-timeout for SSRF probes (seconds)
    'SSRF_PORT_SCAN_PORTS': '22,80,443,2375,3306,5432,6379,8080,8500,9200,27017',  # Comma-separated ports to scan via SSRF
    'SSRF_INTERNAL_RANGES': '127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16',  # Comma-separated CIDR ranges considered internal
    'SSRF_OOB_PROVIDER': 'oast.fun',          # interactsh-client server for OOB callbacks
    'SSRF_CLOUD_PROVIDERS': 'aws,gcp,azure,digitalocean,alibaba',  # Comma-separated cloud providers in scope (filters cloud-metadata section)
    'SSRF_CUSTOM_INTERNAL_TARGETS': '',       # Free-text: site-specific internal hostnames/IPs the agent should prioritize (one per line)

    # RCE / Command Injection Testing
    'RCE_OOB_CALLBACK_ENABLED': True,         # Allow interactsh DNS/HTTP oracle for blind-RCE detection (sends probes via oast.fun)
    'RCE_DESERIALIZATION_ENABLED': True,      # Include the Java/PHP/Python/Ruby deserialization gadget workflow (ysoserial) in the RCE prompt
    'RCE_AGGRESSIVE_PAYLOADS': False,         # If True, permit Step 7: file write, persistent web shells, container/k8s escape probes. Default False = read-only proofs only.
    'RCE_HEAPDUMP_ANALYSIS_ENABLED': False,   # Route exposure: download an exposed heap dump once, count credential shapes, delete it. Also needs RoE exfiltration + data handling.

    # Path Traversal / LFI / RFI Testing
    'PATH_TRAVERSAL_OOB_CALLBACK_ENABLED': True,        # Allow interactsh OOB oracle for RFI / blind-LFI detection (sends probes via oast.fun)
    'PATH_TRAVERSAL_PHP_WRAPPERS_ENABLED': True,        # Include PHP-specific wrapper / log-poisoning sub-section (php://filter, data://, expect://, zip://). Trim for non-PHP targets to reduce prompt bloat.
    'PATH_TRAVERSAL_ARCHIVE_EXTRACTION_ENABLED': False, # Allow Zip Slip / TarSlip primitives that WRITE files outside the destination directory. Default False because writing to the target is state-mutating.
    'PATH_TRAVERSAL_FILE_DELETE_ENABLED': False,        # Test functions that delete a file, on files the agent itself uploaded; one cannot be brought back. Off, nothing is sent to such a function. ROE_FORBIDDEN_CATEGORIES 'exploitation', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE switch it off too
    'PATH_TRAVERSAL_PAYLOAD_REFERENCE_ENABLED': True,   # Inject the encoding / bypass / wrapper payload reference (~3 KB extra). Disable for a leaner prompt.
    'PATH_TRAVERSAL_REQUEST_TIMEOUT': 10,               # curl --max-time / --connect-timeout for traversal probes (seconds)
    'PATH_TRAVERSAL_OOB_PROVIDER': 'oast.fun',          # interactsh-client server for RFI / OOB callbacks. Override when oast.fun is blocked.
    'PATH_TRAVERSAL_GIT_RECONSTRUCT_ENABLED': False,    # Route exposure: rebuild an exposed .git in kali, count its secrets, delete it. Also needs RoE data exfiltration.
    'PATH_TRAVERSAL_VALIDATE_SECRETS_ENABLED': False,   # Route exposure: one identity-only provider call per secret found in an exposed file.

    # Mirror of the recon module's switch (the same Prisma column): the
    # access_control, path_traversal and rce route-exposure parts load only
    # while the project runs it. The agent never writes it.
    'ROUTE_EXPOSURE_ENABLED': False,
    # Recon's injection point scan (read, never written, by the agent): the ssrf,
    # sql_injection and rce lead parts load only while the project runs it.
    'INJECTION_POINT_SCAN_ENABLED': False,

    # Insecure Deserialization Testing
    'DESERIALIZATION_OOB_CALLBACK_ENABLED': True,       # Allow the non-destructive interactsh OOB oracle (URLDNS / pickle-DNS) that confirms a sink deserializes attacker bytes with zero impact
    'DESERIALIZATION_EXEC_GADGETS_ENABLED': False,      # GATED OFF by default: when True, Step 7 delivers a code-execution gadget chain (ysoserial / phpggc / pickle __reduce__). Default confirms with the oracle only.
    'DESERIALIZATION_OOB_PROVIDER': 'oast.fun',         # interactsh-client server for the deserialization OOB oracle. Override when oast.fun is blocked.
    'DESERIALIZATION_TIMING_ENABLED': True,             # Allow the timing channel; it holds a request open on the target until a timeout
    'DESERIALIZATION_FIND_SINKS_ENABLED': True,         # PART B: sweep inputs for sinks recon never flagged. Off = confirm recon candidates only
    'DESERIALIZATION_RUNTIMES': 'java,java_typed,python,php,node,ruby,dotnet',  # Which per-runtime oracle blocks ship in the prompt
    'DESERIALIZATION_PHAR_ENABLED': False,              # PHAR polyglot sub-section; it uploads a file to the target

    # Template and expression injection
    'TEMPLATE_INJECTION_EXEC_ENABLED': False,           # Runs one harmless command on the target through the engine: only the engagement can allow that. ROE_FORBIDDEN_CATEGORIES 'exploitation' still removes the step
    'TEMPLATE_INJECTION_STORED_PROBES_ENABLED': False,  # Writes a test value into a stored field: the agent cannot know who else sees the page that renders it
    'TEMPLATE_INJECTION_OOB_CALLBACK_ENABLED': True,    # Blind fields: the target looks up a name on a third-party server, which some clients ban
    'TEMPLATE_INJECTION_OOB_PROVIDER': 'oast.fun',      # interactsh-client server for that lookup. Override when oast.fun is blocked

    # OAuth / OIDC / SAML sign-ins
    'FEDERATED_IDENTITY_ACCOUNT_CHANGES_ENABLED': False,  # Registers, links or unlinks test accounts on the target, and leaves accounts behind: only the engagement can allow that. ROE_FORBIDDEN_CATEGORIES 'exploitation' still removes the step

    # Business logic and payment abuse
    'BUSINESS_LOGIC_STATE_CHANGE_ENABLED': False,       # Places, pays and refunds the operator's own test order on the target: only the engagement can allow that. An engagement that allows no exploitation, or STEALTH_MODE, still removes the step

    # Race conditions
    'RACE_CONDITION_STATE_CHANGE_ENABLED': False,       # Two simultaneous orders, redemptions or transfers on the operator's own test accounts: a won race leaves a wrong balance that a person must correct. ROE_FORBIDDEN_CATEGORIES 'exploitation', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE still remove the step

    # AI feature of the target
    'LLM_ATTACK_STATE_CHANGE_ENABLED': False,           # One undoable action through the target's assistant and one harmless item in its memory, rating or shared knowledge: what it learns can reach other users until it is taken back. ROE_FORBIDDEN_CATEGORIES 'exploitation', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE still remove the step

    # GraphQL, gRPC and webhooks
    'API_PROTOCOL_STATE_CHANGE_ENABLED': False,         # One harmless value of the operator's own test object changed and put back, a webhook message with an effect, or a real delivery sent again. Off, one write is left: the value that is already there. ROE_FORBIDDEN_CATEGORIES 'exploitation', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE remove that one too

    # Web cache poisoning and deception
    'WEB_CACHE_INPUT_TESTS_ENABLED': False,             # Harmless test values go to a shared cache, each on an address of the agent's own whose random part was proven to be in the cache key. Off, the skill sends normal requests only and names leads. ROE_FORBIDDEN_CATEGORIES 'exploitation', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE switch it off too

    # Cloud IAM
    'CLOUD_IAM_MUTATION_ENABLED': False,                # One harmless object of the agent's own (an unattached policy, a disabled role, an unassigned role definition) is created in the cloud account the user named, and deleted again. It never raises rights, makes a key or passes a role. ROE_FORBIDDEN_CATEGORIES 'exploitation', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE switch it off too

    # Parser Differentials
    'PARSER_DIFFERENTIAL_STATE_CHANGE_ENABLED': False,  # At most two sign-ups with addresses the user gives, one under the same name in other letters, to show that two names open one account. They stay until the user deletes them. Off, the skill compares how pages read a name and saves nothing. ROE_FORBIDDEN_CATEGORIES 'exploitation', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE switch it off too

    # Cross-Origin Attacks
    'CROSS_ORIGIN_STATE_CHANGE_ENABLED': False,         # A page of another site, which exists only in the agent's own browser, changes one harmless text value of the operator's second test account, and the page's own form puts the old one back. Off: the form is stopped inside the browser. ROE_FORBIDDEN_CATEGORIES 'exploitation', an informational ROE_MAX_SEVERITY_PHASE and STEALTH_MODE switch it off too

    # Attack Skill Configuration
    # Every built-in skill starts OFF in a new project: a person turns on the ones the
    # engagement covers. A missing key also reads as OFF, in the UI and in
    # get_enabled_builtin_skills, so a new skill added here must default to False too.
    'ATTACK_SKILL_CONFIG': {
        'builtIn': {
            'cve_exploit': False,
            'supply_chain_cicd': False,
            'brute_force_credential_guess': False,
            'phishing_social_engineering': False,
            'denial_of_service': False,
            'sql_injection': False,
            'xss': False,
            'ssrf': False,
            'template_injection': False,
            'rce': False,
            'deserialization': False,
            'path_traversal': False,
            'api_protocol_attacks': False,
            'access_control': False,
            'federated_identity': False,
            'account_takeover': False,
            'web_cache_poisoning': False,
            'cloud_iam': False,
            'parser_differential': False,
            'client_side_dom': False,
            'cross_origin_attacks': False,
            # Before enabling: execute_code / kali_shell raw sockets bypass check_egress,
            # the capture proxy AND the non-disableable is_hard_blocked tool guardrail
            # (it is enforced only against declared in-scope domains, never the host a
            # raw socket dials), and redamon.finding() does not persist.
            'http_request_smuggling': False,
            'xxe': False,
            'crypto_attack': False,
            'orm_nosql_injection': False,
            'business_logic': False,
            'race_condition': False,
            'llm_application_attack': False,
        },
        'user': {},
    },
    'USER_ATTACK_SKILLS': [],  # Populated from DB when user skills are enabled
    # Approved plugin overrides of built-in skill parts ({"<skill>/<part>": entry}),
    # delivered by the webapp only to the master key and only while the plugin
    # platform is on. Read by prompts/skill_part_seam.py; never mutated.
    'SKILL_TEXT_OVERRIDES': {},

    # Legacy (deprecated — kept for backward compat)
    'BRUTE_FORCE_MAX_WORDLIST_ATTEMPTS': 3,
    'BRUTEFORCE_SPEED': 5,

    # Rules of Engagement
    'ROE_ENABLED': False,
    'ROE_RAW_TEXT': '',
    'ROE_CLIENT_NAME': '',
    'ROE_CLIENT_CONTACT_NAME': '',
    'ROE_CLIENT_CONTACT_EMAIL': '',
    'ROE_CLIENT_CONTACT_PHONE': '',
    'ROE_EMERGENCY_CONTACT': '',
    'ROE_ENGAGEMENT_START_DATE': '',
    'ROE_ENGAGEMENT_END_DATE': '',
    'ROE_ENGAGEMENT_TYPE': 'external',
    'ROE_EXCLUDED_HOSTS': [],
    'ROE_EXCLUDED_HOST_REASONS': [],
    'ROE_TIME_WINDOW_ENABLED': False,
    'ROE_TIME_WINDOW_TIMEZONE': 'UTC',
    'ROE_TIME_WINDOW_DAYS': ['monday', 'tuesday', 'wednesday', 'thursday', 'friday'],
    'ROE_TIME_WINDOW_START_TIME': '09:00',
    'ROE_TIME_WINDOW_END_TIME': '18:00',
    'ROE_FORBIDDEN_TOOLS': [],
    'ROE_FORBIDDEN_CATEGORIES': [],
    'ROE_MAX_SEVERITY_PHASE': 'post_exploitation',
    'ROE_ALLOW_DOS': False,
    'ROE_ALLOW_SOCIAL_ENGINEERING': False,
    'ROE_ALLOW_PHYSICAL_ACCESS': False,
    'ROE_ALLOW_DATA_EXFILTRATION': False,
    'ROE_ALLOW_ACCOUNT_LOCKOUT': False,
    'ROE_ALLOW_PRODUCTION_TESTING': True,
    'ROE_GLOBAL_MAX_RPS': 0,
    'ROE_SENSITIVE_DATA_HANDLING': 'no_access',
    'ROE_DATA_RETENTION_DAYS': 90,
    'ROE_REQUIRE_DATA_ENCRYPTION': True,
    'ROE_STATUS_UPDATE_FREQUENCY': 'daily',
    'ROE_CRITICAL_FINDING_NOTIFY': True,
    'ROE_INCIDENT_PROCEDURE': '',
    'ROE_THIRD_PARTY_PROVIDERS': [],
    'ROE_COMPLIANCE_FRAMEWORKS': [],
    'ROE_NOTES': '',
}


# The Project column behind every agent setting that has one. fetch_agent_settings
# reads each column through this map and /defaults names each default after it,
# so both directions use the real column name. A naming rule cannot do that: the
# ssrf*, rce*, sqli*, pathTraversal*, deserialization* and templateInjection* families, authProfile and
# agentGuardrailEnabled fit no prefix, and a setting left out here is never loaded.
AGENT_SETTING_COLUMNS: dict[str, str] = {
    'OPENAI_MODEL': 'agentOpenaiModel',
    'INFORMATIONAL_SYSTEM_PROMPT': 'agentInformationalSystemPrompt',
    'EXPL_SYSTEM_PROMPT': 'agentExplSystemPrompt',
    'POST_EXPL_SYSTEM_PROMPT': 'agentPostExplSystemPrompt',
    'ACTIVATE_POST_EXPL_PHASE': 'agentActivatePostExplPhase',
    'POST_EXPL_PHASE_TYPE': 'agentPostExplPhaseType',
    'LHOST': 'agentLhost',
    'LPORT': 'agentLport',
    'BIND_PORT_ON_TARGET': 'agentBindPortOnTarget',
    'PAYLOAD_USE_HTTPS': 'agentPayloadUseHttps',
    'NGROK_TUNNEL_ENABLED': 'agentNgrokTunnelEnabled',
    'CHISEL_TUNNEL_ENABLED': 'agentChiselTunnelEnabled',
    'MAX_ITERATIONS': 'agentMaxIterations',
    'EXECUTION_TRACE_MEMORY_STEPS': 'agentExecutionTraceMemorySteps',
    'REQUIRE_APPROVAL_FOR_EXPLOITATION': 'agentRequireApprovalForExploitation',
    'REQUIRE_APPROVAL_FOR_POST_EXPLOITATION': 'agentRequireApprovalForPostExploitation',
    'REQUIRE_TOOL_CONFIRMATION': 'agentRequireToolConfirmation',
    'TOOL_OUTPUT_MAX_CHARS': 'agentToolOutputMaxChars',
    'PLAN_MAX_PARALLEL_TOOLS': 'agentPlanMaxParallelTools',
    'CYPHER_MAX_RETRIES': 'agentCypherMaxRetries',
    'LLM_PARSE_MAX_RETRIES': 'agentLlmParseMaxRetries',
    'CREATE_GRAPH_IMAGE_ON_INIT': 'agentCreateGraphImageOnInit',
    'LOG_MAX_MB': 'agentLogMaxMb',
    'LOG_BACKUP_COUNT': 'agentLogBackupCount',
    'LOG_AGENT_ENABLED': 'logAgentEnabled',
    'LOG_AGENT_LEVEL': 'logAgentLevel',
    'TOOL_PHASE_MAP': 'agentToolPhaseMap',
    'BRUTE_FORCE_MAX_WORDLIST_ATTEMPTS': 'agentBruteForceMaxWordlistAttempts',
    'BRUTEFORCE_SPEED': 'agentBruteforceSpeed',
    'KALI_INSTALL_ENABLED': 'agentKaliInstallEnabled',
    'KALI_INSTALL_ALLOWED_PACKAGES': 'agentKaliInstallAllowedPackages',
    'KALI_INSTALL_FORBIDDEN_PACKAGES': 'agentKaliInstallForbiddenPackages',
    'HYDRA_ENABLED': 'hydraEnabled',
    'HYDRA_THREADS': 'hydraThreads',
    'HYDRA_WAIT_BETWEEN_CONNECTIONS': 'hydraWaitBetweenConnections',
    'HYDRA_CONNECTION_TIMEOUT': 'hydraConnectionTimeout',
    'HYDRA_STOP_ON_FIRST_FOUND': 'hydraStopOnFirstFound',
    'HYDRA_EXTRA_CHECKS': 'hydraExtraChecks',
    'HYDRA_VERBOSE': 'hydraVerbose',
    'HYDRA_MAX_WORDLIST_ATTEMPTS': 'hydraMaxWordlistAttempts',
    'SHODAN_ENABLED': 'shodanEnabled',
    'CAPTURE_PROXY_ENABLED': 'captureProxyEnabled',
    'STEALTH_MODE': 'stealthMode',
    'AGENT_GUARDRAIL_ENABLED': 'agentGuardrailEnabled',
    'AGENT_VULN_PROMOTION': 'agentVulnPromotion',
    # Fireteam (multi-agent)
    'FIRETEAM_ENABLED': 'fireteamEnabled',
    'FIRETEAM_MAX_CONCURRENT': 'fireteamMaxConcurrent',
    'FIRETEAM_MAX_MEMBERS': 'fireteamMaxMembers',
    'FIRETEAM_MEMBER_MAX_ITERATIONS': 'fireteamMemberMaxIterations',
    'FIRETEAM_TIMEOUT_SEC': 'fireteamTimeoutSec',
    'FIRETEAM_ALLOWED_PHASES': 'fireteamAllowedPhases',
    'FIRETEAM_CONFIRMATION_TIMEOUT_SEC': 'fireteamConfirmationTimeoutSec',
    'FIRETEAM_PROPENSITY': 'fireteamPropensity',
    'LATS_ENABLED': 'agentLatsEnabled',
    'LATS_SHADOW_MODE': 'agentLatsShadowMode',
    'LATS_MIN_HYPOTHESES': 'agentLatsMinHypotheses',
    'LATS_BRANCHING': 'agentLatsBranching',
    'LATS_MAX_DEPTH': 'agentLatsMaxDepth',
    'LATS_MAX_ROLLOUTS': 'agentLatsMaxRollouts',
    'LATS_MAX_TREE_NODES': 'agentLatsMaxTreeNodes',
    'LATS_UCT_C': 'agentLatsUctC',
    'LATS_PRUNE_FLOOR': 'agentLatsPruneFloor',
    'PHISHING_SMTP_CONFIG': 'phishingSmtpConfig',
    'DOS_MAX_DURATION': 'dosMaxDuration',
    'DOS_MAX_ATTEMPTS': 'dosMaxAttempts',
    'DOS_CONCURRENT_CONNECTIONS': 'dosConcurrentConnections',
    'DOS_ASSESSMENT_ONLY': 'dosAssessmentOnly',
    'DOS_MESSAGE_AMPLIFICATION_ENABLED': 'dosMessageAmplificationEnabled',
    # SQL injection (sqlmap)
    'SQLI_LEVEL': 'sqliLevel',
    'SQLI_RISK': 'sqliRisk',
    'SQLI_TAMPER_SCRIPTS': 'sqliTamperScripts',
    # SSRF
    'SSRF_OOB_CALLBACK_ENABLED': 'ssrfOobCallbackEnabled',
    'SSRF_CLOUD_METADATA_ENABLED': 'ssrfCloudMetadataEnabled',
    'SSRF_GOPHER_ENABLED': 'ssrfGopherEnabled',
    'SSRF_DNS_REBINDING_ENABLED': 'ssrfDnsRebindingEnabled',
    'SSRF_PAYLOAD_REFERENCE_ENABLED': 'ssrfPayloadReferenceEnabled',
    'SSRF_REQUEST_TIMEOUT': 'ssrfRequestTimeout',
    'SSRF_PORT_SCAN_PORTS': 'ssrfPortScanPorts',
    'SSRF_INTERNAL_RANGES': 'ssrfInternalRanges',
    'SSRF_OOB_PROVIDER': 'ssrfOobProvider',
    'SSRF_CLOUD_PROVIDERS': 'ssrfCloudProviders',
    'SSRF_CUSTOM_INTERNAL_TARGETS': 'ssrfCustomInternalTargets',
    # RCE
    'RCE_OOB_CALLBACK_ENABLED': 'rceOobCallbackEnabled',
    'RCE_DESERIALIZATION_ENABLED': 'rceDeserializationEnabled',
    'RCE_AGGRESSIVE_PAYLOADS': 'rceAggressivePayloads',
    'RCE_HEAPDUMP_ANALYSIS_ENABLED': 'rceHeapdumpAnalysisEnabled',
    # Path Traversal / LFI / RFI
    'PATH_TRAVERSAL_OOB_CALLBACK_ENABLED': 'pathTraversalOobCallbackEnabled',
    'PATH_TRAVERSAL_PHP_WRAPPERS_ENABLED': 'pathTraversalPhpWrappersEnabled',
    'PATH_TRAVERSAL_ARCHIVE_EXTRACTION_ENABLED': 'pathTraversalArchiveExtractionEnabled',
    'PATH_TRAVERSAL_FILE_DELETE_ENABLED': 'pathTraversalFileDeleteEnabled',
    'PATH_TRAVERSAL_PAYLOAD_REFERENCE_ENABLED': 'pathTraversalPayloadReferenceEnabled',
    'PATH_TRAVERSAL_REQUEST_TIMEOUT': 'pathTraversalRequestTimeout',
    'PATH_TRAVERSAL_OOB_PROVIDER': 'pathTraversalOobProvider',
    'PATH_TRAVERSAL_GIT_RECONSTRUCT_ENABLED': 'pathTraversalGitReconstructEnabled',
    'PATH_TRAVERSAL_VALIDATE_SECRETS_ENABLED': 'pathTraversalValidateSecretsEnabled',
    # Recon's route exposure scan (read, never written, by the agent)
    'ROUTE_EXPOSURE_ENABLED': 'routeExposureEnabled',
    'INJECTION_POINT_SCAN_ENABLED': 'injectionPointScanEnabled',
    # Insecure deserialization
    'DESERIALIZATION_OOB_CALLBACK_ENABLED': 'deserializationOobCallbackEnabled',
    'DESERIALIZATION_OOB_PROVIDER': 'deserializationOobProvider',
    'DESERIALIZATION_TIMING_ENABLED': 'deserializationTimingEnabled',
    'DESERIALIZATION_FIND_SINKS_ENABLED': 'deserializationFindSinksEnabled',
    'DESERIALIZATION_RUNTIMES': 'deserializationRuntimes',
    'DESERIALIZATION_EXEC_GADGETS_ENABLED': 'deserializationExecGadgetsEnabled',
    'DESERIALIZATION_PHAR_ENABLED': 'deserializationPharEnabled',
    # Template and expression injection
    'TEMPLATE_INJECTION_EXEC_ENABLED': 'templateInjectionExecEnabled',
    'TEMPLATE_INJECTION_STORED_PROBES_ENABLED': 'templateInjectionStoredProbesEnabled',
    'TEMPLATE_INJECTION_OOB_CALLBACK_ENABLED': 'templateInjectionOobCallbackEnabled',
    'TEMPLATE_INJECTION_OOB_PROVIDER': 'templateInjectionOobProvider',
    'FEDERATED_IDENTITY_ACCOUNT_CHANGES_ENABLED': 'federatedIdentityAccountChangesEnabled',
    # Business logic and payment abuse
    'BUSINESS_LOGIC_STATE_CHANGE_ENABLED': 'businessLogicStateChangeEnabled',
    # Race conditions
    'RACE_CONDITION_STATE_CHANGE_ENABLED': 'raceConditionStateChangeEnabled',
    # AI feature of the target
    'LLM_ATTACK_STATE_CHANGE_ENABLED': 'llmAttackStateChangeEnabled',
    # GraphQL, gRPC and webhooks
    'API_PROTOCOL_STATE_CHANGE_ENABLED': 'apiProtocolStateChangeEnabled',
    # Web cache poisoning and deception
    'WEB_CACHE_INPUT_TESTS_ENABLED': 'webCacheInputTestsEnabled',
    # Cloud IAM
    'CLOUD_IAM_MUTATION_ENABLED': 'cloudIamMutationEnabled',
    # Parser Differentials
    'PARSER_DIFFERENTIAL_STATE_CHANGE_ENABLED': 'parserDifferentialStateChangeEnabled',
    # Cross-Origin Attacks
    'CROSS_ORIGIN_STATE_CHANGE_ENABLED': 'crossOriginStateChangeEnabled',
    'ATTACK_SKILL_CONFIG': 'attackSkillConfig',
    'ROE_RAW_TEXT': 'roeRawText',
    'ROE_CLIENT_NAME': 'roeClientName',
    'ROE_CLIENT_CONTACT_NAME': 'roeClientContactName',
    'ROE_CLIENT_CONTACT_EMAIL': 'roeClientContactEmail',
    'ROE_CLIENT_CONTACT_PHONE': 'roeClientContactPhone',
    'ROE_EMERGENCY_CONTACT': 'roeEmergencyContact',
    'ROE_ENGAGEMENT_START_DATE': 'roeEngagementStartDate',
    'ROE_ENGAGEMENT_END_DATE': 'roeEngagementEndDate',
    'ROE_ENGAGEMENT_TYPE': 'roeEngagementType',
    'ROE_EXCLUDED_HOSTS': 'roeExcludedHosts',
    'ROE_EXCLUDED_HOST_REASONS': 'roeExcludedHostReasons',
    'ROE_TIME_WINDOW_ENABLED': 'roeTimeWindowEnabled',
    'ROE_TIME_WINDOW_TIMEZONE': 'roeTimeWindowTimezone',
    'ROE_TIME_WINDOW_DAYS': 'roeTimeWindowDays',
    'ROE_TIME_WINDOW_START_TIME': 'roeTimeWindowStartTime',
    'ROE_TIME_WINDOW_END_TIME': 'roeTimeWindowEndTime',
    'ROE_FORBIDDEN_TOOLS': 'roeForbiddenTools',
    'ROE_FORBIDDEN_CATEGORIES': 'roeForbiddenCategories',
    'ROE_MAX_SEVERITY_PHASE': 'roeMaxSeverityPhase',
    'ROE_ALLOW_DOS': 'roeAllowDos',
    'ROE_ALLOW_SOCIAL_ENGINEERING': 'roeAllowSocialEngineering',
    'ROE_ALLOW_PHYSICAL_ACCESS': 'roeAllowPhysicalAccess',
    'ROE_ALLOW_DATA_EXFILTRATION': 'roeAllowDataExfiltration',
    'ROE_ALLOW_ACCOUNT_LOCKOUT': 'roeAllowAccountLockout',
    'ROE_ALLOW_PRODUCTION_TESTING': 'roeAllowProductionTesting',
    'ROE_GLOBAL_MAX_RPS': 'roeGlobalMaxRps',
    'ROE_SENSITIVE_DATA_HANDLING': 'roeSensitiveDataHandling',
    'ROE_DATA_RETENTION_DAYS': 'roeDataRetentionDays',
    'ROE_REQUIRE_DATA_ENCRYPTION': 'roeRequireDataEncryption',
    'ROE_STATUS_UPDATE_FREQUENCY': 'roeStatusUpdateFrequency',
    'ROE_CRITICAL_FINDING_NOTIFY': 'roeCriticalFindingNotify',
    'ROE_INCIDENT_PROCEDURE': 'roeIncidentProcedure',
    'ROE_THIRD_PARTY_PROVIDERS': 'roeThirdPartyProviders',
    'ROE_COMPLIANCE_FRAMEWORKS': 'roeComplianceFrameworks',
    'ROE_NOTES': 'roeNotes',
}

# Settings coerced to their type on load.
_AGENT_SETTING_CASTS: dict[str, Any] = {
    'PLAN_MAX_PARALLEL_TOOLS': int,
    'FIRETEAM_ENABLED': bool,
    'FIRETEAM_MAX_CONCURRENT': int,
    'FIRETEAM_MAX_MEMBERS': int,
    'FIRETEAM_MEMBER_MAX_ITERATIONS': int,
    'FIRETEAM_TIMEOUT_SEC': int,
    'FIRETEAM_ALLOWED_PHASES': list,
    'FIRETEAM_CONFIRMATION_TIMEOUT_SEC': int,
    'FIRETEAM_PROPENSITY': int,
    'LATS_ENABLED': bool,
    'LATS_SHADOW_MODE': bool,
    'LATS_MIN_HYPOTHESES': int,
    'LATS_BRANCHING': int,
    'LATS_MAX_DEPTH': int,
    'LATS_MAX_ROLLOUTS': int,
    'LATS_MAX_TREE_NODES': int,
    'LATS_UCT_C': float,
    'LATS_PRUNE_FLOOR': float,
}


_SKILL_OVERRIDE_STR_FIELDS = ('value', 'baseSha256', 'overrideId', 'changeSetId', 'pluginId')


def _coerce_skill_text_overrides(raw: Any) -> dict[str, dict]:
    """Keep only well-formed override entries, in a new dict.

    One malformed entry drops every entry of its skill: a skill's entries form one
    approved version, and keeping the rest would turn it into a partial one.
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        logger.warning("skillTextOverrides is not an object; no skill overrides used")
        return {}
    kept: dict[str, dict] = {}
    poisoned: set[str] = set()
    for key, entry in raw.items():
        skill_id, sep, part_id = str(key).partition('/')
        well_formed = (
            sep and skill_id and part_id and '/' not in part_id
            and isinstance(entry, dict)
            and isinstance(entry.get('value'), str)
            and all(isinstance(entry.get(f), str) and entry.get(f)
                    for f in _SKILL_OVERRIDE_STR_FIELDS if f != 'value')
            # v1 is the factory text and is never delivered.
            and type(entry.get('revision')) is int and entry['revision'] >= 2
        )
        if not well_formed:
            poisoned.add(skill_id)
            continue
        kept[key] = {f: entry[f] for f in (*_SKILL_OVERRIDE_STR_FIELDS, 'revision')}
    if poisoned:
        logger.warning("skillTextOverrides: malformed entries; factory text for %s",
                       ", ".join(sorted(poisoned)))
    return {k: v for k, v in kept.items() if k.partition('/')[0] not in poisoned}


def fetch_agent_settings(project_id: str, webapp_url: str, *,
                         include_skill_overrides: bool = True,
                         session_id: Optional[str] = None) -> dict[str, Any]:
    """
    Fetch agent settings from webapp API.

    Args:
        project_id: The project ID to fetch settings for
        webapp_url: Base URL of the webapp API (e.g., http://localhost:3000)
        include_skill_overrides: Also ask for approved plugin overrides of built-in
            skill text. A caller that never renders skill text (text-to-cypher) turns
            it off, so the webapp does not compute or send them there.
        session_id: The chat this turn belongs to. Each chat keeps its own agent
            model (Conversation.agentModel), which replaces the project's
            OPENAI_MODEL; without one, or for a chat of another project, the
            project's model stays.

    Returns:
        Dictionary of settings in SCREAMING_SNAKE_CASE format
    """
    import requests

    url = f"{webapp_url.rstrip('/')}/api/projects/{project_id}?includeSkillContent=true"
    if include_skill_overrides:
        url += "&includeSkillOverrides=true"
    if session_id:
        from urllib.parse import quote
        url += f"&sessionId={quote(session_id, safe='')}"
    logger.info(f"Fetching agent settings from {url}")

    response = requests.get(url, headers=INTERNAL_HEADERS, timeout=30)
    response.raise_for_status()
    project = response.json()

    # Start with defaults, then override with API values
    settings = DEFAULT_AGENT_SETTINGS.copy()

    for key, column in AGENT_SETTING_COLUMNS.items():
        value = project.get(column, DEFAULT_AGENT_SETTINGS[key])
        cast = _AGENT_SETTING_CASTS.get(key)
        settings[key] = cast(value) if cast else value

    # The chat's own model replaces the project's before anything reads OPENAI_MODEL: the
    # custom/ and instance/ resolution below must match the model this turn runs on.
    chat_model = project.get('chatAgentModel') if session_id else None
    if isinstance(chat_model, str) and chat_model.strip():
        settings['OPENAI_MODEL'] = chat_model.strip()

    # User-managed MCP servers (UI-driven, see /settings/mcp). The webapp
    # /api/projects/[id] route includes user.settings.mcpServers in its
    # response. Stored here as a raw list of dicts; parse_user_servers()
    # validates and converts to MCPServer instances at orchestrator setup.
    settings['USER_MCP_SERVERS'] = project.get('userMcpServers', []) or []
    # A relation the project route includes, not a column.
    settings['AUTH_PROFILE'] = project.get('authProfile', DEFAULT_AGENT_SETTINGS['AUTH_PROFILE'])
    # LATS_ALLOWED_PHASES is assembled from the two LATS phase booleans.
    _lats_phase_defaults = {'exploitation': True, 'post_exploitation': False}
    _lats_phases = [
        p for p, key in (('exploitation', 'agentLatsPhaseExploitation'),
                         ('post_exploitation', 'agentLatsPhasePostExpl'))
        if bool(project.get(key, _lats_phase_defaults[p]))
    ]
    settings['LATS_ALLOWED_PHASES'] = _lats_phases or list(DEFAULT_AGENT_SETTINGS['LATS_ALLOWED_PHASES'])
    settings['USER_ATTACK_SKILLS'] = project.get('userAttackSkills', DEFAULT_AGENT_SETTINGS['USER_ATTACK_SKILLS'])
    settings['SKILL_TEXT_OVERRIDES'] = (
        _coerce_skill_text_overrides(project.get('skillTextOverrides'))
        if include_skill_overrides else {}
    )
    # The Core plugins that may start new work, in the webapp's own name, which core_hooks reads.
    # Not sent when none is installed.
    if 'coreAccess' in project:
        settings['coreAccess'] = project['coreAccess']

    # Target scope (used by guardrail checks inside the agent)
    settings['TARGET_DOMAIN'] = project.get('targetDomain', '')
    settings['IP_MODE'] = project.get('ipMode', False)
    settings['TARGET_IPS'] = project.get('targetIps', [])
    # The hostname policy of an IP-mode project, read ad hoc like the two keys
    # above and kept out of DEFAULT_AGENT_SETTINGS: it is scope, not an agent
    # tuning knob, and an absent column must read as the strictest mode.
    settings['IP_HOSTNAME_MODE'] = project.get('ipHostnameMode') or 'ip_only'
    settings['IP_HOSTNAME_INCLUDE'] = list(project.get('ipHostnameInclude') or [])
    settings['IP_HOSTNAME_EXCLUDE'] = list(project.get('ipHostnameExclude') or [])
    settings['IP_HOSTNAME_PASSIVE_EXPAND'] = project.get('ipHostnamePassiveExpand', True) is True
    settings['IP_HOSTNAME_SCAN_ALL_CONFIRMED'] = project.get('ipHostnameScanAllConfirmed') is True
    settings['IP_HOSTNAME_MAX_SCANNED'] = project.get('ipHostnameMaxScanned', 100)
    settings['IP_HOSTNAME_PASSIVE_MAX_NAMES'] = project.get('ipHostnamePassiveMaxNames', 500)
    # Domain batch has an EMPTY targetDomain: its scope is the derived group roots.
    # Without these two the agent's guardrails see no target at all and skip
    # themselves, which is the opposite of fail-closed. See target_scope_domains().
    settings['DOMAIN_BATCH_MODE'] = project.get('domainBatchMode', False)
    settings['DOMAIN_BATCH_GROUPS'] = project.get('domainBatchGroups') or []
    settings['SUBDOMAIN_LIST'] = project.get('subdomainList') or []
    # The webapp's derived scope groups, validated here (scope_groups.py). An
    # ABSENT field means a webapp older than them: the legacy fields are read.
    (settings['SCOPE_GROUPS'], settings['SCOPE_GROUPS_SOURCE'],
     settings['SCOPE_GROUPS_DROPPED']) = _scope_groups.scope_groups_from_project(project)
    settings['PROJECT_UPDATED_AT'] = project.get('updatedAt')

    # ROE_ENABLED is DERIVED, never read from the column. One implementation, in
    # recon_settings.engagement, which recon and the orchestrator call too.
    settings['ROE_ENABLED'] = derive_roe_enabled(project)

    # --- Fetch user-level LLM providers and settings from DB ---
    user_id = project.get('userId', '')
    # Half of the graph's tenant key, for a reader holding only this dict (the
    # website mirror reads an IP-mode project's scanned hostnames with it).
    settings['PROJECT_USER_ID'] = user_id or ''
    if user_id and webapp_url:
        # Fetch LLM providers (with full API keys via ?internal=true)
        try:
            providers_resp = requests.get(
                f"{webapp_url.rstrip('/')}/api/users/{user_id}/llm-providers?internal=true",
                headers=INTERNAL_HEADERS,
                timeout=10,
            )
            providers_resp.raise_for_status()
            settings['USER_LLM_PROVIDERS'] = providers_resp.json()
        except Exception as e:
            logger.warning(f"Failed to fetch user LLM providers: {e}")
            settings['USER_LLM_PROVIDERS'] = []

        # Fetch user settings (Tavily API key)
        try:
            user_settings_resp = requests.get(
                f"{webapp_url.rstrip('/')}/api/users/{user_id}/settings?internal=true",
                headers=INTERNAL_HEADERS,
                timeout=10,
            )
            user_settings_resp.raise_for_status()
            settings['USER_SETTINGS'] = user_settings_resp.json()
        except Exception as e:
            logger.warning(f"Failed to fetch user settings: {e}")
            settings['USER_SETTINGS'] = {}

        # The run's tradecraft catalog (TD-9): the resources the run may read, never their maps,
        # which the library reads from Postgres. An unknown project (the route's own
        # `project_not_found`) and a catalog that cannot be read bind none: the run goes on
        # without the tradecraft tools.
        try:
            from tradecraft.runtime import catalog_query
            tc_resp = requests.get(
                f"{webapp_url.rstrip('/')}/api/internal/agent/tradecraft/catalog",
                params=catalog_query(project_id),
                headers=INTERNAL_HEADERS,
                timeout=10,
            )
            tc_resp.raise_for_status()
            catalog = tc_resp.json()
            if not (isinstance(catalog, dict) and catalog.get('v2') is True):
                catalog = None
            settings['TRADECRAFT_CATALOG'] = catalog
            settings['TRADECRAFT_V2'] = catalog is not None
            settings['TRADECRAFT_ASK'] = catalog is not None and (catalog.get('search') or {}).get('librarian.use', 'agent') == 'agent'
        except Exception as e:
            logger.warning(f"Failed to fetch the tradecraft catalog: {type(e).__name__}")
            settings['TRADECRAFT_CATALOG'] = None
            settings['TRADECRAFT_V2'] = False
            settings['TRADECRAFT_ASK'] = False

        # If selected model is custom/, extract its specific config
        model_id = settings.get('OPENAI_MODEL', '')
        if model_id.startswith('custom/'):
            from llm_builder import custom_provider_or_fallback

            config_id = model_id[len('custom/'):]
            providers = settings.get('USER_LLM_PROVIDERS', [])
            # A stale id (provider deleted and recreated) falls back to the
            # user's first custom-capable provider so the agent isn't stuck.
            matched = custom_provider_or_fallback(providers, model_id)

            if matched and matched.get('id') != config_id:
                logger.warning(
                    f"Custom LLM config {config_id} not found; "
                    f"falling back to provider {matched['id']} ({matched.get('name')})"
                )
                settings['OPENAI_MODEL'] = f"custom/{matched['id']}"

            if matched:
                settings['CUSTOM_LLM_CONFIG'] = matched
            else:
                logger.warning(f"Custom LLM config {config_id} not found and no providers available")
                settings['CUSTOM_LLM_CONFIG'] = None
        elif model_id.startswith('instance/'):
            from llm_builder import exact_instance_provider

            # Exact or nothing: the owner's list holds an instance row only while
            # an administrator assigns it to a set the owner holds (C1), so no
            # fallback; setup_llm then refuses the run (instance_provider_unavailable).
            matched = exact_instance_provider(settings.get('USER_LLM_PROVIDERS', []), model_id)
            if matched is None:
                logger.warning(f"[rbac] instance_provider_unavailable: model {model_id} "
                               f"is not in the owner's provider list (project {project_id})")
            settings['CUSTOM_LLM_CONFIG'] = matched
    else:
        settings['USER_LLM_PROVIDERS'] = []
        settings['USER_SETTINGS'] = {}

    logger.info(f"Loaded {len(settings)} agent settings for project {project_id}")
    return settings


def get_settings() -> dict[str, Any]:
    """
    Get current agent settings.

    Resolution order (concurrency-safe):
      1. The per-task ContextVar `_settings_ctx`, set by load_project_settings()
         inside each session's own asyncio task. This isolates concurrent
         sessions for different projects so they never read each other's values.
      2. The module-global `_settings` (last-loaded snapshot). This is the
         fallback for readers OUTSIDE a session task - HTTP endpoints
         (/api/roe/parse, /api/report/summarize), /health, and tests that set
         `_settings` directly - preserving the pre-ContextVar behavior for them.
      3. Memory-governed DEFAULT_AGENT_SETTINGS until any project is loaded.

    Use load_project_settings() to fetch settings for a specific project.
    """
    ctx = _settings_ctx.get()
    if ctx is not None:
        return ctx
    global _settings
    if _settings is not None:
        return _settings
    # Return defaults until a project is loaded (governed too, so any early
    # consumer still gets memory-scaled concurrency; fresh copy -> no compounding).
    logger.info("Using DEFAULT_AGENT_SETTINGS (no project loaded yet)")
    return apply_memory_governor(DEFAULT_AGENT_SETTINGS.copy())


# Per-task settings binding: the PRIMARY source. Each concurrent session runs in
# its own asyncio task; load_project_settings() sets this so a task always reads
# its OWN project's settings regardless of what other concurrent sessions load.
# (asyncio copies the context at task creation, so fireteam member sub-tasks
# spawned after the load inherit the correct snapshot automatically.)
_settings_ctx: contextvars.ContextVar[Optional[dict[str, Any]]] = contextvars.ContextVar(
    "agent_settings", default=None
)

# Module-global FALLBACK (last-loaded snapshot). Used only by readers running
# outside a session task, and by tests that assign `_settings`/`_current_project_id`
# directly. Not the primary source while a session task is active.
_settings: Optional[dict[str, Any]] = None
_current_project_id: Optional[str] = None


# =============================================================================
# Memory governor (Part 3): BYTE-BUDGET the agent's CONCURRENCY knobs to the RAM
# available when the turn starts. Each concurrent fireteam member (~512MB) and
# plan-tool slot (~400MB) costs absolute megabytes, so ratio-scaling is wrong on
# small hosts (2GB free on a 4GB host is ratio 0.5 -> no throttle -> OOM). The
# byte-budget (available x fraction / envelope) caps by what actually fits; a
# generous 0.5 fraction keeps the full value at reasonable RAM and throttles hard
# only when memory is genuinely scarce.
#
# We scale CONCURRENCY (how many run at once), NOT FIRETEAM_MAX_MEMBERS (how many
# a plan contains) — scaling membership would silently truncate a coordinated
# plan across a resume. Reducing concurrency serializes members safely instead.
#
# Applied per turn via load_project_settings (fresh dict -> no compounding). NOTE:
# this samples RAM at turn START, not per node; the agent/kali container mem_limits
# (Part 4) backstop pressure that develops mid-run. Emits [RESOURCE-CAP] logs.
# Fail-open.
# =============================================================================
_AGENT_BUDGET_KEYS = {
    'FIRETEAM_MAX_CONCURRENT': ('fireteam_member_envelope_bytes', 1),
    'PLAN_MAX_PARALLEL_TOOLS': ('plan_tool_slot_envelope_bytes', 1),
}


def apply_memory_governor(settings: dict[str, Any]) -> dict[str, Any]:
    """Byte-budget agent concurrency keys to available RAM. Pure; fail-open."""
    try:
        from graph_db import resource_governor as rg
    except Exception:
        try:
            import resource_governor as rg   # direct (tests / alt path)
        except Exception:
            return settings
    try:
        if not rg.governor_enabled():
            return settings
        frac = rg._env_float('AGENT_MEM_BUDGET_FRACTION', 0.5)
    except Exception:
        return settings

    for key, (env_key, floor) in _AGENT_BUDGET_KEYS.items():
        val = settings.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            try:
                env = rg.envelope(env_key)
                eff = rg.scaled_cap(val, env, frac, floor)
            except Exception:
                continue
            if eff < val:
                tool = 'fireteam' if key.startswith('FIRETEAM') else 'plan'
                rg.log_cap(tool, key, val, eff, 'byte-budget')
                settings[key] = eff
    return settings


# Whether these settings were READ or merely DEFAULTED.
#
# load_project_settings() swallows every fetch error and falls back to
# DEFAULT_AGENT_SETTINGS, whose target scope is EMPTY. For most callers that
# degradation is fine. For anything that derives a SECURITY boundary from the
# settings it is not: the caller cannot tell "this project has no target"
# from "the settings service was unreachable", and those are different facts.
#
# Seen for real - with the webapp restarting, kali_exec refused every command
# with "This project has no target domain or IPs configured. Configure the
# target first." on a project whose target was configured all along. The
# refusal was safe, the message sent the operator to the wrong place, and it
# only fails safe because the default happens to be empty.
SETTINGS_SOURCE_KEY = "_SETTINGS_SOURCE"

# The newest `updatedAt` a settings load saw, per project. The replay auth cache
# (api._profile_auth_base) drops an entry fetched before it, so a rescope reaches
# the replay path at the next turn instead of after a flat TTL.
_SEEN_UPDATED_AT: dict[str, str] = {}


def seen_project_updated_at(project_id: str) -> Optional[str]:
    return _SEEN_UPDATED_AT.get(project_id)


# Whether the last settings load of a project saw it in IP mode. The replay and
# browser prepare (api._ip_mode_send_refusal) read the project row from the
# webapp; when that read fails, this tells a project whose sends must stay on
# its target IPs (refused: the list is unknown) from a domain-mode one.
_SEEN_IP_MODE: dict[str, bool] = {}


def seen_project_ip_mode(project_id: str) -> Optional[bool]:
    """True / False from this process's last settings load; None if none ran."""
    return _SEEN_IP_MODE.get(project_id)


# What a `debug` chat run logs beyond `verbose`: the full prompt every iteration and
# the raw reply (think_node), and a tool's whole output on the single-tool path
# (execute_tool_node slices [:cap], so 0 would log nothing, not everything).
_DEBUG_LOG_OVERRIDES: dict[str, Any] = {
    'LOG_LLM_VERBOSE': True,
    'LOG_TOOL_OUTPUT_MAX_CHARS': 1_000_000,
}


def load_project_settings(project_id: str, session_id: Optional[str] = None) -> dict[str, Any]:
    """
    Fetch settings for a specific project from webapp API.

    Called by the orchestrator on every invocation to ensure settings
    reflect the latest values saved in the database.

    Args:
        project_id: The project ID received from the frontend
        session_id: The chat of this turn, whose own model the turn runs on
            (fetch_agent_settings); None keeps the project's model.

    Returns:
        Dictionary of settings in SCREAMING_SNAKE_CASE format
    """
    global _settings, _current_project_id

    webapp_url = os.environ.get('WEBAPP_API_URL')

    if not webapp_url:
        logger.warning("WEBAPP_API_URL not set, using DEFAULT_AGENT_SETTINGS")
        settings = DEFAULT_AGENT_SETTINGS.copy()
        settings[SETTINGS_SOURCE_KEY] = "default"
    else:
        try:
            settings = fetch_agent_settings(project_id, webapp_url, session_id=session_id)
            logger.info(f"Loaded {len(settings)} agent settings from API for project {project_id}")
            settings[SETTINGS_SOURCE_KEY] = "api"
            if settings.get('PROJECT_UPDATED_AT'):
                _SEEN_UPDATED_AT[project_id] = settings['PROJECT_UPDATED_AT']
            _SEEN_IP_MODE[project_id] = bool(settings.get('IP_MODE'))
        except Exception as e:
            logger.error(f"Failed to fetch agent settings for project {project_id}: {e}")
            logger.warning("Falling back to DEFAULT_AGENT_SETTINGS")
            settings = DEFAULT_AGENT_SETTINGS.copy()
            settings[SETTINGS_SOURCE_KEY] = "default"

    # Memory governor (Part 3): scale concurrency to RAM available this turn.
    settings = apply_memory_governor(settings)

    # The run's log policy (switch, level, file size), task-bound like the settings:
    # the log handlers never read get_setting, whose fallback outside this task is the
    # last project loaded. `settings` is this load's own dict, so a debug run's
    # overrides never reach another run or DEFAULT_AGENT_SETTINGS.
    from agent_context import current_log_policy, log_policy_from_settings
    log_policy = log_policy_from_settings(settings)
    if log_policy.enabled and log_policy.level == "debug":
        settings.update(_DEBUG_LOG_OVERRIDES)

    # PRIMARY: bind to this asyncio task so concurrent sessions stay isolated.
    _settings_ctx.set(settings)
    current_log_policy.set(log_policy)
    # The session's records logged where no run's policy is (another task's node, a late
    # record) follow this project's last loaded policy, and those held until a first one
    # was known are written or dropped now. A failed load leaves a known policy as it is.
    try:
        from logging_config import note_run_policy
        note_run_policy(project_id, "agent", log_policy,
                        remember=settings.get(SETTINGS_SOURCE_KEY) == "api")
    except Exception:
        pass
    # FALLBACK: last-loaded snapshot for out-of-task readers + test compatibility.
    _settings = settings
    _current_project_id = project_id
    return settings


def get_setting(key: str, default: Any = None) -> Any:
    """
    Get a single agent setting value.

    Args:
        key: Setting name in SCREAMING_SNAKE_CASE
        default: Default value if setting not found

    Returns:
        Setting value or default
    """
    return get_settings().get(key, default)


_SCOPE_DOMAIN_CHARSET = re.compile(r'^[a-z0-9.-]+$')


def target_scope_domains() -> list[str]:
    """Every domain this project is authorized to touch, whatever its target mode.

    Both agent guardrails used to read TARGET_DOMAIN alone. A Domain-batch project
    leaves that empty and keeps its scope in DOMAIN_BATCH_GROUPS, so the soft
    guardrail returned early ("nothing to check") and the hard guardrail's
    `if not ip_mode and target_domain` was false: BOTH silently disarmed on exactly
    the projects with the most targets. This is the single source of scope for them.

    With the webapp's scope groups these are the scan roots.

    Returns [] only for a genuinely unconfigured project or IP mode. Callers must
    treat an EMPTY list in batch mode as a refusal, never as "nothing to check".
    """
    if get_setting('IP_MODE', False):
        return []
    if _from_webapp_groups():
        return [g['scan_root'] for g in target_scope_groups()]

    if get_setting('DOMAIN_BATCH_MODE', False):
        groups = get_setting('DOMAIN_BATCH_GROUPS', []) or []
        roots: list[str] = []
        if isinstance(groups, list):
            for entry in groups:
                if not isinstance(entry, dict):
                    continue
                root = str(entry.get('rootDomain') or '').strip().lower()
                # Same charset rule as the recon and orchestrator parsers: drop
                # rather than repair, so a hand-edited row cannot smuggle a target.
                if root and _SCOPE_DOMAIN_CHARSET.match(root) and '..' not in root:
                    if root not in roots:
                        roots.append(root)
        return roots

    domain = (get_setting('TARGET_DOMAIN', '') or '').strip()
    return [domain] if domain else []


def _from_webapp_groups() -> bool:
    return not get_setting('IP_MODE', False) and get_setting('SCOPE_GROUPS_SOURCE') == 'webapp'


def target_scope_groups() -> list[dict]:
    """The project's scope groups (scope_groups.py shape); [] in IP mode.

    The webapp's `scopeGroups` when it sent them, else derived from the legacy
    fields. A legacy group's `hosts` is never read: it holds `*.x` tokens.
    """
    if get_setting('IP_MODE', False):
        return []
    groups = get_setting('SCOPE_GROUPS')
    if get_setting('SCOPE_GROUPS_SOURCE') == 'webapp' and isinstance(groups, list):
        return groups
    return _scope_groups.legacy_scope_groups({
        'domainBatchMode': get_setting('DOMAIN_BATCH_MODE', False),
        'domainBatchGroups': get_setting('DOMAIN_BATCH_GROUPS', []),
        'targetDomain': get_setting('TARGET_DOMAIN', ''),
        'subdomainList': get_setting('SUBDOMAIN_LIST', []),
    })


def soft_guardrail_names() -> list[str]:
    """The names the LLM guardrail judges: orgs and scan roots. [] means nothing
    to judge, which in batch mode the caller refuses."""
    if not _from_webapp_groups():
        return target_scope_domains()
    return _scope_groups.soft_guardrail_names(target_scope_groups())


def auth_scope_patterns() -> list[str]:
    """Where an authenticated session may send its headers (§4.6): `*.<root>` for
    an enumerated group, an exact group's hosts, a scan root only when it is a
    target; the target IPs in IP mode. Never wider than the project's scope."""
    return _scope_groups.auth_scope_patterns(
        target_scope_groups(), ip_mode=bool(get_setting('IP_MODE', False)),
        target_ips=get_setting('TARGET_IPS', []) or [],
    )


def scope_signature() -> str:
    """Changes exactly when the project's scope does; a running session re-runs
    its guardrails when it does. In IP mode that includes the hostname policy
    and the scanned hostnames bound for this turn."""
    if get_setting('IP_MODE', False):
        return _scope_groups.scope_signature(
            [], ip_mode=True, target_ips=get_setting('TARGET_IPS', []) or [],
            ip_hostname_policy=ip_hostname_policy(), ip_hostnames=ip_hostnames_scanned(),
        )
    return _scope_groups.scope_signature(target_scope_groups())


def compact_scope_text() -> Optional[str]:
    """The scope as a few prompt lines, or None (no target)."""
    if get_setting('IP_MODE', False):
        return _scope_groups.compact_ip_scope_text(
            get_setting('TARGET_IPS', []) or [], get_setting('IP_HOSTNAME_MODE'), ip_hostnames_scanned())
    return _scope_groups.compact_scope_text(target_scope_groups())


# --- IP mode: hostnames on the target IPs (design §10) -----------------------

#: The settings key holding this turn's scanned hostnames (see
#: bind_ip_hostnames_scanned). Not a webapp field: read from the graph.
IP_HOSTNAMES_SCANNED_KEY = 'IP_HOSTNAMES_SCANNED'

_IP_HOSTNAME_POLICY_KEYS = (
    'IP_HOSTNAME_MODE', 'IP_HOSTNAME_INCLUDE', 'IP_HOSTNAME_EXCLUDE', 'IP_HOSTNAME_PASSIVE_EXPAND',
    'IP_HOSTNAME_SCAN_ALL_CONFIRMED', 'IP_HOSTNAME_MAX_SCANNED', 'IP_HOSTNAME_PASSIVE_MAX_NAMES',
)


def ip_hostname_policy() -> dict[str, Any]:
    """The seven policy fields as this turn read them, for the scope signature."""
    return {key: get_setting(key) for key in _IP_HOSTNAME_POLICY_KEYS}


def scans_ip_hostnames(get: Optional[Callable[..., Any]] = None) -> bool:
    """Whether the project is in IP mode with a mode that scans hostnames, i.e.
    whether its scope has names to read from the graph. `get` reads a settings
    dict other than this session's (the website mirror passes its own)."""
    read = get or get_setting
    return bool(read('IP_MODE', False)) and \
        _scope_groups.ip_hostname_mode(read('IP_HOSTNAME_MODE')) in ('record_filter', 'scan_all')


def scanned_hostnames_in_scope(names, get: Optional[Callable[..., Any]] = None) -> list[str]:
    """The graph's scanned hostnames that are still targets: those the current
    policy admits (a name marked scanned outlives a narrowing until the next
    full run), minus any the hard guardrail blocks. Recon's selection already
    refused those; a list updated since, or a restored graph, must not put one
    in the prompt. Sorted, canonical; [] outside IP mode."""
    read = get or get_setting
    if not read('IP_MODE', False):
        return []
    from orchestrator_helpers.hard_guardrail import is_hard_blocked
    admitted = _scope_groups.admitted_ip_hostnames(
        names, read('IP_HOSTNAME_MODE'), read('IP_HOSTNAME_INCLUDE', []), read('IP_HOSTNAME_EXCLUDE', []))
    return [n for n in admitted if not is_hard_blocked(n)[0]]


def bind_ip_hostnames_scanned(names) -> list[str]:
    """Bind this turn's scanned hostnames (from the graph) to the session's
    settings, filtered by scanned_hostnames_in_scope, and return them.

    Written into the settings dict itself: it is the one object initialize_node,
    think_node and the Fireteam members of a turn share, and a new turn loads a
    new dict, so the names never outlive the turn that read them. Not a state
    key (every key a node writes is declared on AgentState) nor a ContextVar of
    its own (a value set inside one node's task does not reach the next node).
    """
    kept = scanned_hostnames_in_scope(names)
    get_settings()[IP_HOSTNAMES_SCANNED_KEY] = kept
    return kept


def ip_hostnames_scanned() -> list[str]:
    """The scanned hostnames bound for this turn; [] when none were."""
    return list(get_setting(IP_HOSTNAMES_SCANNED_KEY, None) or [])


def ip_soft_guardrail_names() -> list[str]:
    """The names the LLM guardrail judges besides an IP project's addresses:
    the base names of the include entries, in record_filter only."""
    if not get_setting('IP_MODE', False):
        return []
    return _scope_groups.ip_soft_guardrail_names(get_setting('IP_HOSTNAME_MODE'),
                                                 get_setting('IP_HOSTNAME_INCLUDE', []))


def guardrail_names() -> list[str]:
    """Every name the hard guardrail must check for this project, in order.

    With the webapp's scope groups: every entry, exact host, scan root and org.
    Otherwise a Domain batch adds its listed hosts (wildcard marker stripped)
    before its group roots: a host under a multi-label government name
    (`www.isa.org.jm`) groups under a root no rule names (`org.jm`), so checking
    the roots alone lets it through. Single-domain mode is the target itself.
    IP mode is the base names of the hostname include entries, in every
    hostname mode, as the webapp and the orchestrator check them: an address is
    never hard-blocked, the names a record_filter run scans under are, and a
    rescope to record_filter does not write the list again. Callers must treat
    an EMPTY list in batch mode as a refusal.
    """
    if get_setting('IP_MODE', False):
        return _scope_groups.ip_hostname_include_bases(get_setting('IP_HOSTNAME_INCLUDE', []))
    if _from_webapp_groups():
        names = _scope_groups.guardrail_names(target_scope_groups())
        if not get_setting('DOMAIN_BATCH_MODE', False):
            # A target the webapp refused (a public suffix) has no group, yet it
            # is still the name the operator typed.
            typed = _scope_groups.clean_host(str(get_setting('TARGET_DOMAIN', '') or '').strip().removeprefix('*.'))
            if typed and typed not in names:
                names.insert(0, typed)
        return names
    roots = target_scope_domains()
    if get_setting('IP_MODE', False) or not get_setting('DOMAIN_BATCH_MODE', False):
        return roots
    names: list[str] = []
    groups = get_setting('DOMAIN_BATCH_GROUPS', []) or []
    for entry in groups if isinstance(groups, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get('hosts'), list):
            continue
        for raw in entry['hosts']:
            host = str(raw or '').strip().lower()
            if host.startswith('*.'):
                host = host[2:]
            if host and _SCOPE_DOMAIN_CHARSET.match(host) and '..' not in host and host not in names:
                names.append(host)
    return names + [r for r in roots if r not in names]


def reload_settings(project_id: Optional[str] = None) -> dict[str, Any]:
    """Force reload of settings for a project."""
    global _settings, _current_project_id
    if project_id:
        _current_project_id = None  # Force refetch
        return load_project_settings(project_id)
    _settings = None
    _current_project_id = None
    _settings_ctx.set(None)
    return get_settings()


# =============================================================================
# ATTACK SKILL HELPERS
# =============================================================================

def get_enabled_builtin_skills() -> set[str]:
    """Return the set of enabled built-in attack skill IDs."""
    config = get_setting('ATTACK_SKILL_CONFIG', {})
    # A Core plugin's skill is switched on like a built-in one, and its toggle outlives the plugin.
    known = _CORE_SKILLS | _core_plugins.usable_skill_ids(get_settings())
    return {k for k, v in config.get('builtIn', {}).items() if v and k in known}


# Bounds what user skills add to the classifier prompt, the per-turn skill menu and the
# settings payload. The webapp refuses a 21st enabled skill on every write; this cut is
# the agent's own defence against a payload that slipped past it.
MAX_ENABLED_USER_SKILLS = 20


def get_enabled_user_skills() -> list[dict]:
    """The user attack skills this project turned on, ordered by (name, id).

    Each entry is the webapp's {id, name, description, content}, plus `supersedes` (the
    ids of turned-off versions this one replaces) when the webapp sent it. Only an
    explicit `true` toggle counts: a skill with no key is off, as in the project form.
    Entries without a string id, name and content are skipped, because every consumer
    indexes them. At most MAX_ENABLED_USER_SKILLS are returned, the first by that order.
    """
    config = get_setting('ATTACK_SKILL_CONFIG', {})
    user_toggles = config.get('user') if isinstance(config, dict) else None
    if not isinstance(user_toggles, dict):
        user_toggles = {}
    skills = get_setting('USER_ATTACK_SKILLS', [])
    if not isinstance(skills, list):
        skills = []
    enabled = [s for s in skills
               if isinstance(s, dict)
               and all(isinstance(s.get(k), str) for k in ('id', 'name', 'content'))
               and user_toggles.get(s['id']) is True]
    enabled.sort(key=lambda s: (s['name'], s['id']))
    if len(enabled) > MAX_ENABLED_USER_SKILLS:
        logger.warning("%d user skills are enabled; the agent uses the first %d by name",
                       len(enabled), MAX_ENABLED_USER_SKILLS)
        enabled = enabled[:MAX_ENABLED_USER_SKILLS]
    return enabled


# =============================================================================
# TOOL PHASE RESTRICTION HELPERS (moved from params.py)
# =============================================================================

def is_tool_allowed_in_phase(tool_name: str, phase: str) -> bool:
    """Check if a tool is allowed in the given phase.

    Resolution order:
    1. Foundational fs_*/job_* tools: always allowed (phase-agnostic, like query_graph).
    2. Project's TOOL_PHASE_MAP override (per-project, per-tool, set via UI).
    3. The default phases a Core plugin gave its tool.
    4. MCP manifest default_phases (for tools declared by user-managed MCP servers).
    5. Otherwise denied: a tool no map names is allowed in no phase.
    """
    # fs_* (workspace filesystem) and job_* (background runner) are infrastructure
    # tools - blocking them by phase makes no sense. They cannot reach the network
    # or run scans on their own; only what runs through them is phase-relevant.
    if tool_name.startswith("fs_") or tool_name.startswith("job_"):
        return True

    # graph_schema / graph_summary INHERIT query_graph's gating: the operator
    # sees one tool, and enabling it grants all three. They must NOT become
    # TOOL_PHASE_MAP keys of their own, for two reasons that both fail silently:
    # this function returns False for an unmapped tool, and fetch_agent_settings
    # REPLACES the whole map rather than merging, so a project whose stored map
    # predates the new keys would have the tools permanently disabled until
    # someone backfilled the jsonb. Inheritance avoids both, and is total:
    # {"query_graph": []} turns all three off.
    if tool_name in GRAPH_COMPANION_TOOLS:
        return is_tool_allowed_in_phase("query_graph", phase)
    if tool_name in TRADECRAFT_COMPANION_TOOLS:
        if tool_name == "tradecraft_ask" and not get_setting('TRADECRAFT_ASK', False): return False
        return bool(get_setting('TRADECRAFT_V2', False)) and is_tool_allowed_in_phase("tradecraft_lookup", phase)
    if tool_name in WORDLIST_COMPANION_TOOLS:
        return any(is_tool_allowed_in_phase(t, phase) for t in WORDLIST_CONSUMER_TOOLS)

    # White-box code tools follow the `code_analyst` row, and exist only in a session whose
    # snapshot is bound (code_intel.session). A black-box session never sees them, so its
    # prompt and tool list stay byte-identical.
    if tool_name in _CODE_TOOL_NAMES:
        return code_tools_allowed(phase)

    tool_phase_map = get_setting('TOOL_PHASE_MAP', {})
    if tool_name in tool_phase_map:
        return phase in tool_phase_map[tool_name]

    plugin_phases = _core_plugins.default_phases().get(tool_name)
    if plugin_phases is not None:
        return phase in plugin_phases

    # Fallback to MCP manifest default phases
    try:
        from mcp_registry import default_phases_for, manifest_tool_names
        if tool_name in manifest_tool_names():
            return phase in default_phases_for(tool_name)
    except Exception:
        pass

    return False


def get_allowed_tools_for_phase(phase: str) -> list:
    """Get list of tool names allowed in the given phase.

    Includes both TOOL_PHASE_MAP entries and MCP-manifest-declared tools whose
    effective default phases include ``phase``. Always includes foundational
    fs_*/job_* tools (Phase-2 bypass also lives in is_tool_allowed_in_phase).

    BUG #20 regression: this function previously returned only TOOL_PHASE_MAP +
    manifest tools, omitting the foundational fs_*/job_* set entirely. The
    LLM's available-tools enum is built from this list - so the agent never
    saw fs_mkdir / fs_write / job_spawn / etc. and fell back to
    `kali_shell "mkdir -p"` for filesystem ops, defeating the whole point of
    the in-process workspace tools.
    """
    tool_phase_map = get_setting('TOOL_PHASE_MAP', {})
    allowed = {
        tool_name
        for tool_name, allowed_phases in tool_phase_map.items()
        if phase in allowed_phases
    }

    # The graph companions ride on query_graph (see is_tool_allowed_in_phase).
    # This list builds the LLM's available-tools enum, so patching only the
    # other function would leave them permitted but never offered - exactly the
    # BUG #20 shape recorded in this docstring.
    if is_tool_allowed_in_phase("query_graph", phase):
        allowed.update(GRAPH_COMPANION_TOOLS)
    else:
        allowed.difference_update(GRAPH_COMPANION_TOOLS)
    if get_setting('TRADECRAFT_V2', False) and is_tool_allowed_in_phase("tradecraft_lookup", phase):
        allowed.update(TRADECRAFT_COMPANION_TOOLS)
    else:
        allowed.difference_update(TRADECRAFT_COMPANION_TOOLS)
    if not get_setting('TRADECRAFT_ASK', False): allowed.discard("tradecraft_ask")
    # Same BUG #20 shape: the wordlist companion must be offered wherever it is permitted.
    if any(is_tool_allowed_in_phase(t, phase) for t in WORDLIST_CONSUMER_TOOLS):
        allowed.update(WORDLIST_COMPANION_TOOLS)
    else:
        allowed.difference_update(WORDLIST_COMPANION_TOOLS)

    # Always include foundational workspace + job tools (mirror of the
    # fs_/job_ bypass in is_tool_allowed_in_phase). Import lazily to keep
    # this module heavyweight-dep free.
    try:
        from workspace_fs import FS_TOOL_NAMES
        from job_runner import JOB_TOOL_NAMES
        allowed.update(FS_TOOL_NAMES)
        allowed.update(JOB_TOOL_NAMES)
    except Exception:
        pass

    allowed.update(name for name, phases in _core_plugins.default_phases().items()
                   if name not in tool_phase_map and phase in phases)

    # Union with manifest-declared tools that allow this phase by default
    try:
        from mcp_registry import manifest_tool_phase_view
        for tool_name, default_phases in manifest_tool_phase_view().items():
            if tool_name in tool_phase_map:
                continue  # project override wins
            if phase in default_phases:
                allowed.add(tool_name)
    except Exception:
        pass

    # The code tools: all of them where the white-box gate allows the phase, none elsewhere,
    # including the `code_analyst` key the stored map itself carries.
    allowed.difference_update(_CODE_TOOL_NAMES)
    if code_tools_allowed(phase):
        allowed.update(_CODE_TOOL_NAMES)

    return list(allowed)


def code_tools_allowed(phase: str) -> bool:
    """White-box AND a bound snapshot AND the project's `code_analyst` row allows `phase`."""
    try:
        from code_intel import session as _code_session
    except Exception:
        return False
    if _code_session.bound() is None:
        return False
    row = (get_setting('TOOL_PHASE_MAP', {}) or {}).get('code_analyst')
    return isinstance(row, list) and phase in row


def get_hydra_flags_from_settings() -> str:
    """Build Hydra CLI flags string from project settings.

    Returns a pre-formatted flag string like: -t 16 -f -e nsr -V
    Injected into brute force prompts so the LLM uses project-configured values.
    """
    parts = []
    parts.append(f"-t {get_setting('HYDRA_THREADS', 16)}")
    wait = get_setting('HYDRA_WAIT_BETWEEN_CONNECTIONS', 0)
    if wait > 0:
        parts.append(f"-W {wait}")
    timeout = get_setting('HYDRA_CONNECTION_TIMEOUT', 32)
    if timeout != 32:
        parts.append(f"-w {timeout}")
    if get_setting('HYDRA_STOP_ON_FIRST_FOUND', True):
        parts.append("-f")
    extra = get_setting('HYDRA_EXTRA_CHECKS', 'nsr')
    if extra:
        parts.append(f"-e {extra}")
    if get_setting('HYDRA_VERBOSE', True):
        parts.append("-V")
    return " ".join(parts)


def get_dos_settings_dict() -> dict:
    """Get DoS settings as a dict for prompt template injection."""
    return {
        'dos_max_duration': get_setting('DOS_MAX_DURATION', 60),
        'dos_max_attempts': get_setting('DOS_MAX_ATTEMPTS', 3),
        'dos_connections': get_setting('DOS_CONCURRENT_CONNECTIONS', 1000),
    }


# =============================================================================
# CORE PLUGINS
# =============================================================================
# Last, so a plugin that reads this module finds it whole, and before any module can import
# DANGEROUS_TOOLS by value. Its phases are looked up, never stored: a project keeps no row for a
# plugin's tool unless a person sets one.
_CORE_SKILLS = frozenset(DEFAULT_AGENT_SETTINGS['ATTACK_SKILL_CONFIG']['builtIn'])


# A system MCP tool in none of the lists below. SYSTEM_MCP_TOOL_NAMES is in tools.py, which
# imports this module.
_OTHER_SYSTEM_TOOLS = frozenset({'execute_masscan'})


def core_tool_names() -> frozenset[str]:
    """Every tool name the core uses, so none can be taken by a plugin."""
    return (frozenset(DEFAULT_AGENT_SETTINGS['TOOL_PHASE_MAP']) | DANGEROUS_TOOLS | GRAPH_COMPANION_TOOLS
            | _OTHER_SYSTEM_TOOLS
            | TRADECRAFT_COMPANION_TOOLS | WORDLIST_COMPANION_TOOLS | _CODE_TOOL_NAMES)


import core_plugins as _core_plugins  # noqa: E402

_core_plugins.load(core_tools=core_tool_names(), core_skills=_CORE_SKILLS)
DANGEROUS_TOOLS |= _core_plugins.dangerous_tools()
