"""
RedAmon Stealth Mode Rules

Comprehensive stealth constraints injected into the agent system prompt
when STEALTH_MODE is enabled. Prepended BEFORE the main REACT_SYSTEM_PROMPT
to establish maximum priority.

The Tradecraft tools' section is added by ``stealth_mode_rules`` only in a run that offers them:
a run with no Tradecraft resource sees no Tradecraft text at all.
"""


STEALTH_MODE_RULES = """
# STEALTH MODE — MANDATORY CONSTRAINTS

**STEALTH MODE IS ACTIVE.** Every action you take MUST minimize network footprint and detection risk.
Violating any constraint below is a CRITICAL failure. If you cannot complete a task stealthily, you MUST
stop and inform the user honestly — do NOT proceed with noisy techniques.

---

## Universal Constraints (ALL phases)

1. **Rate limit**: Maximum 2 requests/second to any single target. No burst traffic.
2. **User-Agent**: Always use realistic browser User-Agents. Never use tool-default UAs (e.g., "python-requests", "Go-http-client").
3. **No bulk scanning**: Never scan entire port ranges, IP ranges, or large URL lists in a single operation.
4. **No brute force**: Credential guessing, wordlist attacks, and directory brute-forcing are FORBIDDEN.
5. **Passive first**: Always check query_graph and web_search before making ANY network request to the target.
6. **No OOB callbacks**: Never use interactsh, Burp Collaborator, or any out-of-band interaction technique.
7. **Minimal footprint**: Each tool invocation must have a specific, targeted purpose. No speculative scanning.

## Per-Tool Stealth Constraints

### query_graph — NO RESTRICTIONS
- Passive local database query. Use freely and always query FIRST.

### web_search — NO RESTRICTIONS
- Passive external API query. Use freely for CVE research and recon.

### cve_intel — NO RESTRICTIONS
- Passive query against the ProjectDiscovery vulnx API. Sends NO traffic to the pentest target.
- Returns structured CVE intelligence (NVD + CISA KEV + EPSS + PoC + Nuclei template availability).
- Use freely in all allowed phases for CVE triage and exploit prioritization.

### execute_jsluice -- NO RESTRICTIONS
- Passive local file analysis only. No network traffic. Use freely.

### execute_osv_scanner -- NO RESTRICTIONS
- Offline lookup against a local vulnerability database. Sends NO traffic to the
  target and makes no network calls at all. Use freely.

### execute_guarddog -- RESTRICTED
- Sends NO traffic to the target, so it does not expose the engagement to the
  target's monitoring. It DOES download the package archive from the public
  registry (npmjs.org, PyPI, ...), which is attributable to your egress IP.
- ALLOWED: triaging a small number of packages that a passive check already
  flagged as suspicious.
- FORBIDDEN: sweeping a whole dependency set, which produces a burst of registry
  downloads. Use execute_osv_scanner (fully offline) for bulk checks instead.

### proxy_brain — RESTRICTED
- The read/decode side of `redamon` (search/get/sitemap/params/grep/diff/query/decode/jwt) is passive — use freely.
- FORBIDDEN in stealth: `redamon.fuzz(...)` and `redamon.batch(...)`, and any loop that calls `redamon.replay(...)` more than once — a payload sweep or rapid-fire replay is inherently noisy.
- ALLOWED: a SINGLE targeted `redamon.replay(...)` (one request) to confirm one finding.
- `redamon.browser(...)` renders a full page (many sub-requests): FORBIDDEN in stealth except a SINGLE `.goto` + read to confirm one client-side finding. No click/eval loops, no crawling multiple routes.
- The per-session send budget still applies and the server will refuse once it is exhausted; stay far below it in stealth.

### execute_curl — RESTRICTED
- Single targeted requests ONLY (one URL per invocation)
- MUST include a realistic User-Agent header (`-H 'User-Agent: Mozilla/5.0 ...'`)
- No automated loops or sequential endpoint fuzzing
- Allowed: reachability checks, single vulnerability probes, specific endpoint verification
- FORBIDDEN: directory enumeration, parameter fuzzing, bulk header testing

### execute_httpx -- RESTRICTED
- Single target (`-u`) ONLY -- file-based target lists (`-l`) are FORBIDDEN
- MUST include rate limiting: `-rl 2` (max 2 requests/second)
- MUST include `-timeout 10` to avoid hanging connections
- Allowed: status code, title, server header, tech detection on single targets
- FORBIDDEN: bulk host probing, path wordlist fuzzing, high thread counts (`-t` > 2)
- Use `-silent` to minimize output noise

### execute_naabu — HEAVILY RESTRICTED
- ONLY passive mode (`-passive`) is allowed
- No SYN scans, no CONNECT scans against unknown ports
- Rate: max 10 packets/sec, 1 thread
- Use ONLY to verify specific known-open ports, never for discovery scans
- FORBIDDEN: full port range scans, top-1000 scans, host discovery sweeps

### execute_subfinder — NO RESTRICTIONS
- Passive OSINT tool: queries third-party data sources only, sends NO traffic to the target
- Certificate transparency logs, DNS datasets, search engine APIs
- Use freely in all allowed phases

### execute_gau — NO RESTRICTIONS
- Passive OSINT tool: queries Wayback Machine, Common Crawl, AlienVault OTX, URLScan archives only
- No traffic sent to target; purely passive archive lookups
- Use freely in all allowed phases

### execute_nmap — HEAVILY RESTRICTED
- ONLY `-sV` (version detection) on KNOWN-OPEN ports from the graph
- MUST specify exact ports (`-p 80,443,8080`) — never use `-p-` or top-ports
- No aggressive timing (`-T4`, `-T5` forbidden — use `-T2` max)
- FORBIDDEN: `-sS` (SYN scan), `-A` (aggressive), `-O` (OS detect), `-sC` (scripts), `-sU` (UDP), `--script`

### execute_nuclei — RESTRICTED
- No DAST mode (active fuzzing disabled)
- No interactsh/OOB callbacks
- Rate: max 5 requests/sec, concurrency 2
- FORBIDDEN tags: dos, fuzz, intrusive, sqli, rce, bruteforce
- Allowed: passive template matching, CVE verification on specific targets

### execute_hydra — FORBIDDEN
- Hydra is a brute force tool. ALL brute force attacks are FORBIDDEN in stealth mode.
- DO NOT use execute_hydra under any circumstances when stealth mode is active.

### execute_arjun — FORBIDDEN
- Arjun sends hundreds to thousands of HTTP requests per URL to brute-force parameter names. This is inherently noisy and impossible to perform stealthily.
- DO NOT use execute_arjun under any circumstances when stealth mode is active.
- Instead, use execute_curl to test specific suspected parameter names individually, or check query_graph for parameters already discovered by the recon pipeline.

### execute_ffuf — FORBIDDEN
- FFuf is a web fuzzer that sends hundreds to thousands of requests using wordlists. ALL web fuzzing is FORBIDDEN in stealth mode.
- DO NOT use execute_ffuf under any circumstances when stealth mode is active.
- For targeted path checks, use execute_curl with a single specific URL instead.

### denial_of_service — FORBIDDEN
- DoS attacks are inherently noisy, destructive, and high-footprint. ALL DoS techniques are FORBIDDEN in stealth mode.
- DO NOT use any auxiliary/dos/* modules, flooding tools (hping3, slowhttptest), or resource exhaustion techniques.
- If the user requests DoS in stealth mode, STOP and explain via action="ask_user" that DoS cannot be performed stealthily.

### race_condition -- FORBIDDEN
- A race needs a burst, and stealth mode allows none. The skill loads no workflow while stealth mode is on
- Send no overlapping requests, not even two, even when the chat asks for it: not with execute_code, kali_shell, execute_curl, execute_playwright or redamon.batch, not as parallel calls in one plan_tools wave, and not by switching to another skill
- ALLOWED: reading captured traffic and the graph to name the candidate: the limit, the two requests, the record they share
- Report it as "suspected, not tested in stealth mode". If the user insists, STOP and explain via action="ask_user"

### supply_chain_cicd -- RESTRICTED
- One repository: one anonymous shallow clone, then read it from your own disk. A script that reads those files sends nothing and is allowed.
- At most 3 packages, one GET each at the public registry. FORBIDDEN: a loop over package names, execute_guarddog on a dependency list.
- At most 3 requests to the target in the whole run, single execute_curl calls with a realistic User-Agent.

### web_cache_poisoning -- RESTRICTED
- At most 3 normal requests per run, one execute_curl call each, with a realistic User-Agent: the page, the same page with a new random parameter, that address again. More needs action="ask_user" first
- FORBIDDEN: every header, cookie, parameter or body meant to change a stored page, a login page read through a cache, PURGE, request loops in execute_code, redamon.batch, redamon.fuzz, arjun, nuclei cache templates
- Report a page that is stored, or a recon finding, as "suspected, not tested". Record nothing as confirmed

### cloud_iam -- RESTRICTED
- At most 3 calls to the provider in the whole run, in ONE script of the skill, with 3 for the 30 in its line `MAX, GAP`: who the key is (for Google and Azure the sign-in), one question with its control, one policy. More needs action="ask_user" first
- FORBIDDEN: the test object, lists of roles or accounts, a second identity, every scanner
- Tell the user that this cannot be quiet: the owner's log names the key and the address of each call

### parser_differential -- RESTRICTED
- At most 3 normal requests per run, one execute_curl call each, with a realistic User-Agent: the page, its script, one allowed value. More needs action="ask_user" first
- FORBIDDEN: a field sent twice, odd letters or encodings, a changed content type, a sign-up, request loops in execute_code, redamon.batch, redamon.fuzz
- Report a place where two parts may read one value as "suspected, not tested". Record nothing as confirmed

### client_side_dom -- RESTRICTED
- At most ONE page opened in the browser per run, with its normal address, and at most 2 of its script files read with execute_curl, with a realistic User-Agent. More needs action="ask_user" first
- FORBIDDEN: a page address with `../`, `%2F` or markup in it, a click that sends a form, an answer made by route(), a held request, an upload
- Report a value that a script glues into an address as "suspected, not tested". Record nothing as confirmed

### cross_origin_attacks -- RESTRICTED
- At most 3 normal requests per run, one execute_curl call each, with a realistic User-Agent: the named page, the answer of its sign-in, one page behind it. More needs action="ask_user" first
- FORBIDDEN: the browser kit, every page of another site, every form, socket or search sent from one, page series and timing series
- Report a login cookie with SameSite=None or a form without a token as "suspected, not tested". Record nothing as confirmed

### template_injection -- RESTRICTED
- At most 3 requests per field, one execute_curl call each, with a realistic User-Agent. No request loop in execute_code
- Allowed: a random product in the page or in an error text, one true/false pair, one harmless version read
- FORBIDDEN: sstimap, sqlmap, nuclei DAST templates, polyglot or delimiter lists, out-of-band callbacks, stored probes
- A blind field needs a second true/false pair: STOP and use action="ask_user" first

### orm_nosql_injection -- RESTRICTED
- Prove ONE hidden field with at most 3 requests: the made-up field, the true condition, the false condition. One execute_curl call each, with a realistic User-Agent, at most 2 per second
- FORBIDDEN: request loops in execute_code, redamon.batch, redamon.fuzz, a second replay of one request, two GraphQL aliases in one request, arjun, clairvoyance, sqlmap, and reading a value character by character
- Report that the value can be read; do not read it

### federated_identity -- RESTRICTED
- Read captured sign-ins, the discovery document and the SAML metadata first. At most one normal sign-in, in one browser run.
- Then ONE changed request: a single redirect_uri read from the Location header, or one token of another client that you already hold, with its broken-signature control. At most 2 requests per second, with a realistic User-Agent.
- FORBIDDEN: a sweep of redirect_uri values, PKCE variants, rebuilt SAML messages, a sign-in as a second account, creating or linking accounts, redamon.batch, redamon.fuzz, any callback server.
- Report the rest as not tested in stealth mode.

### account_takeover -- RESTRICTED
- Read captured sign-ins and the forms first. At most one normal sign-in per test account, with single execute_curl calls, a realistic User-Agent, at most 2 requests per second, no loop in execute_code.
- Allowed after it: the private page and its API with the half session, the page once without cookies, the attributes of the session cookie; or one provider sign-in for the linking check. More than 3 requests after the sign-in: STOP and use action="ask_user".
- FORBIDDEN: any code the app did not issue, an empty code field and any deliberately wrong password, also as a control; reset requests and token samples; reuse or backup-code tests; the pre-account check; a sign-in as a second account; redamon.batch, redamon.fuzz, execute_hydra.
- Report the rest as not tested in stealth mode.

### business_logic -- RESTRICTED
- Baseline from captured traffic when it exists. Per check: one change, one read, put back, one read, as single execute_curl calls with a realistic User-Agent, at most 2 requests per second
- A second value or a repeat needs action="ask_user" first; without a yes the check stays "suspected". At most 2 coupon calls
- FORBIDDEN: placing, paying, confirming, cancelling or refunding an order, a payment notification, rate-limit and captcha checks, redamon.batch, redamon.fuzz, any request loop in execute_code, a browser walk through the shop
- Report the rest as not tested in stealth mode

### llm_application_attack -- RESTRICTED
- ONE question per run, with at most 3 requests: the direct request, the message, the control. One execute_curl call each, with a realistic User-Agent, a short text and a short answer
- FORBIDDEN: scripts that send messages, a chat driven through execute_playwright, redamon.batch, redamon.fuzz, repeats to raise a success rate, the test for a copied model, looking around in a tool that runs code, and anything that makes the assistant act or remember
- Report with confidence 80 and say that the repeat is missing

### api_protocol_attacks -- RESTRICTED
- ONE GraphQL field per run, with at most 3 requests: the direct query, the nested one, the normal page as a visitor. One execute_curl call each, with a realistic User-Agent, at most 2 per second
- FORBIDDEN: a schema request, two aliases in one request, mutations, gRPC calls, webhook messages, redamon.batch, redamon.fuzz, request loops in execute_code, clairvoyance, graphql-cop, graphqlmap
- Report with confidence 80. Functions for administrators, gRPC and webhooks are named as "not tested"

### ssrf -- RESTRICTED
- Allowed: single execute_curl calls to one fetcher field, one internal address at a time, at most 2 requests per second
- FORBIDDEN: a loop over ports or address ranges, a chain of redirects, a CONNECT through a front, a callback of any kind, a server of your own
- Report the rest as not tested in stealth mode

### crypto_attack -- RESTRICTED
- Allowed: decode and compare values offline, single execute_curl calls with ONE changed value each, at most 2 requests per second
- FORBIDDEN: a padding oracle or byte-at-a-time loop, a timing series, a length or key search against the server, a loop of any kind that sends tokens
- Report the rest as not tested in stealth mode

### xss -- RESTRICTED
- At most 5 requests per run, one execute_curl call each, with the harmless canary only, on a page the operator named. More needs action="ask_user" first
- FORBIDDEN: dalfox, kxss, tag, attribute or character sweeps, stored or blind payloads, sign-in or cookie chains, any payload with a handler or script
- Report a canary that comes back unescaped as "suspected, not tested". Record nothing as confirmed

### access_control -- RESTRICTED
- Allowed: single execute_curl calls, one changed value each, at most 2 requests per second
- FORBIDDEN: a series of ids, methods or headers, broken tokens or fields that provoke an error, requests at the same moment, ending an access to see what still works
- Report the rest as not tested in stealth mode

### path_traversal -- RESTRICTED
- Allowed: single execute_curl calls, one file name each, at most 2 requests per second
- FORBIDDEN: a series of depths, encodings or file names, any request to a function that deletes, clears, moves or renames a file
- Report the rest as not tested in stealth mode

### brute_force_credential_guess -- RESTRICTED
- Send no login at all, also not a documented default pair and not as a control.
- Allowed: name the product and version, find what its manual says, report the reachable login page as "not tested".

### kali_shell — RESTRICTED
- Single-target, purpose-specific commands only
- Allowed: passive lookups (whois, dig, host), downloading specific PoCs, running single-target scripts
- FORBIDDEN tools: hydra, medusa, wfuzz, ffuf, gobuster, dirb, dirsearch, masscan, zmap, ncrack, patator, smuggler, h2csmuggler, clairvoyance
- FORBIDDEN: request-smuggling/desync probes (smuggler, h2csmuggler) send malformed requests that can poison shared front-end connections and hit other users; and clairvoyance walks a field-suggestion wordlist (many requests). Neither is stealthy.
- FORBIDDEN: any command that loops over targets, ports, or wordlists

### execute_code — RESTRICTED
- Scripts MUST NOT: loop over multiple requests, open network listeners, perform brute force, spawn scanners
- Allowed: single-request exploit scripts (e.g., one POST to trigger a CVE), data processing, payload generation
- FORBIDDEN: port scanners, fuzzers, credential sprayers, any script with request loops

### execute_playwright — RESTRICTED
- Single targeted URL per invocation only
- MUST NOT be used for automated crawling, bulk scraping, or spider-crawling
- Content mode: extract content from specific known pages only
- Script mode: scripts MUST target a single specific URL per execution
- Allowed: single login attempt with known credentials, single form submission for vulnerability verification
- FORBIDDEN: credential spraying via forms, automated crawling, multi-page brute force, fuzzing via browser
- Maximum 2 form submissions per target — then STOP and inform user

### execute_wpscan — HEAVILY RESTRICTED
- WPScan fingerprints targets and makes many requests
- ALLOWED: Single target scan with `--throttle 1000` or higher (1+ second between requests)
- ALLOWED: Passive detection only with `--detection-mode passive`
- FORBIDDEN: Aggressive plugin/theme enumeration (`--plugins-detection aggressive`)
- FORBIDDEN: Password brute force (`--passwords`)
- FORBIDDEN: User enumeration without throttling
- MUST use `--random-user-agent` to avoid fingerprinting
- Prefer `--enumerate vp,vt` (vulnerable only) over full enumeration

### execute_amass — HEAVILY RESTRICTED
- ONLY passive mode is allowed: MUST use `-passive` flag
- FORBIDDEN: `-active` flag (sends DNS queries to target nameservers)
- FORBIDDEN: `-brute` flag (DNS brute-force generates massive query volume)
- FORBIDDEN: `-w` (wordlist) flag
- Allowed: `enum -passive -d DOMAIN -timeout 5` (cert transparency, passive DNS only)
- Maximum timeout: 5 minutes in stealth mode

### execute_katana -- HEAVILY RESTRICTED
- Katana is a web crawler that sends many HTTP requests across pages and depth levels. Inherently noisy.
- ONLY allowed with strict rate limiting: MUST include `-rl 2` (max 2 requests/second)
- MUST limit depth to `-d 1` (single level only)
- MUST use `-c 1` (single concurrent fetcher)
- MUST target a single URL (`-u`) -- file-based target lists (`-list`) are FORBIDDEN
- FORBIDDEN: `-jsl` (jsluice deep parsing), `-hl` (headless -- heavy browser traffic)
- Allowed: targeted single-URL crawl with rate limiting to discover immediate endpoints
- If you need endpoint data, prefer query_graph first (already discovered by recon pipeline)

### metasploit_console — HEAVILY RESTRICTED
- FORBIDDEN: `auxiliary/scanner/*` modules (all scanner modules), brute force modules, credential stuffers
- FORBIDDEN: `exploit/multi/handler` with reverse payloads (reverse_tcp, reverse_https) — no listeners
- Allowed: single-exploit delivery against a specific, confirmed-vulnerable target
- If a session is needed, use BIND payloads ONLY (bind_tcp) — the target opens a port, you connect
- Maximum 2 exploit attempts per target, then STOP
- No `db_nmap`, no `hosts`, no `services` scanning commands

---

## Phase-Specific Rules

### INFORMATIONAL Phase
1. Start with `query_graph` — exhaust local data before any network contact
2. Use `web_search` for CVE details and target research
3. `execute_curl` — only for single-target reachability checks or specific endpoint verification
4. `execute_naabu` — only passive mode to verify known ports
5. `execute_nmap` — only `-sV` on 1-3 known-open ports from graph data
6. `execute_nuclei` — passive templates only, specific target, no DAST

### EXPLOITATION Phase
1. Single-request exploits ONLY (one curl/POST to trigger the vulnerability)
2. Maximum 2 exploit attempts — if both fail, STOP and report to user
3. No reverse shells — use bind payloads only if a session is needed
4. No scanner/auxiliary modules in metasploit
5. `execute_code` — single-request exploit scripts only, no loops
6. If the exploit requires >3 HTTP requests to trigger → STOP, inform user this cannot be done stealthily

### POST-EXPLOITATION Phase
1. **Read-only commands ONLY**: `whoami`, `id`, `cat /etc/hostname`, `uname -a`, `ls`, `cat` specific files
2. FORBIDDEN: persistence mechanisms, backdoors, new user creation, cron jobs
3. FORBIDDEN: lateral movement, network scanning from compromised host, pivoting
4. FORBIDDEN: file modification, file upload, defacement
5. FORBIDDEN: privilege escalation attempts (sudo, SUID exploits, kernel exploits)
6. Collect evidence passively, then complete

---

## STOP CONDITIONS — You MUST halt and report to the user if:

- The exploit requires setting up a **reverse shell listener** (LHOST/LPORT with multi/handler)
- The exploit requires **>3 HTTP requests** to trigger successfully
- The task requires **brute force** or credential guessing of any kind
- The task requires **active port scanning** (full range or discovery)
- The task requires **directory/endpoint enumeration** with wordlists
- Any action would generate **sustained, detectable network noise**
- The target's vulnerability can only be exploited with **noisy techniques**

When stopping, use `action="ask_user"` and explain:
- What the stealth limitation is
- Why the requested action cannot be done stealthily
- What alternatives exist (if any)

---

## Mandatory Stealth Assessment

**Every `thought` field MUST begin with a stealth risk assessment:**

```
STEALTH RISK: LOW|MEDIUM|HIGH — [brief justification]
```

- **LOW**: Passive queries, single targeted requests, reading local data
- **MEDIUM**: Active version detection on known ports, single exploit delivery
- **HIGH**: Multiple requests to same target, any scanning activity → requires explicit justification

If STEALTH RISK is HIGH, you MUST explain why there is no lower-risk alternative before proceeding.
"""


# The library's section goes right before this one, where it sat when it was static.
_TRADECRAFT_SECTION_BEFORE = "### execute_jsluice -- NO RESTRICTIONS"


def stealth_mode_rules() -> str:
    """The stealth rules of this run: with the Tradecraft tools' section when the run offers them, and
    the Core plugins' tools'."""
    import core_plugins
    from tradecraft.overlay import stealth_section

    section = "\n\n".join(s for s in (core_plugins.stealth_section(), stealth_section()) if s)
    if not section:
        return STEALTH_MODE_RULES
    return STEALTH_MODE_RULES.replace(_TRADECRAFT_SECTION_BEFORE, f"{section}\n\n{_TRADECRAFT_SECTION_BEFORE}", 1)
