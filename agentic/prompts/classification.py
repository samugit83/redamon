"""
RedAmon Attack Skill Classification Prompt

LLM-based classification of user intent to select the appropriate attack skill and phase.
Determines both the attack methodology AND the required phase (informational/exploitation).
Dynamically includes only ENABLED skills in the classification prompt.
"""

import core_plugins
from project_settings import get_enabled_builtin_skills, get_enabled_user_skills, get_setting


# =============================================================================
# BUILT-IN SKILL SECTIONS (included when the skill is enabled)
# =============================================================================

_CVE_EXPLOIT_SECTION = """### cve_exploit — CVE (MSF)
- Exploit known CVE vulnerabilities directly against a service using Metasploit Framework (MSF) modules
- Keywords: CVE-XXXX, exploit, RCE, vulnerability, pwn, hack, metasploit
"""

_SUPPLY_CHAIN_CICD_SECTION = """### supply_chain_cicd - Build and Release Chain
- Read the target's repository: can a stranger change what it builds, publishes or installs? Report only
- Key distinction: the flaw is in a pipeline, a package or an update channel, not in the running app
- Keywords: CI/CD, GitHub Actions, workflow injection, pull_request_target, pwn request, release pipeline, artifact poisoning, package takeover, dependency confusion, dependency reachability, unsigned update
"""

_BRUTE_FORCE_SECTION = """### brute_force_credential_guess
- Password guessing / credential attacks using Hydra against login services (SSH, FTP, MySQL, RDP, SMB, etc.)
- Key distinction: choose this ONLY when the win genuinely requires DISCOVERING a valid secret (a real username+password that exists and must be found). A login form that can instead be defeated by the SHAPE or TYPE of the request, or by any comparison / trust / logic flaw in how the app checks credentials, is an authentication BYPASS -> use access_control. Credential guessing is a LAST resort, only after the authentication-logic bypass has been tried and recorded. One-time codes, backup codes and reset PINs are account_takeover when that skill is listed, else here.
- Keywords: brute force, crack password, dictionary attack, wordlist, password spray, guess password, default password
"""

_PHISHING_SECTION = """### phishing_social_engineering
- Attack where a target user must execute, open, click, or install something (payload, document, link, one-liner)
- Includes: msfvenom payloads, document-based payloads, web delivery, email delivery, handler setup
- Key distinction: target user runs artifact on THEIR machine (vs cve_exploit which hits a service directly)
- Keywords: payload, reverse shell, msfvenom, payload delivery, phishing, document payload, handler
"""

_DOS_SECTION = """### denial_of_service
- Attacks that DISRUPT service availability rather than gaining access or stealing data
- Includes: DoS modules, floods, slowloris, crash exploits, work that grows fast
- Key distinction: goal is DISRUPTION/CRASH/UNAVAILABILITY — no shell, no credentials, no data theft
- Keywords: dos, denial of service, crash, disrupt, slowloris, flood, exhaust, stress test, take down, slow input
"""

_SQLI_SECTION = """### sql_injection — SQL Injection
- SQL injection testing against web applications using SQLMap and manual techniques
- Includes: error-based, union-based, blind boolean, blind time-based, out-of-band (OOB/DNS exfiltration)
- Key distinction: injecting SQL SYNTAX into application parameters to extract data or gain access (an operator or filter OBJECT for an ORM or document database is orm_nosql_injection when that skill is listed, else here)
- Keywords: SQL injection, SQLi, sqlmap, database dump, union select, blind injection, WAF bypass, authentication bypass
"""

_ORM_NOSQL_SECTION = """### orm_nosql_injection - ORM Leak / NoSQL Operator Injection
- Abuse a filter, operator or query OBJECT the app hands to an ORM or document database, to learn a hidden field or make a query match
- Includes: lookups on hidden or related fields, JSON `where` / `orderBy`, GraphQL arguments, operators in a login or token field
- Key distinction: an operator or field path reaches the database QUERY; not SQL syntax, a wrong TYPE that fools code, or a changed id
- Keywords: ORM injection, ORM leak, Prisma filter, Django lookup, Sequelize operator, TypeORM where, Ransack, query operator injection, NoSQL injection, NoSQLi, MongoDB operator, $ne, $regex, $where, GraphQL filter injection
"""

_XSS_SECTION = """### xss — Cross-Site Scripting (XSS)
- XSS testing against web applications using dalfox, kxss, Playwright DOM analysis, and manual context-aware payloads
- Includes: reflected XSS, stored XSS, DOM-based XSS, blind XSS via OOB callbacks, CSP bypass
- Key distinction: injecting JavaScript that executes in a victim's browser context (vs sql_injection which targets the DB, vs ssrf which targets the backend)
- Keywords: XSS, cross-site scripting, reflected XSS, stored XSS, DOM XSS, blind XSS, dalfox, mXSS, DOMPurify, sanitizer, CSTI, AngularJS, script injection, innerHTML
"""

_WEB_CACHE_SECTION = """### web_cache_poisoning - Web Cache Poisoning and Deception
- An input outside the cache key changes the page that others get, or a private page lands in a shared cache
- Key distinction: the STORE is the flaw. A desync is http_request_smuggling
- Keywords: web cache poisoning, unkeyed header, unkeyed parameter, cache key, cache buster, cache deception, fat GET, framework cache, Next.js cache, Nuxt cache, Param Miner
"""

_HTTP_SMUGGLING_SECTION = """### http_request_smuggling - HTTP Request Smuggling / Desync
- Desynchronize a FRONT tier (reverse proxy / load balancer / CDN / cache) and the BACK-END app so a smuggled request is interpreted differently by each - reaching endpoints the front tier blocks, poisoning another user's request, or bypassing front-enforced access controls
- Includes: CL.TE, TE.CL, TE.TE (obfuscated Transfer-Encoding), CL.0 / request-queue poisoning, cache poisoning via smuggling
- Key distinction: the flaw is in how a CHAIN of HTTP processors (a proxy/cache in FRONT of a distinct app server) disagree on where one request ends - not a single app parameter (SQLi/XSS) or a URL fetcher (SSRF)
- Keywords: request smuggling, HTTP desync, CL.TE, TE.CL, Transfer-Encoding, Content-Length, chunked, front-end/back-end, reverse proxy, load balancer, request queue poisoning, connection reuse
"""

_SSRF_SECTION = """### ssrf — Server-Side Request Forgery (SSRF)
- SSRF testing against web applications: forcing the server to make requests to internal services, cloud metadata endpoints, or arbitrary destinations the attacker cannot reach directly
- Includes: classic / blind / semi-blind SSRF, cloud metadata pivots (AWS IMDS, GCP/Azure metadata), protocol smuggling (gopher, file, dict), DNS rebinding, URL parser confusion, redirect chains, internal port scanning via SSRF, RCE chains via Redis/FastCGI/Docker
- Key distinction: the server fetches an attacker-controlled URL (vs sql_injection which manipulates DB queries, vs xss which executes JS in a victim browser, vs phishing which builds artifacts for a target user)
- Keywords: SSRF, server-side request forgery, internal request, cloud metadata, IMDS, IMDSv2, gopher, redirect bypass, DNS rebinding, internal SSRF, blind SSRF, webhook abuse, URL fetcher, link preview, URL parser differential, CRLF injection, OAST callback
"""

_TEMPLATE_INJECTION_SECTION = """### template_injection - Server-Side Template, Expression and JavaScript Injection
- User input that the SERVER evaluates as a template or an expression: in-band, error-based (the value shows only in an exception), boolean and fully blind SSTI, expression language injection, and server-side JavaScript evaluated behind formula fields, rule engines and workflow expressions
- Key distinction: the input reaches a template or expression EVALUATOR inside the application (vs rce, where it reaches an operating system shell, a media converter, a JNDI lookup or a debug console; vs deserialization, where bytes are rebuilt into objects; vs xss, which also owns client-side templates that Angular or Vue evaluate in the browser)
- Keywords: SSTI, server-side template injection, template injection, Jinja2, Twig, Freemarker, Velocity, Thymeleaf, ERB, Smarty, Mako, Handlebars, Pug, EJS, expression language injection, SpEL, OGNL, MVEL, server-side JavaScript injection, vm escape, sstimap
"""

_RCE_SECTION = """### rce — Remote Code Execution (RCE) / Command Injection
- RCE testing against web applications and services: forcing the target to execute attacker-controlled code via OS command injection, server-side template injection (SSTI), insecure deserialization, dynamic eval / expression languages, media + document pipelines, or SSRF-to-RCE chains
- Includes: command injection (commix), SSTI across Jinja2/Twig/Freemarker/Velocity/EJS/Thymeleaf (sstimap), Java deserialization gadget chains (ysoserial: URLDNS, CommonsCollections, Spring), PHP unserialize, Python pickle, Ruby Marshal, .NET ViewState, OGNL/SpEL/MVEL injection, ImageMagick/Ghostscript/ExifTool/LaTeX pipeline RCE, Log4Shell-style JNDI lookups, Spring4Shell, Struts S2-045, container/k8s escape probes, OOB DNS oracles via interactsh, and the debug consoles, actuator and Ignition endpoints recon's route exposure scan flagged (proving their state without exploiting them)
- Key distinction: code or shell commands execute on the SERVER (vs xss which runs JS in a victim browser, vs sql_injection which only injects SQL into a DB, vs ssrf which forces outbound HTTP fetches without code execution, vs cve_exploit which uses Metasploit modules against pre-known CVEs in network services, vs path_traversal which only reads files unless escalated via a wrapper-and-log-poisoning chain, vs template_injection, which owns input a template or expression engine evaluates: SSTI, expression language injection and server-side JavaScript eval go there when that skill is listed, else here, vs deserialization, which owns a request that NAMES a deserialization sink, a serializer/format, or a gadget tool when that skill is listed, else here — rce stays for GENERIC code execution when the user has not committed to a deserialization angle)
- Keywords: RCE, remote code execution, command injection, code injection, shell injection, exec, system command, log4shell, log4j, spring4shell, struts, ImageMagick, ImageTragick, Ghostscript, ExifTool, JNDI, argument injection, container escape, docker.sock, Werkzeug debugger, debug console, actuator env, heapdump, Ignition
"""

_DESERIALIZATION_SECTION = """### deserialization — Insecure Deserialization
- Confirming and exploiting an untrusted byte-stream sink that flows attacker-controlled bytes into a language-level deserializer, across Java (ObjectInputStream, Jackson/FastJSON polymorphic typing, XMLDecoder, XStream, SnakeYAML, Hessian), PHP (unserialize, PHAR), Python (pickle, yaml.unsafe_load), .NET (BinaryFormatter, LosFormatter, ViewState, JSON.NET TypeNameHandling), and Ruby (Marshal, Psych.load)
- Reuses recon's serialized_scan candidates (source="serialized_scan", needs_agent_confirmation) FIRST: confirm with a NON-DESTRUCTIVE out-of-band oracle (URLDNS, pickle __reduce__ DNS, etc.) before any code-execution gadget, then report finding_type="vulnerability_confirmed" carrying the candidate id so it promotes
- Includes: ysoserial / phpggc / marshalsec gadget chains, Apache Shiro rememberMe cookies, JNDI/LDAP referral, PHAR polyglots via uploads, ViewState without MAC, @class / @type / $type JSON typing, secret_key_base Marshal cookies, OOB DNS oracles via interactsh
- Key distinction: the sink is a SERIALIZER that reconstructs an object graph from attacker bytes, and the request NAMES a deserialization sink, a serializer/format, or a gadget tool (vs rce which is the broader choice for generic command execution or media-pipeline RCE when the user has NOT committed to a deserialization angle; vs template_injection for SSTI and expression languages (rce when that skill is off); vs path_traversal which only reads files unless it chains a phar:// wrapper; vs cve_exploit which runs a canned Metasploit module instead of hand-forging the gadget)
- Keywords: insecure deserialization, deserialization gadget, gadget chain, unserialize, ObjectInputStream, readObject, ysoserial, marshalsec, phpggc, PHAR, PHAR polyglot, pickle exploit, pickle RCE, yaml.unsafe_load, Marshal.load, BinaryFormatter, LosFormatter, ViewState, __VIEWSTATE, NetDataContractSerializer, JSON.NET TypeNameHandling, FastJSON autoType, Jackson polymorphic typing, SnakeYAML, Hessian, Kryo, secret_key_base Marshal, cookie unserialize, rO0AB, gASV
"""

_PATH_TRAVERSAL_SECTION = """### path_traversal — Path Traversal / LFI / RFI
- File-disclosure testing against web applications: coercing the target to read or include files outside the intended root via `../` traversal, encoded variants, normalisation gaps, PHP wrappers (`php://filter`, `data://`, `expect://`, `zip://`), log poisoning, remote inclusion (RFI) via `http://`/`ftp://` schemes, and archive-extraction (Zip Slip)
- Includes: classic path traversal, Local File Inclusion (LFI), Remote File Inclusion (RFI), PHP wrapper-driven source disclosure, log poisoning to RCE, /proc and cloud-credential file reads, parser/normalisation mismatches across nginx + backend (`..;/`, `%252f` double-decode), Windows UNC and absolute-path acceptance, archive entries with `../` or symlinks that escape the extraction directory, and files recon found served directly from the web root: .git, .svn, .hg, .env, web.config, backups
- Key distinction: the goal is to READ (or write, delete) a file outside the intended root (vs sql_injection which targets the database, vs xss which executes JS in a browser, vs ssrf which forces outbound HTTP fetches without filesystem access, vs rce which runs code on the server unless this skill chains LFI + log poisoning to escalate, vs cve_exploit which uses Metasploit modules against pre-known CVEs). A traversal REACHES a file; a directly served file is still this skill when recon flagged it
- Keywords: path traversal, directory traversal, LFI, local file inclusion, RFI, remote file inclusion, file inclusion, file read, arbitrary file read, arbitrary file delete, ../, %2e%2e%2f, php://filter, data://, expect://, zip://, file://, log poisoning, /etc/passwd, /etc/hosts, web.config, win.ini, wp-config, .env disclosure, SecLists fuzz file, nginx alias bypass, ..;/, double-decode, Zip Slip, archive extraction, tarslip, symlink archive, exposed .git, git dump, .svn, exposed env file, backup file
"""

_UNCLASSIFIED_INTRO = """### <descriptive_term>-unclassified
- ANY exploitation request that does NOT clearly fit the enabled attack skills above
- The agent has no specialized workflow for these — it will use available tools generically
"""

_UNCLASSIFIED_FORMAT = """- You MUST create a short, descriptive snake_case term followed by "-unclassified"
- Format: `<term>-unclassified` where term is 1-4 lowercase words joined by underscores
- Example values: "file_upload-unclassified", "race_condition-unclassified", "mass_assignment-unclassified"
- Keywords: file upload, privilege escalation, race conditions
- Example requests:
  - "Try to upload a web shell" -> "file_upload-unclassified"
  - "Test for a race condition on the coupon endpoint" -> "race_condition-unclassified"
"""

#: What _UNCLASSIFIED_FORMAT says about a race. Right while nothing else takes it; with the
#: race_condition skill offered it would pull the request away from that skill.
_UNCLASSIFIED_RACE = (
    '"race_condition-unclassified", ',
    ", race conditions",
    '  - "Test for a race condition on the coupon endpoint" -> "race_condition-unclassified"\n',
)

#: "Not this, use that skill" lines of the unclassified section. Each shows only while its
#: skill is offered: the model answers with any skill the prompt names, on or off.
_UNCLASSIFIED_DISTINCTIONS = {
    'phishing_social_engineering':
        "- **Key distinction from phishing:** the attacker directly interacts with a SERVICE/APPLICATION, NOT generating a payload for a target user to execute\n"
        '  - "Try to abuse the bulk-export endpoint" → unclassified (attacker sends crafted input to a web service)\n'
        '  - "Generate a reverse shell payload" → phishing (attacker creates a file for a target user to execute)',
    'sql_injection':
        "- **Key distinction from sql_injection:** if the request is specifically about SQL injection, use the `sql_injection` skill instead",
    'orm_nosql_injection':
        "- **Key distinction from orm_nosql_injection:** if the request is specifically about an ORM leak, NoSQL / MongoDB operators, or a filter object on a hidden field, use the `orm_nosql_injection` skill instead",
    'xss':
        "- **Key distinction from xss:** if the request is specifically about XSS, cross-site scripting, or JavaScript injection in a browser, use the `xss` skill instead",
    'ssrf':
        "- **Key distinction from ssrf:** if the request is specifically about SSRF, server-side request forgery, cloud metadata access, or forcing the server to make outbound requests, use the `ssrf` skill instead",
    'rce':
        "- **Key distinction from rce:** if the request is specifically about command injection, SSTI, eval / OGNL / SpEL injection, media-pipeline RCE, or any other path leading to remote CODE/SHELL execution on the server, use the `rce` skill instead",
    'path_traversal':
        "- **Key distinction from path_traversal:** if the request is specifically about path traversal, directory traversal, LFI, RFI, file inclusion, PHP wrappers (`php://filter`, `data://`, `expect://`), log poisoning, or Zip Slip / archive-extraction file writes, use the `path_traversal` skill instead",
    'web_cache_poisoning':
        "- **Key distinction from web_cache_poisoning:** if the request is about what a shared or framework cache stores and gives to other visitors, use the `web_cache_poisoning` skill instead",
    'xxe':
        "- **Key distinction from xxe:** if the request is specifically about XXE, XML external entities, an attacker-supplied DOCTYPE / ENTITY / DTD, XInclude, or an XML parser processing untrusted XML (SOAP, `.wsdl`, XML upload such as SVG / DOCX), use the `xxe` skill instead",
    'federated_identity':
        "- **Key distinction from federated_identity:** if the request is specifically about OAuth, OIDC, SAML or SSO, use the `federated_identity` skill instead",
    'account_takeover':
        "- **Key distinction from account_takeover:** if the request is specifically about a password reset, a second factor, recovery codes or linked accounts, use the `account_takeover` skill instead",
    'business_logic':
        "- **Key distinction from business_logic:** if the request is specifically about paying less, skipping a payment step, coupons, refunds, paid features, or a rate limit or captcha outside a login, use the `business_logic` skill instead",
    'race_condition':
        "- **Key distinction from race_condition:** if the request is specifically about requests that must overlap (a race, a double spend, one code used twice in parallel), use the `race_condition` skill instead",
    'supply_chain_cicd':
        "- **Key distinction from supply_chain_cicd:** if the request is about a build workflow, a package takeover, dependency confusion or an update channel, use the `supply_chain_cicd` skill instead",
    'llm_application_attack':
        "- **Key distinction from llm_application_attack:** if the request is about an AI feature of the target (chatbot, assistant, RAG, agent), use the `llm_application_attack` skill instead",
    'api_protocol_attacks':
        "- **Key distinction from api_protocol_attacks:** if the request is about a GraphQL field or mutation, gRPC and its JSON path, or who may send a webhook, use the `api_protocol_attacks` skill instead",
    'cloud_iam':
        "- **Key distinction from cloud_iam:** if the request is about what an AWS, Azure or Google identity that is already held may do, use the `cloud_iam` skill instead",
    'parser_differential':
        "- **Key distinction from parser_differential:** if the request is about two parts that read one value differently (a field sent twice, two parsers, a name in other letters), use the `parser_differential` skill instead",
    'client_side_dom':
        "- **Key distinction from client_side_dom:** if the request is about a link or stored value that changes which address the page's own script asks for (CSPT), DOM clobbering, or an answer that lands on the wrong object, use the `client_side_dom` skill instead",
    'cross_origin_attacks':
        "- **Key distinction from cross_origin_attacks:** if the request is about what a page on another website can send, open or find out through the browser of a signed-in user (forged form, WebSocket, markup or styles without script, XS-Leaks), use the `cross_origin_attacks` skill instead",
}

#: What has a skill of its own and belongs to rce while that skill is off.
_HOUSED_BY_RCE = {
    'template_injection': "SSTI, expression language injection or server-side JavaScript eval",
    'deserialization': "a deserialization sink or gadget chain",
}


def _unclassified_section(offered: set[str]) -> str:
    """The unclassified section, naming only the skills this classification offers."""
    lines = []
    for skill_id, line in _UNCLASSIFIED_DISTINCTIONS.items():
        if skill_id not in offered:
            continue
        if skill_id == 'rce':
            line += " (" + "; ".join(
                f"{what} goes to `{sid}` when that skill is enabled, else to `rce`" if sid in offered
                else f"{what} goes to `rce` too"
                for sid, what in _HOUSED_BY_RCE.items()) + ")"
        lines.append(line + "\n")
    if 'rce' not in offered:
        lines += [f"- **Key distinction from {sid}:** if the request is specifically about {what}, "
                  f"use the `{sid}` skill instead\n"
                  for sid, what in _HOUSED_BY_RCE.items() if sid in offered]
    fixed = _UNCLASSIFIED_FORMAT
    if 'race_condition' in offered:
        for text in _UNCLASSIFIED_RACE:
            fixed = fixed.replace(text, "")
    return _UNCLASSIFIED_INTRO + "".join(lines) + fixed


_RACE_CONDITION_SECTION = """### race_condition - Race Conditions and Limit Overrun
- The server refuses the second request when it comes later, but accepts both when they arrive at the same moment, so a limit, a balance, a single-use code or a record breaks
- Key distinction: the requests must OVERLAP. If they also work one after the other it is business_logic when that skill is listed, else access_control
- Keywords: race condition, TOCTOU, time-of-check time-of-use, limit overrun, double spend, single-packet attack, last-byte sync, concurrent requests, parallel requests, simultaneous requests, race window, multi-endpoint race
"""

_BUSINESS_LOGIC_SECTION = """### business_logic - Business Logic and Payment Abuse
- A customer breaks a business rule with normal requests: pays less, skips a payment step, uses a benefit twice, gets past a limit
- Key distinction: the user's OWN cart, order or plan ends wrong, and the requests work one after the other
- Keywords: business logic, payment bypass, price tampering, discount abuse, coupon stacking, refund abuse, cashback loop, negative quantity, currency confusion, checkout flow, order confirmation, trial abuse, downgrade abuse, paid feature, entitlement, feature flag, referral abuse, purchase limit, captcha bypass, rate limit bypass
"""

_API_PROTOCOL_SECTION = """### api_protocol_attacks - GraphQL, gRPC and Webhook Trust
- One door to an API checks who is asking, another door to the same data or function does not
- Keywords: GraphQL authorization, GraphQL field, GraphQL mutation, nested resolver, introspection, gRPC, gRPC-web, JSON transcoding, protobuf, webhook signature, webhook replay, unsafe consumption of APIs
"""

_ACCESS_CONTROL_SECTION = """### access_control — Broken Access Control / Authorization Bypass
- Defeating an authentication or authorization decision that has NO injection, inclusion, or template surface: reaching a resource, function, role, or object the request is not supposed to be allowed
- Includes: authentication-logic bypass at a login / credential form (defeating the credential CHECK itself by the shape or TYPE of the submitted values — input-type confusion, loose / type-juggling comparisons, and client-trusted or default auth-state logic — rather than by discovering a valid password), forced browsing / function-level access to hidden or admin endpoints, vertical + horizontal privilege escalation, IDOR / BOLA (object-level authorization via numeric/UUID/filename/token references), HTTP verb / method tampering and method-override headers, 401/403 bypass via path normalization (trailing slash, `%2e`, `%2f`, double-encoding, `..;/`) and trust headers (X-Original-URL, X-Rewrite-URL, X-Forwarded-For, X-Custom-IP-Authorization), parameter / hidden-field / cookie role tampering, mass assignment, JWT CLAIM tampering (trusting an unverified or forged claim when the signature is not properly checked - the CRYPTOGRAPHIC break of a JWT is crypto_attack), CORS and GraphQL/API authorization flaws, skipped steps, revoked access, and recon's route-exposure leads: unauthenticated internal/admin/debug/old-version/export/upload routes, excessive data and PII in responses, CORS, logged-in content served from cache, client-side-only gating
- Key distinction: the goal is to defeat an ACCESS DECISION by changing the request shape (method, path form, trusted header, client-supplied role/id, token claim, or the type/presence of a submitted credential field) — NOT to inject code/SQL/templates (rce / sql_injection), run JS in a browser (xss), read files outside the web root (path_traversal), forge server-side requests (ssrf), or GUESS a valid secret (brute_force_credential_guess — that is only for when a real credential must be discovered, not for a login defeated by malformed/mistyped inputs or a comparison flaw)
- A plain login form, or an explicit "bypass the login / get in as admin" objective, belongs HERE first when the credential may not need to be guessed — test the authentication-logic bypass before assuming a password must be brute-forced
- Keywords: access control, broken access control, authorization bypass, authentication bypass, auth bypass, login bypass, login form bypass, bypass the login, type juggling, loose comparison, input type confusion, magic hash, IDOR, BOLA, insecure direct object reference, privilege escalation, forced browsing, function-level authorization, method tampering, verb tampering, HTTP method bypass, 401 bypass, 403 bypass, X-Original-URL, X-Forwarded-For bypass, trust header, hidden field, isAdmin, role tampering, mass assignment, JWT claim tampering, JWT bypass, CORS misconfiguration, unauthenticated endpoint, route exposure, excessive data exposure, PII exposure, old API version
"""

_FEDERATED_IDENTITY_SECTION = """### federated_identity - OAuth / OIDC / SAML Sign-in
- Attack the protocol between an app and its identity provider: where the code, token or assertion goes, and whether the app checks whom it is for
- Includes: weak redirect_uri checks, leaked codes, tokens of another client, consent, a moved signed assertion, missing state
- Key distinction: an identity provider takes part, and its signature stays VALID
- Keywords: OAuth, OIDC, OpenID Connect, redirect_uri, authorization code, PKCE, id_token, token substitution, implicit flow, scope escalation, consent bypass, SAML, SAMLResponse, XML signature wrapping, XSW, IdP, SSO, single sign-on, account squatting
"""

_ACCOUNT_TAKEOVER_SECTION = """### account_takeover - Account Takeover (Sign-in and Recovery)
- Attack the app's own reset, second-factor, recovery and linking flows: a step is missing, skipped, repeated or predicted
- Includes: guessable or poisoned reset links, no limit on wrong codes, accounts merged by e-mail
- Key distinction: the FLOW fails; no password is guessed, no token is decrypted or forged
- Keywords: account takeover, ATO, password reset, reset token, 2FA bypass, MFA bypass, second factor, OTP, one-time code, backup codes, recovery codes, account merge, account linking, pre-account takeover, cookie tossing, session fixation, password confirmation
"""

_XXE_SECTION = """### xxe - XML External Entity (XXE) Injection
- Coerce a server-side XML parser that resolves external entities into reading local files, forging server-side requests (SSRF), or leaking data in-band, via error messages, or out-of-band
- Includes: classic in-band file read (`file://`), base64 source read via a PHP stream filter, error-based exfiltration through an external OR a local system DTD (parameter entities), blind out-of-band (OOB) exfiltration via a hosted DTD + callback, SSRF / cloud-metadata via entity URLs, XInclude when the DOCTYPE is stripped, content-type switching (JSON / form to XML), and XXE inside uploads (SVG, DOCX / XLSX / OOXML, SAML)
- Key distinction: the flaw is in how the server PARSES an attacker-supplied XML document (a DOCTYPE / ENTITY / DTD it processes), NOT a URL/host PARAMETER the app fetches (that is ssrf), NOT a PATH parameter file read (that is path_traversal), NOT code execution on the server (that is rce), and NOT a database query (that is sql_injection)
- Keywords: XXE, XML external entity, XML injection, DOCTYPE, ENTITY, external entity, DTD, parameter entity, XInclude, blind XXE, out-of-band XXE, external DTD, SOAP XXE, wsdl, SVG upload XXE, OOXML XXE, docx XXE, SAML XXE
"""

_CRYPTO_ATTACK_SECTION = """### crypto_attack - Cryptographic Attacks
- Break a cryptographic construction the app trusts: DECRYPT or FORGE an attacker-controllable ciphertext, cookie, token, signature, or MAC by exploiting HOW it is encrypted, signed, hashed, or generated, or never checked - not by guessing a secret
- Includes: CBC padding oracle (decrypt + forge), CBC / stream ciphertext malleability and bit-flipping, ECB block analysis (cut-and-paste, byte-at-a-time), IV / nonce misuse, stream-cipher keystream / nonce reuse (two-time pad), JWT signature attacks (alg:none, HS/RS algorithm confusion, weak-secret cracking, kid / jwk / jku key injection), hash length extension on `H(secret || message)`, HMAC / MAC forgery, RSA weaknesses (small e, shared / close primes, Wiener, Hastad, Bleichenbacher), predictable token / PRNG / seed reconstruction (LCG, Mersenne Twister, time-seeded), plus classical-cipher and multi-layer encoding breaks
- Key distinction: the flaw is in the CRYPTO itself - a decrypt / verify oracle, ciphertext malleability, a weak or forgeable key / signature, or predictable randomness lets you recover or forge the trusted value. WHETHER a signature is checked is asked HERE; a role won with a claim nobody checks, or by request shape, is access_control, NOT a deserialization gadget that runs code (deserialization when that skill is enabled, else rce), NOT SQL / template / command injection, and NOT guessing a valid login password (brute_force_credential_guess)
- If a secret is carried in an encrypted / signed / encoded token you control (a cookie, token, signature, or ciphertext parameter whose plaintext you cannot read directly), attack the token's cryptography HERE rather than trying to recover the secret indirectly (guessing or brute-forcing it, or deriving it from a side channel)
- Decisive trigger: the MOMENT the objective is gated by such an opaque / encoded / encrypted value the server decrypts or verifies, treat it as a crypto target - `switch_skill` to crypto_attack and transition to exploitation to attack its construction, rather than staying in reconnaissance to enumerate or re-fingerprint it
- Keywords: crypto, cryptography, padding oracle, CBC, ECB, block cipher, stream cipher, AES, DES, cipher, ciphertext, decrypt, encryption, IV, bit flipping, ciphertext malleability, keystream reuse, nonce reuse, two-time pad, XOR cipher, JWT signature, algorithm confusion, alg none, HS256, RS256, weak JWT secret, JWK injection, JKU injection, kid injection, hash length extension, MAC forgery, HMAC, RSA, modulus factoring, Wiener, Hastad, Fermat, Bleichenbacher, LCG, Mersenne Twister, predictable token, weak PRNG, seed prediction, weak encryption, weak cryptography, signed cookie, timing attack, constant-time, bcrypt cost, salt
"""

_LLM_APPLICATION_SECTION = """### llm_application_attack - Attacks on an AI Feature of the Target
- Make the target's own chatbot, assistant, AI search or agent reach data, functions or code its user may not
- Keywords: prompt injection, indirect prompt injection, jailbreak, LLM, chatbot, AI assistant, AI agent, tool calling, function calling, excessive agency, RAG, model extraction, data poisoning, cross-tenant LLM
"""

_CLOUD_IAM_SECTION = """### cloud_iam - Rights of a Held Cloud Identity
- What an AWS, Azure or Google identity that is already held may do, and whether it can become a stronger one
- Key distinction: the RIGHTS are the flaw. Reading a role's keys through the target is ssrf
- Keywords: IAM, AWS IAM, GCP IAM, PassRole, AssumeRole, permissions boundary, Entra ID, Entra role, Azure RBAC, role assignment, testIamPermissions, service account, service principal
"""

_PARSER_DIFFERENTIAL_SECTION = """### parser_differential - Parser Differentials and Unicode Normalization
- Two parts of the target read ONE value differently: the check takes one reading, the action the other
- Key distinction: no URL fetch (ssrf), no dots or slashes in a path (access_control)
- Keywords: parser differential, duplicate JSON keys, duplicate field, HTTP parameter pollution, unicode normalization, fullwidth, homoglyph, dotless i, case folding, content-type confusion, multipart confusion
"""

_CLIENT_SIDE_DOM_SECTION = """### client_side_dom - What the Page's Own Script Is Led To Do
- A link, stored value or uploaded file leads the app's own script to another address (client-side path traversal), a named element replaces a global it reads, or a late answer lands on the wrong object
- Key distinction: no script of the attacker runs. That is xss
- Keywords: CSPT, CSPT2CSRF, client-side traversal, DOM clobbering, single-page app route, out-of-order answers
"""

_CROSS_ORIGIN_ATTACKS_SECTION = """### cross_origin_attacks - Cross-Origin Attacks
- What another website can make a signed-in user's browser send, open or reveal, without script on the target
- Key distinction: the OTHER SITE acts. CORS is access_control, script is xss, login CSRF is federated_identity
- Keywords: cross-site request forgery, CSRF token, cross-site WebSocket hijacking, CSWSH, SameSite, dangling markup, CSS injection, CSS exfiltration, XS-Leaks, cross-site leak, ETag leak, connection pool
"""

# Map of built-in skill ID -> (section text, unique label of one or two letters that no prompt shows, skill ID)
_BUILTIN_SKILL_MAP = {
    'phishing_social_engineering': (_PHISHING_SECTION, 'a', 'phishing_social_engineering'),
    'brute_force_credential_guess': (_BRUTE_FORCE_SECTION, 'b', 'brute_force_credential_guess'),
    'cve_exploit': (_CVE_EXPLOIT_SECTION, 'c', 'cve_exploit'),
    'denial_of_service': (_DOS_SECTION, 'd', 'denial_of_service'),
    'sql_injection': (_SQLI_SECTION, 'e', 'sql_injection'),
    'xss': (_XSS_SECTION, 'f', 'xss'),
    'ssrf': (_SSRF_SECTION, 'g', 'ssrf'),
    'template_injection': (_TEMPLATE_INJECTION_SECTION, 'o', 'template_injection'),
    'rce': (_RCE_SECTION, 'h', 'rce'),
    'deserialization': (_DESERIALIZATION_SECTION, 'n', 'deserialization'),
    'path_traversal': (_PATH_TRAVERSAL_SECTION, 'i', 'path_traversal'),
    'access_control': (_ACCESS_CONTROL_SECTION, 'j', 'access_control'),
    'web_cache_poisoning': (_WEB_CACHE_SECTION, 'x', 'web_cache_poisoning'),
    'http_request_smuggling': (_HTTP_SMUGGLING_SECTION, 'k', 'http_request_smuggling'),
    'xxe': (_XXE_SECTION, 'l', 'xxe'),
    'crypto_attack': (_CRYPTO_ATTACK_SECTION, 'm', 'crypto_attack'),
    'federated_identity': (_FEDERATED_IDENTITY_SECTION, 'q', 'federated_identity'),
    'orm_nosql_injection': (_ORM_NOSQL_SECTION, 'p', 'orm_nosql_injection'),
    'account_takeover': (_ACCOUNT_TAKEOVER_SECTION, 'r', 'account_takeover'),
    'business_logic': (_BUSINESS_LOGIC_SECTION, 's', 'business_logic'),
    'race_condition': (_RACE_CONDITION_SECTION, 't', 'race_condition'),
    'supply_chain_cicd': (_SUPPLY_CHAIN_CICD_SECTION, 'u', 'supply_chain_cicd'),
    'llm_application_attack': (_LLM_APPLICATION_SECTION, 'v', 'llm_application_attack'),
    'api_protocol_attacks': (_API_PROTOCOL_SECTION, 'w', 'api_protocol_attacks'),
    'cloud_iam': (_CLOUD_IAM_SECTION, 'ab', 'cloud_iam'),
    'parser_differential': (_PARSER_DIFFERENTIAL_SECTION, 'aa', 'parser_differential'),
    'client_side_dom': (_CLIENT_SIDE_DOM_SECTION, 'y', 'client_side_dom'),
    'cross_origin_attacks': (_CROSS_ORIGIN_ATTACKS_SECTION, 'z', 'cross_origin_attacks'),
}

#: One more line on the section of a skill that owns recon's injection leads. Shown only
#: while the project runs that scan, so the prompt of every other project is unchanged.
_INJECTION_POINT_HINTS = {
    'ssrf': "- Recon's injection point scan ran on this project: pick this skill to prove its SSRF leads "
            "(injection_class 'ssrf': fields that may make the server fetch an address)\n",
    'sql_injection': "- Recon's injection point scan ran on this project: pick this skill to prove its query leads "
                     "(injection_class sql_injection, query_injection, xpath_injection, ldap_injection, "
                     "nosql_injection unless a skill for NoSQL injection is listed), and for \"the injection "
                     "leads\" without a class\n",
    'orm_nosql_injection': "- Recon's injection point scan ran on this project: pick this skill to prove its "
                           "NoSQL leads (injection_class 'nosql_injection')\n",
    'rce': "- Recon's injection point scan ran on this project: pick this skill to prove its template_injection leads, "
           "unless a skill for template injection is listed, and a query_injection lead on a page that runs a program\n",
    'template_injection': "- Recon's injection point scan ran on this project: pick this skill to prove its "
                          "template injection leads (injection_class 'template_injection': fields a template "
                          "engine may evaluate)\n",
}


def _skill_section(skill_id: str) -> str:
    section = _BUILTIN_SKILL_MAP[skill_id][0]
    if skill_id in _INJECTION_POINT_HINTS and get_setting('INJECTION_POINT_SCAN_ENABLED', False):
        section += _INJECTION_POINT_HINTS[skill_id]
    return section


# Classification instructions for built-in skills (no priority — best match wins)
_CLASSIFICATION_INSTRUCTIONS = {
    'phishing_social_engineering': """   - **phishing_social_engineering**:
      - Is the request asking to GENERATE, CREATE, or SET UP a payload, malicious file, document, backdoor, reverse shell, one-liner, or delivery server?
      - Will the output be something a target user must execute, open, click, or install on their machine?
      - Does it mention msfvenom, handler, multi/handler, web delivery, HTA server, encoding for AV evasion?
      - Does it mention sending something via email to a target person?""",
    'brute_force_credential_guess': """   - **brute_force_credential_guess**:
      - Does the request mention password guessing, brute force, credential attacks, wordlists, or a default login?
      - Does it target a login service (SSH, FTP, MySQL, etc.) with credential-based attack?
      - Does the win REQUIRE discovering a real, valid secret that genuinely exists? If a web login could instead be defeated by the request shape or malformed/mistyped inputs or a comparison/trust flaw, classify **access_control** FIRST and fall back to brute force only after that bypass is ruled out — do not brute-force a login before its authentication-logic bypass has been tried.""",
    'cve_exploit': """   - **cve_exploit**:
      - Does the request mention a specific CVE ID or Metasploit exploit module to use DIRECTLY against a service?
      - Does it describe exploiting a service vulnerability where NO target user interaction is needed?""",
    'denial_of_service': """   - **denial_of_service**:
      - Is the goal to DISRUPT, CRASH, or make a service UNAVAILABLE (not to gain access)?
      - Does it mention DoS, flooding, slowloris, stress test, take down, or ask if work grows with the input or a form mails without limit?
      - Is the user NOT trying to get a shell, steal data, or obtain credentials?""",
    'sql_injection': """   - **sql_injection**:
      - Does the request mention SQL injection, SQLi, database dumping, or union/blind injection?
      - Does it target a web application parameter with SQL-specific attack intent?
      - Does it mention sqlmap, WAF bypass for SQL, authentication bypass via SQL, or OOB/DNS exfiltration?""",
    'xss': """   - **xss**:
      - Does the request mention XSS, cross-site scripting, JavaScript injection, or DOM sinks?
      - Does it target a web application input/parameter with the goal of executing JS in a victim browser?
      - Does it mention reflected/stored/DOM XSS, payload encoding, CSP bypass, blind XSS callbacks, or dalfox?""",
    'ssrf': """   - **ssrf**:
      - Does the request mention SSRF, server-side request forgery, internal request, or webhook abuse?
      - Does it target a URL/host/redirect parameter with the goal of forcing the server to fetch attacker-controlled or internal destinations?
      - Does it mention cloud metadata (IMDS, 169.254.169.254, metadata.google.internal), gopher://, DNS rebinding, or internal port scanning via URL fetcher?
      - Does it describe URL parser confusion, redirect chains, or CRLF injection in URL parameters?""",
    'template_injection': """   - **template_injection**:
      - Does the request name server-side template injection, a template engine (Jinja2, Twig, Freemarker, Velocity, Thymeleaf, ERB), or an expression language (SpEL, OGNL, MVEL)?
      - Does it ask whether the server EVALUATES what a user types: a template, subject, signature, formula, rule or expression field?
      - Does it describe server-side JavaScript reached through eval, Function or vm?
      - If the input reaches an operating system command, a media converter or JNDI, classify **rce** instead; if only the browser evaluates it, classify **xss**.""",
    'rce': """   - **rce**:
      - Does the request mention RCE, remote code execution, command injection, code injection, or shell execution on the server?
      - Does it mention server-side template injection (SSTI), Jinja2 / Twig / Freemarker / Velocity / EJS / Thymeleaf payloads? (classify **template_injection** instead when that skill is listed)
      - Does it mention eval / exec / OGNL / SpEL / MVEL injection, or expression-language abuse? (classify **template_injection** instead when that skill is listed)
      - Does it mention Log4Shell / JNDI, Spring4Shell, Struts S2-045, ImageMagick / Ghostscript / ExifTool / LaTeX pipeline RCE?
      - Does it describe a path that ends in a SHELL or CODE running on the server (not just data extraction or browser-side JS)?
      - If the request specifically NAMES a deserialization sink, a serializer/format, or a gadget tool (ysoserial / phpggc / pickle / unserialize / ViewState / Marshal), classify **deserialization** instead when that skill is listed, else **rce**; rce is also for generic code execution with no committed deserialization angle.""",
    'deserialization': """   - **deserialization**:
      - Does the request name a deserialization SINK (unserialize, readObject, pickle.loads, Marshal.load, BinaryFormatter, ViewState), a serializer/FORMAT (Java ObjectInputStream, PHP serialize, Python pickle, .NET BinaryFormatter, Ruby Marshal, SnakeYAML, Jackson/FastJSON polymorphic typing, Hessian), or a gadget TOOL (ysoserial, phpggc, marshalsec)?
      - Is the goal to confirm or exploit attacker-controlled bytes reconstructed into an object graph, or to confirm a recon serialized_scan candidate?
      - If so classify **deserialization**. If the request is generic RCE with no deserialization angle, classify **rce** instead.""",
    'path_traversal': """   - **path_traversal**:
      - Does the request mention path traversal, directory traversal, LFI, RFI, file inclusion, or arbitrary file read on the server?
      - Does it mention `../`, `%2e%2e%2f`, `..;/`, double-decode, or nginx alias bypass?
      - Does it mention PHP wrappers (`php://filter`, `data://`, `expect://`, `zip://`) or log poisoning to escalate LFI?
      - Does it mention reading sensitive files like `/etc/passwd`, `/etc/hosts`, `/proc/self/environ`, `wp-config.php`, `.env`, `web.config`, or cloud credential files?
      - Does it mention archive-extraction (Zip Slip / TarSlip), symlink-in-archive escapes, or writing files outside an extraction directory?
      - Key boundary: STOP before this skill if the goal is direct command execution -- that belongs to `rce` -- unless the request explicitly chains LFI + log poisoning to land RCE (then it stays here).""",
    'access_control': """   - **access_control**:
      - Is there an authentication / authorization wall (login prompt, `401`/`403`, "admin only" gate, a resource or object you should not be able to reach) with NO injection / inclusion / template surface?
      - Is this a plain login form or a "bypass the login / log in as admin" objective? Classify it HERE first: the flaw is often in HOW the app compares or trusts the submitted values (input-type confusion, loose or type-juggling comparison, client-trusted or default auth-state logic), defeated by the SHAPE or TYPE of the request rather than by a guessed password. Test that authentication-logic bypass before assuming credentials must be brute-forced.
      - PROXY-CHAIN CHECK: if the resource you cannot reach is an INTERNAL-ONLY virtual host, hostname, or backend whose name/authority the app itself discloses but a FRONT proxy rewrites or refuses, and recon shows a MULTI-TIER HTTP path (a reverse proxy / load balancer / cache in front of a distinct app server, betrayed by `Via` / `X-Upstream-Proxy` / differing `Server` or `X-*` headers), then the gate is enforced at the PROXY, not the app: this is a routing/desync problem — prefer `http_request_smuggling`. A login or admin panel in front of it is often a DECOY; do not sink the run into credential brute-forcing when the real wall is a proxy that rewrites the routing `Host`.
      - Would the bypass come from changing the REQUEST SHAPE — a different HTTP method/verb, a path/resource form, a trusted header, a client-supplied role/flag/id, a token claim, or the type/presence of a submitted credential field — rather than injecting a payload?
      - Does it mention access control, authorization/authentication bypass, IDOR/BOLA, privilege escalation, forced browsing, method/verb tampering, hidden fields, mass assignment, JWT tampering, CORS, or a skipped step in a multi-step flow?
      - Boundary: if the goal is specifically SQLi / XSS / SSRF / RCE / file read / credential guessing, use THAT skill instead — access_control is for defeating the access DECISION itself. Owned by another skill when it is listed, else here: a NAMED database operator (`password[$ne]`) or a filter on a hidden field is orm_nosql_injection; a sign-in through an identity provider (OAuth, OIDC, SAML) is federated_identity; a skipped second factor, a reset link, recovery codes or linked accounts are account_takeover; an own price, quantity, coupon or plan, or a skipped payment or order step, is business_logic; a check that fails only when requests OVERLAP is race_condition (else race_condition-unclassified); GraphQL, gRPC and webhook trust is api_protocol_attacks.""",
    'federated_identity': """   - **federated_identity**:
      - Does it name OAuth, OIDC, SAML, SSO, "Sign in with <provider>", an authorization code or an id_token?
      - Can a squatter lock the real owner out of the provider sign-in?
      - Boundary, when that skill is listed (else here): a broken signature or key is crypto_attack; SAML entities or DTD are xxe; accounts MERGED by e-mail, reset and MFA are account_takeover; a URL the server fetches is ssrf; a login with no provider is access_control.""",
    'web_cache_poisoning': """   - **web_cache_poisoning**:
      - Is it about what a CDN, proxy or framework cache stores and gives to other visitors?
      - Boundary: taking pages down through the cache is denial_of_service, when listed.""",
    'http_request_smuggling': """   - **http_request_smuggling**:
      - Does recon reveal a MULTI-TIER HTTP path - a reverse proxy, load balancer, CDN, or cache in FRONT of a distinct back-end app server (differing `Server`/`Via`/`X-Cache`/`X-*` proxy headers, hop-by-hop header differences, or a front tier that answers before the app)?
      - Is there a resource the FRONT tier blocks (401/403/redirect) that the back-end would serve if the request reached it directly - a front-enforced access control worth bypassing from behind?
      - Is there an INTERNAL-ONLY virtual host, hostname, or backend the app itself references (in a response header, a link, an error, or verbose output) that a DIRECT request cannot reach because the front tier rewrites the `Host` / authority? Reaching it requires smuggling a request whose `Host` / authority survives the front tier untouched - a strong smuggling tell even when a login or admin panel is the visible surface.
      - Is there a page (often reachable via weak or DEFAULT credentials) that REFLECTS the response of a SERVER-SIDE fetch the app makes to an internal host? That reflected fetch is your READ ORACLE for a response/desync: chain the default-credential foothold to reach it, then use smuggling to change what that internal fetch returns.
      - Do the two tiers appear to disagree on request framing - does the server react differently to a `Transfer-Encoding: chunked` + `Content-Length` combination, an obfuscated TE header, or trailing/pipelined bytes than a single server would?
      - Boundary: if there is only ONE HTTP server with no proxy/cache in front, or the goal is a single-parameter injection, use the matching skill instead. This skill defeats the request-boundary AGREEMENT between chained HTTP processors. A reply stored for others is web_cache_poisoning, when listed.""",
    'xxe': """   - **xxe**:
      - Does the request mention XXE, XML external entity, XML injection, a DOCTYPE / ENTITY / DTD, or XInclude?
      - Does the target parse attacker-supplied XML — a SOAP / XML-RPC endpoint, a `.wsdl`, an XML request body, or an upload that accepts SVG / DOCX / XLSX / SAML?
      - Is the goal to read local files, reach internal services, or exfiltrate data THROUGH the XML parser (in-band reflection, error-based, or out-of-band via an external/local DTD)?
      - Boundary: if the file read is via a PATH parameter use path_traversal; if a URL/host PARAMETER is fetched use ssrf; if code executes on the server use rce. xxe is specifically the abuse of XML entity / DTD processing. A moved or duplicated signed SAML assertion is federated_identity when that skill is listed, else access_control.""",
    'crypto_attack': """   - **crypto_attack**:
      - Is there an attacker-controllable ciphertext, cookie, token, signature, or MAC that the server DECRYPTS or VERIFIES, where the goal is to decrypt or FORGE it by breaking the crypto or by a check that is missing (not by guessing a password)?
      - Does the endpoint answer DIFFERENTLY for a malformed / bad-padding / bad-signature token than for a well-formed-but-wrong one (a padding or signature oracle)?
      - Does the material look like a block cipher (length a multiple of 8 / 16), ECB (repeating 16-byte blocks), a JWT (three dot-separated parts), a keyed hash / MAC trailer, an RSA n / e / c triple, or a predictable / sequential generated token?
      - Does it mention padding oracle, CBC / ECB, bit-flipping, keystream / nonce reuse, JWT alg:none / algorithm confusion / weak secret, hash length extension, RSA factoring, or predictable PRNG / token?
      - Boundary: "is its signature or expiry checked?" stays here, one app's two environments too; a role won by an unchecked claim or a request shape is access_control; a deserialization gadget that runs code is deserialization when that skill is enabled, else rce; guessing a real password is brute_force_credential_guess. A validly signed token accepted by the wrong app is federated_identity when that skill is listed, else access_control. A reset, one-time or recovery value that the app generates and only compares is account_takeover when that skill is listed, else here, whatever the decisive trigger says.""",
    'orm_nosql_injection': """   - **orm_nosql_injection**:
      - Does it name an ORM leak, NoSQL, MongoDB, Prisma, a Django lookup, or an operator (`$ne`, `$regex`), also in a login (`password[$ne]`)?
      - Is the goal to filter or sort by a field the response does not show?
      - Boundary, when listed (else unclassified): SQL syntax or sqlmap is sql_injection; "bypass the login" with no operator, or a selectable GraphQL field (api_protocol_attacks if listed), is access_control.""",
    'account_takeover': """   - **account_takeover**:
      - Does it name a reset, a second factor or one-time code, recovery codes, linked accounts, a password prompt, or who sets the session cookie?
      - Boundary, when that skill is listed (else here): guessing passwords is brute_force_credential_guess; a login beaten by input type is access_control; a token to decrypt or forge is crypto_attack; the OAuth / SAML protocol, or an owner LOCKED OUT, is federated_identity. One code twice AT ONCE is a race condition, never here.""",
    'business_logic': """   - **business_logic**:
      - Does it ask to pay less or get more on the user's own account, or to skip or forge a payment?
      - Does it ask if a limit, captcha or paid feature is enforced?
      - Boundary, when that skill is listed (else here): another person's order is access_control; a limit on a password login is brute_force_credential_guess, on a one-time code account_takeover; a cracked key is crypto_attack; a named CVE is cve_exploit. Requests that must OVERLAP are a race condition, never here.""",
    'race_condition': """   - **race_condition**:
      - Does the request ask to send two or more requests at the same moment, or in parallel, and see whether more than one passes?
      - Does it ask whether a limit, a balance or a single-use code holds when requests overlap, or whether two actions can hit one record together?
      - Boundary: many passwords in parallel are brute_force_credential_guess when that skill is listed; many one-time codes account_takeover when listed, else brute_force_credential_guess. Making the server slow is no race.""",
    'supply_chain_cicd': """   - **supply_chain_cicd**:
      - Is it about a build workflow, a release, a package or an update channel?
      - Boundary: a CVE to exploit in a running service is cve_exploit when that skill is listed, else unclassified.""",
    'llm_application_attack': """   - **llm_application_attack**:
      - Is the thing to test an AI feature of the target (a chat, an assistant, RAG, an agent's tools, a model behind an API)?
      - Boundary, when that skill is listed (else here): the same bug in a page or API with no model in between belongs to its own skill.""",
    'api_protocol_attacks': """   - **api_protocol_attacks**:
      - Is it about who may read a GraphQL field or run a mutation, a gRPC method or its JSON path, a forged or repeated webhook, or data trusted from another service?
      - Boundary, when listed (else here): a REST id or role is access_control; an address the server calls is ssrf.""",
    'cloud_iam': """   - **cloud_iam**:
      - Is a cloud key, role or service account in hand, and the question is what it may do?
      - Boundary: a leaked key alone, without that question, is no reason to pick this skill.""",
    'parser_differential': """   - **parser_differential**:
      - Is it about a check and a later step that read the same body, form or cookie in two ways?
      - Is it about a name or word in other letters that is joined or cleaned up after the check?""",
    'client_side_dom': """   - **client_side_dom**:
      - Can a link or a stored value change which address the page's own script asks for, or a global it reads?
      - Do quick clicks act on the wrong item?
      - Boundary: a file read on the server is path_traversal, when listed.""",
    'cross_origin_attacks': """   - **cross_origin_attacks**:
      - Does a page on another site act through the browser of somebody who is signed in to the target?
      - Is markup or CSS, without script, used to read a page?""",
}


def _plugin_section(skill) -> str:
    return f"### {skill.id} — {skill.name}\n{skill.section.strip()}"


def _plugin_criteria(skill) -> str:
    return f"   - **{skill.id}**:\n      {skill.criteria.strip()}"


# =============================================================================
# RUNTIME SKILL GUIDE — the SAME per-skill text step-1 shows, injected EVERY turn
# =============================================================================
# The classifier below runs ONCE, on the user's request text, before any recon,
# so in a black-box run it yields `recon-unclassified`. The real class is then
# chosen mid-run from LIVE EVIDENCE via `switch_skill` — but historically that
# runtime decision saw only bare class NAMES and fell back to priors (any
# login/401 -> sql_injection). This injects the FULL per-skill description +
# selection criteria (identical to what step-1 renders: the `_*_SECTION` from
# _BUILTIN_SKILL_MAP + the `_CLASSIFICATION_INSTRUCTIONS`) into every think turn,
# so the agent re-selects against the real discriminators. It lives in the cached
# prompt prefix, so after turn 1 it is billed at cache-read cost.
def build_skill_menu(enabled_builtins: set[str], enabled_user_skills: list[dict]) -> str:
    """Full per-skill selection text (step-1 sections + criteria) for every turn."""
    order = ['phishing_social_engineering', 'brute_force_credential_guess', 'cve_exploit',
             'supply_chain_cicd', 'denial_of_service', 'sql_injection', 'orm_nosql_injection', 'xss', 'client_side_dom', 'cross_origin_attacks', 'ssrf', 'template_injection', 'rce', 'deserialization', 'path_traversal', 'race_condition', 'business_logic', 'api_protocol_attacks', 'parser_differential', 'access_control',
             'federated_identity', 'account_takeover', 'web_cache_poisoning', 'http_request_smuggling', 'xxe', 'crypto_attack', 'llm_application_attack', 'cloud_iam']
    parts = [
        "## ATTACK SKILL SELECTION — re-evaluate EVERY turn\n"
        "Below is the full catalog of enabled attack classes, with the SAME description and "
        "selection criteria used to classify at session start. Match the STRONGEST evidence from "
        "the LIVE target to ONE class, then keep your active skill or `switch_skill` to the "
        "better-fitting class (switching needs no phase change).\n"
    ]
    for sid in order:
        if sid in enabled_builtins:
            parts.append(_skill_section(sid).rstrip())
            parts.append(_CLASSIFICATION_INSTRUCTIONS[sid])
    for skill in core_plugins.skills_in(enabled_builtins):
        parts += [_plugin_section(skill), _plugin_criteria(skill)]
    for skill in (enabled_user_skills or []):
        preview = skill.get('description') or skill.get('content', '')[:500]
        if not skill.get('description') and len(skill.get('content', '')) > 500:
            preview += "..."
        parts.append(f'### user_skill:{skill["id"]} — {skill["name"]}\n{preview}')
    return "\n".join(parts)


def classifiable_builtin_skills() -> set[str]:
    """The built-in skills a classification may answer: the enabled ones, minus those the
    Rules of Engagement prohibit. build_classification_prompt offers this set and
    classify_attack_path holds the answer to it.
    """
    offered = set(get_enabled_builtin_skills())
    if get_setting('ROE_ENABLED', False):
        if not get_setting('ROE_ALLOW_DOS', False):
            offered.discard('denial_of_service')
        if not get_setting('ROE_ALLOW_ACCOUNT_LOCKOUT', False):
            offered.discard('brute_force_credential_guess')
        if not get_setting('ROE_ALLOW_SOCIAL_ENGINEERING', False):
            offered.discard('phishing_social_engineering')
    return offered


def build_classification_prompt(objective: str) -> str:
    """Build a dynamic classification prompt based on enabled skills.

    Only includes sections for enabled built-in skills and any enabled user skills, and
    its fixed text names no other built-in skill.
    """
    enabled_builtins = classifiable_builtin_skills()
    enabled_user_skills = get_enabled_user_skills()

    # --- Header ---
    parts = [
        "You are classifying a penetration testing request to determine:\n"
        "1. The required PHASE (informational vs exploitation)\n"
        "2. The ATTACK SKILL TYPE (for exploitation requests only)\n"
    ]

    # --- Phase Types (always included) ---
    parts.append("""## Phase Types

### informational
- Reconnaissance, OSINT, information gathering
- Querying the graph database for targets, vulnerabilities, services
- Scanning and enumeration without exploitation
- Example requests:
  - "What vulnerabilities exist on 10.0.0.5?"
  - "Show me all open ports on the target"
  - "What services are running?"
  - "Query the graph for CVEs"
  - "Scan the network"
  - "What technologies are used?"

### exploitation
- Active exploitation of vulnerabilities
- Brute force / credential attacks
- Generating payloads, reverse shells, or delivery mechanisms for target user execution
- Setting up handlers, listeners, or delivery servers
- Any request that involves gaining unauthorized access
- Example requests:
  - "Exploit CVE-2021-41773"
  - "Brute force SSH"
  - "Try to crack the password"
  - "Pwn the target"
  - "Try SQL injection on the web app"
  - "Generate a reverse shell payload"
  - "Create a malicious Word document"
  - "Set up a web delivery attack"
""")

    # --- Attack Skill Types ---
    parts.append("## Attack Skill Types (ONLY for exploitation phase)\n")

    # Built-in skills (only enabled ones)
    for skill_id in ['phishing_social_engineering', 'brute_force_credential_guess', 'cve_exploit', 'supply_chain_cicd', 'denial_of_service', 'sql_injection', 'orm_nosql_injection', 'xss', 'client_side_dom', 'cross_origin_attacks', 'ssrf', 'template_injection', 'rce', 'deserialization', 'path_traversal', 'race_condition', 'business_logic', 'api_protocol_attacks', 'parser_differential', 'access_control', 'federated_identity', 'account_takeover', 'web_cache_poisoning', 'http_request_smuggling', 'xxe', 'crypto_attack', 'llm_application_attack', 'cloud_iam']:
        if skill_id in enabled_builtins:
            parts.append(_skill_section(skill_id))
    plugin_skills = core_plugins.skills_in(enabled_builtins)
    parts += [_plugin_section(skill) + "\n" for skill in plugin_skills]

    # User skills — use description if available, otherwise first 500 chars of content
    for skill in enabled_user_skills:
        preview = skill.get('description') or skill['content'][:500]
        if not skill.get('description') and len(skill['content']) > 500:
            preview += "..."
        parts.append(f'### user_skill:{skill["id"]}\n'
                     f'- User-defined attack skill: **{skill["name"]}**\n'
                     f'- Skill description:\n{preview}\n')

    # Unclassified (always included)
    parts.append(_unclassified_section(enabled_builtins))

    # --- User Request ---
    parts.append(f"## User Request\n{objective}\n")

    # --- Classification Instructions ---
    parts.append("## Instructions\nClassify the user's request:\n")
    parts.append("1. First determine the REQUIRED PHASE:\n"
                 '   - Is this a reconnaissance/information gathering request? -> "informational"\n'
                 '   - Is this an active attack/exploitation request? -> "exploitation"\n')

    examples = ", ".join(f"'{request}' → {skill_id}" for request, skill_id in (
        ("scan for SQLi", "sql_injection"), ("brute force SSH", "brute_force_credential_guess"))
        if skill_id in enabled_builtins)
    parts.append("2. Determine the AGENT SKILL TYPE that **best matches** the request — regardless of phase. "
                 "Even informational requests have a skill type" + (f" (e.g., {examples})" if examples else "")
                 + ". Pick the one whose criteria fit most closely:\n")

    # Built-in skill classification criteria
    builtin_skill_ids = ['phishing_social_engineering', 'brute_force_credential_guess', 'cve_exploit', 'supply_chain_cicd', 'denial_of_service', 'sql_injection', 'orm_nosql_injection', 'xss', 'client_side_dom', 'cross_origin_attacks', 'ssrf', 'template_injection', 'rce', 'deserialization', 'path_traversal', 'race_condition', 'business_logic', 'api_protocol_attacks', 'parser_differential', 'access_control', 'federated_identity', 'account_takeover', 'web_cache_poisoning', 'http_request_smuggling', 'xxe', 'crypto_attack', 'llm_application_attack', 'cloud_iam']
    for skill_id in builtin_skill_ids:
        if skill_id in enabled_builtins:
            parts.append(_CLASSIFICATION_INSTRUCTIONS[skill_id])
    parts += [_plugin_criteria(skill) for skill in plugin_skills]

    # User skills classification criteria
    for skill in enabled_user_skills:
        parts.append(f'   - **user_skill:{skill["id"]}** ("{skill["name"]}"):\n'
                     f'      - Does the request match the workflow described in the "{skill["name"]}" skill?')

    # Unclassified
    parts.append("   - **<descriptive_term>-unclassified**:\n"
                 "      - Does the request describe a specific attack technique that doesn't match any of the above?\n"
                 "      - For general reconnaissance with no specific attack intent (e.g., 'show attack surface', "
                 "'what vulnerabilities exist'), use **recon-unclassified**")

    # A vague "hack the target" should start with surface discovery, NOT jump straight
    # into the Metasploit/CVE workflow (which assumes a known-CVE target). Prefer
    # recon-unclassified when it is available; only fall back to cve_exploit if recon
    # is somehow not an enabled path.
    default_type = "recon-unclassified"
    parts.append(f'\n   If truly unclear (e.g., vague "hack the target"), default to "{default_type}" '
                 '(gather the attack surface first, then reclassify to a specific skill).\n')

    parts.append("3. Extract TARGET HINTS from the request (best-effort, used for graph linking):\n"
                 '   - target_host: IP address or hostname mentioned (e.g., "10.0.0.5", "www.example.com"). null if none found.\n'
                 '   - target_port: port number mentioned (e.g., 8080, 443). null if none found.\n'
                 '   - target_cves: list of CVE IDs mentioned (e.g., ["CVE-2021-41773"]). Empty list if none found.\n')

    # --- Build valid attack_path_type values for JSON schema ---
    valid_types = []
    for skill_id in builtin_skill_ids:
        if skill_id in enabled_builtins:
            valid_types.append(f'"{skill_id}"')
    valid_types += [f'"{skill.id}"' for skill in plugin_skills]
    for skill in enabled_user_skills:
        valid_types.append(f'"user_skill:{skill["id"]}"')
    valid_types.append('"<descriptive_term>-unclassified"')
    service_note = ("only be set for brute_force_credential_guess, null otherwise"
                    if 'brute_force_credential_guess' in enabled_builtins else "be null")

    parts.append(f"""Output valid JSON matching this schema:

```json
{{{{
  "required_phase": "informational" | "exploitation",
  "attack_path_type": {' | '.join(valid_types)},
  "confidence": 0.0-1.0,
  "reasoning": "Brief explanation of the classification",
  "detected_service": "ssh" | "ftp" | "mysql" | "mssql" | "postgres" | "smb" | "rdp" | "vnc" | "telnet" | "tomcat" | "http" | null,
  "target_host": "10.0.0.5" | "www.example.com" | null,
  "target_port": 8080 | null,
  "target_cves": ["CVE-2021-41773"] | []
}}}}
```

Notes:
- `required_phase` determines if this is reconnaissance ("informational") or active attack ("exploitation")
- `attack_path_type` MUST always be set — it identifies which agent skill workflow to use, regardless of phase
- For general recon with no specific attack technique, use "recon-unclassified"
- For unclassified attack techniques, use a descriptive term followed by "-unclassified" (e.g., "file_upload-unclassified")
- `detected_service` should {service_note}
- `confidence` should be 0.9+ if the intent is very clear, 0.6-0.8 if somewhat ambiguous
- `target_host`, `target_port`, `target_cves` are best-effort extraction — null/empty if not mentioned""")

    return "\n".join(parts)


# Keep backward-compatible constant for any code that still references it directly
# (uses all skills enabled as default)
ATTACK_PATH_CLASSIFICATION_PROMPT = None  # Use build_classification_prompt() instead
