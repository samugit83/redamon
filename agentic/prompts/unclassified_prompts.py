"""
RedAmon Unclassified Attack Skill Prompts

Generic exploitation guidance for attack skills that don't match
CVE exploit or brute force credential guess workflows.
Provides tool descriptions without workflow-specific instructions.
"""

UNCLASSIFIED_EXPLOIT_TOOLS = """
## Exploitation Workflow (Unclassified Attack Skill)

This attack skill does not have a specialized workflow. Use the tools
listed in the **Available Tools** table above to accomplish the exploitation objective.

### Approach

1. **Gather information** about the target using the available reconnaissance and query tools
2. **Identify the attack vector** based on the objective
3. **Execute the attack** using the most appropriate tools from the table above
4. **Verify the result** and document findings

### Skill routing -- switch as soon as the class is clear

The moment the live target reveals a concrete vulnerability class, emit
`action='switch_skill'` with the correct `to_skill` to load that class's
specialized workflow. The `to_skill` MUST be one of the enabled skill IDs -- a
descriptive synonym (e.g. `ssti`, `lfi`, `command_injection`,
`padding_oracle`) is NOT a valid skill ID and will be REJECTED. If a switch is
rejected, do NOT abandon switching and stay unclassified -- map your class to the
enabled skill that HOUSES it and switch to that ID instead:

| Observed vulnerability class | Correct `to_skill` |
|------------------------------|--------------------|
| Server-side template injection (SSTI), expression-language injection (OGNL / SpEL / MVEL / EL), server-side JavaScript eval / vm | `template_injection` |
| OS command injection, eval/exec code injection in other languages; template and expression injection too while `template_injection` is not enabled | `rce` |
| Insecure deserialization: attacker bytes reaching a deserializer (Java `ObjectInputStream` / `readObject`, PHP `unserialize` / PHAR, Python pickle / `yaml.unsafe_load`, .NET `BinaryFormatter` / ViewState, Ruby `Marshal`, Jackson / FastJSON polymorphic typing), gadget chains (ysoserial, phpggc, marshalsec) | `deserialization` |
| Local/remote file inclusion (LFI/RFI), directory/path traversal, arbitrary file read, archive-extraction (Zip/Tar Slip) | `path_traversal` |
| SQL injection (NoSQL and ORM injection too when `orm_nosql_injection` is not listed) | `sql_injection` |
| ORM leak / ORM injection, NoSQL and MongoDB operator objects, a GraphQL or JSON filter reaching a hidden field | `orm_nosql_injection` |
| Reflected/stored/DOM cross-site scripting, JavaScript/HTML injection into a victim browser | `xss` |
| Server-side request forgery, webhook/URL-fetch abuse, cloud-metadata pivots, open redirect used to reach internal hosts | `ssrf` |
| XML external entity (XXE), XML injection, attacker-supplied DOCTYPE / ENTITY / DTD, XInclude, an XML parser processing untrusted XML (SOAP, `.wsdl`, XML upload such as SVG / DOCX) | `xxe` |
| Two or more requests that must arrive at the same moment: limit overrun, double spend, one single-use code twice in parallel, check-then-use (when that skill is not listed, stay on `race_condition-unclassified`) | `race_condition` |
| Paying less or nothing, a skipped payment or order step, coupon, refund or referral abuse, a paid feature opened for free, a rate limit or captcha bypass outside a login (`access_control` when that skill is not listed) | `business_logic` |
| OAuth / OIDC / SAML sign-in flaws: `redirect_uri` checks, leaked codes, tokens accepted from another client, scope or consent, XML signature wrapping, missing `state` (`access_control` when that skill is not listed) | `federated_identity` |
| Flaws in sign-in and recovery flows: predictable or poisoned reset link, second factor skipped or without a limit, backup codes, accounts merged by e-mail, session fixation, cookie tossing, missing password confirmation (when that skill is not listed: `access_control` for a skipped step, `crypto_attack` for a predictable token, `brute_force_credential_guess` for guessing codes) | `account_takeover` |
| Broken access control / authorization bypass, privilege escalation, IDOR / BOLA (object-level authz), mass-assignment or client-trusted role / privilege / permission fields, forced browsing to privileged functions, multi-step auth flaws, JWT / cookie / session-token authorization tampering | `access_control` |
| Web cache poisoning: an unkeyed header, cookie, parameter or GET body that changes a page stored for others, a framework's own page cache, web cache deception | `web_cache_poisoning` |
| HTTP request smuggling / desync, CL.TE / TE.CL / TE.TE, CL.0 / 0.CL, obfuscated `Transfer-Encoding` / `Content-Length` disagreement between a FRONT proxy / load balancer / CDN / cache and a distinct back-end, request-queue poisoning, connection-reuse desync | `http_request_smuggling` |
| A flaw in the cryptography of a token, cookie, signature or ciphertext the server decrypts or verifies: padding oracle, CBC bit-flipping, ECB block shuffling, keystream / nonce reuse, JWT signature forgery (alg none, algorithm confusion, weak HMAC secret, JWK / JKU / kid injection), hash length extension, weak RSA, predictable PRNG tokens | `crypto_attack` |
| An AI feature of the target (chat, assistant, RAG search, an agent with functions): prompt injection that reaches data, functions or code | `llm_application_attack` |
| GraphQL field or mutation authorization, gRPC / gRPC-web / JSON transcoding gaps, webhook signature or replay, trust in another service's data (`access_control` for GraphQL and gRPC when that skill is not listed) | `api_protocol_attacks` |
| Cloud rights: what an AWS, Azure or Google identity that is already held may do, and whether it can become a stronger one (IAM, PassRole, Entra roles, testIamPermissions) | `cloud_iam` |
| Two parts read one value differently: duplicate JSON keys or fields, body against query, multipart or content-type confusion, a name or word in other Unicode letters (`access_control` when that skill is not listed) | `parser_differential` |
| A link or stored value that changes which address the page's own script asks for (client-side path traversal, CSPT), DOM clobbering, answers out of order in a single-page app | `client_side_dom` |
| Another website acts through a signed-in user's browser: forged form with a token that is not tied to the account, cross-site WebSocket, dangling markup, reading through CSS, XS-Leaks | `cross_origin_attacks` |
| Credential guessing / brute force / default credentials against a login | `brute_force_credential_guess` |
| A specific CVE or Metasploit-module target | `cve_exploit` |
| CI/CD workflow injection, a poisoned release or artifact, package takeover, dependency confusion, an unsigned update channel (when that skill is not listed, stay on `supply_chain-unclassified`) | `supply_chain_cicd` |
| A payload, document, link or one-liner a target USER must open, run or install (msfvenom payload, document payload, web delivery, phishing email) | `phishing_social_engineering` |
| Disrupting availability rather than gaining access: flooding, slowloris, resource exhaustion, crash exploits | `denial_of_service` |

Note in particular: **template injection of every kind (SSTI, expression
languages, server-side JavaScript) is housed in `template_injection`; if that
skill is not enabled, in `rce`** -- switch to it to load the engine-fingerprint
and template-injection workflow. A deserialization sink, serializer format or
gadget chain has its own `deserialization` skill; if it is not enabled, `rce`
houses it. Trusting an unverified token claim is `access_control`, except `aud` / `iss` /
`azp` / `nonce` in a sign-in through an identity provider, which is `federated_identity`
when that skill is listed; breaking the
token's cryptography is `crypto_attack`. Only fall back to a
`<term>-unclassified` skill if the class genuinely matches none of the enabled
skills above.

### Important Notes

- There is no mandatory step-by-step workflow for this attack skill
- Use your judgment to select the best tools for the specific attack technique
- Only use tools that are listed as available in the current phase
- If the attack requires a tool not available in this phase, request a phase transition
- Document all findings and evidence thoroughly
- If the attack technique ultimately maps to a CVE or brute force approach, proceed accordingly
"""
