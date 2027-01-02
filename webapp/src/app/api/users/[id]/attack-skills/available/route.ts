import { NextRequest, NextResponse } from 'next/server'
import { requireUserAccess } from '@/lib/session'
import prisma from '@/lib/prisma'
import { CORE_PLUGIN_REGISTRY } from '@/lib/corePlugins/runtime'
import { internalError } from '@/lib/routeErrors'
import { requireSelfPermission } from '@/lib/authz/selfService'

interface RouteParams {
  params: Promise<{ id: string }>
}

const BUILT_IN_SKILLS = [
  {
    id: 'cve_exploit',
    name: 'CVE (MSF)',
    description: 'Exploit known CVEs using Metasploit Framework modules against target services',
  },
  {
    id: 'supply_chain_cicd',
    name: 'CI/CD and Supply Chain',
    description: 'Reads a repository of the target and reports whether an outsider can change what it builds, publishes or installs: workflows that run a stranger\'s text or code, open release buckets, packages that can be taken over, unsigned updates, vulnerable libraries that are really used. Report only: it never pushes, publishes or registers anything. It contacts GitHub, npm and PyPI, read only.',
  },
  {
    id: 'sql_injection',
    name: 'SQL Injection',
    description: 'SQL injection testing with SQLMap, WAF bypass, blind injection, and OOB DNS exfiltration',
  },
  {
    id: 'orm_nosql_injection',
    name: 'ORM / NoSQL Injection',
    description: 'Proves that a filter, a GraphQL argument or a login field reaches the database query as an operator (Django lookups, Prisma where, MongoDB $ne / $regex) and leaks a hidden field, using yes/no differences. Reads a value only when the Rules of Engagement allow data collection and exfiltration.',
  },
  {
    id: 'xss',
    name: 'Cross-Site Scripting',
    description: 'Reflected, stored, DOM-based, and blind XSS testing with dalfox, kxss, Playwright, and CSP-bypass guidance',
  },
  {
    id: 'client_side_dom',
    name: 'Client-Side DOM Attacks',
    description: 'The page\'s own script led astray: a link that sends its request to another address of the API, an element that replaces a global, an answer that lands on the wrong object. Every POST, PUT, PATCH and DELETE of a page is caught in the browser and never sent',
  },
  {
    id: 'cross_origin_attacks',
    name: 'Cross-Origin Attacks',
    description: 'What another website can do or learn through the browser of a signed-in user: forged forms, hijacked WebSockets, markup and styles that carry data out, and pages that can be told apart. The other website exists only in the agent\'s own browser',
  },
  {
    id: 'ssrf',
    name: 'Server-Side Request Forgery',
    description: 'SSRF detection, internal-network probing, cloud-metadata pivots, protocol smuggling, DNS rebinding, and Redis/FastCGI/Docker RCE chains',
  },
  {
    id: 'rce',
    name: 'Remote Code Execution',
    description: 'RCE / command injection, SSTI across templating engines, deserialization gadget chains (ysoserial), eval / OGNL / SpEL injection, and media-pipeline RCE',
  },
  {
    id: 'deserialization',
    name: 'Insecure Deserialization',
    description: 'Confirms recon serialized-object candidates (Java, PHP, Python, .NET, Ruby, polymorphic JSON/XML/YAML, Hessian) with a non-destructive oracle (out-of-band callback, timing or error differential), then escalates to a gated gadget chain',
  },
  {
    id: 'template_injection',
    name: 'Template Injection',
    description: 'Server-side template injection (SSTI), expression language injection and server-side JavaScript evaluation: in-band, error-based and blind, proven without running a command',
  },
  {
    id: 'path_traversal',
    name: 'Path Traversal / LFI / RFI',
    description: 'Arbitrary file read via path traversal, Local File Inclusion, Remote File Inclusion, PHP wrapper chains (php://filter, data://, expect://), log poisoning, and Zip Slip archive-extraction tests',
  },
  {
    id: 'race_condition',
    name: 'Race Conditions',
    description: 'Limits, codes and balances that hold one request at a time but break when two arrive together: double use, double spend, two actions on one record. Small bursts, proven on the state read back, then put back',
  },
  {
    id: 'business_logic',
    name: 'Business Logic',
    description: 'Price, quantity, currency and coupon tampering, skipped payment steps, refund and referral loops, paid features checked only in the browser, rate-limit and captcha bypass. Proven on the last number before the order, then put back',
  },
  {
    id: 'api_protocol_attacks',
    name: 'API Protocol Attacks',
    description: 'GraphQL fields and mutations, gRPC and its JSON paths, webhooks: shows that one door to the same data checks who is asking and another does not. Works on your own two test accounts',
  },
  {
    id: 'parser_differential',
    name: 'Parser Differentials',
    description: 'Two parts of the target read one value differently: a field sent twice, a form against the address, a name in other letters. Shows that the check takes one reading and the action the other. Reads only, unless you let it create test accounts',
  },
  {
    id: 'access_control',
    name: 'Broken Access Control',
    description: 'Authorization bypass: forced browsing, IDOR / BOLA, vertical/horizontal privilege escalation, HTTP verb tampering, 401/403 path-normalization and trust-header bypass, hidden-field / role tampering, JWT attacks, and CORS/GraphQL authz flaws',
  },
  {
    id: 'federated_identity',
    name: 'OAuth / OIDC / SAML',
    description: 'Tests sign-in through an identity provider: weak redirect_uri checks, codes leaked by redirects or Referer, tokens accepted from another app, scope and consent, SAML signature wrapping, missing state and account squatting. Works with test accounts you provide; creating accounts is off by default.',
  },
  {
    id: 'account_takeover',
    name: 'Account Takeover',
    description: 'Tests the sign-in and recovery flows of an app on test accounts you provide: predictable or poisoned reset links, a second factor that can be skipped, reusable codes, accounts merged by e-mail, session fixation and missing password prompts. Sends wrong one-time codes only when the Rules of Engagement allow account lockout.',
  },
  {
    id: 'web_cache_poisoning',
    name: 'Web Cache Poisoning',
    description: 'Shared caches and a framework\'s own page store: shows that one request decides what other visitors get, or that a private page lands in the cache. Works only on addresses of its own, never on a page that visitors open',
  },
  {
    id: 'http_request_smuggling',
    name: 'HTTP Request Smuggling / Desync',
    description: 'Desync a front proxy / load balancer / CDN / cache from the back-end app via CL.TE / TE.CL / TE.TE, obfuscated Transfer-Encoding, and CL.0 framing disagreements to bypass front-enforced access controls, poison another user\'s request, or reach internal-only hosts',
  },
  {
    id: 'xxe',
    name: 'XML External Entity',
    description: 'XXE testing against XML parsers: in-band file read, php-filter source read, error-based and out-of-band exfiltration via external/local DTD, SSRF via entities, XInclude, content-type switching, and XXE in SVG/DOCX/SAML uploads',
  },
  {
    id: 'crypto_attack',
    name: 'Cryptographic Attacks',
    description: 'Break trusted crypto: CBC padding oracles and bit-flipping, ECB analysis, stream/nonce reuse (two-time pad), JWT signature attacks (alg:none, HS/RS confusion, weak-secret cracking, kid/jwk/jku), hash length extension, RSA weaknesses, and predictable-token/PRNG reconstruction',
  },
  {
    id: 'brute_force_credential_guess',
    name: 'Credential Testing',
    description: 'Credential policy validation using Hydra against login services',
  },
  {
    id: 'phishing_social_engineering',
    name: 'Social Engineering Simulation',
    description: 'Payload generation, document crafting, and email delivery for authorized awareness testing',
  },
  {
    id: 'denial_of_service',
    name: 'Availability Testing',
    description: 'Assess service resilience using flooding, resource exhaustion, and crash vectors',
  },
  {
    id: 'llm_application_attack',
    name: 'AI Feature Attacks',
    description: 'The target\'s own chatbot, AI search or agent: functions with too many rights, documents of other customers, code it runs, a model that can be copied. Proven on what the app does, never on what the model says',
  },
  {
    id: 'cloud_iam',
    name: 'Cloud IAM',
    description: 'What a cloud key, role or service account you already hold may do in an account you name, and whether it could become a stronger one. Asks AWS, Google or Azure, changes nothing',
  },
]

// GET /api/users/[id]/attack-skills/available - Built-in + user skills for project toggle UI
export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const __denied = await requireUserAccess(request, id, { mode: 'read' })
    if (__denied) return __denied
    const selfRefused = await requireSelfPermission(request, id, 'self:attack_skills')
    if (selfRefused) return selfRefused

    const userSkills = await prisma.userAttackSkill.findMany({
      where: { userId: id },
      select: { id: true, name: true, description: true, createdAt: true },
      orderBy: { createdAt: 'desc' },
    })

    return NextResponse.json({
      builtIn: [
        ...BUILT_IN_SKILLS,
        ...CORE_PLUGIN_REGISTRY.attackSkills
          .filter((s) => !BUILT_IN_SKILLS.some((b) => b.id === s.id))
          .map(({ id: skillId, name, description }) => ({ id: skillId, name, description })),
      ],
      user: userSkills,
    })
  } catch (error) {
    return internalError(error, 'Failed to fetch available attack skills')
  }
}
