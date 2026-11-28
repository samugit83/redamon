/**
 * The catalogue of scanner credentials that live in Global Settings.
 *
 * These fields are rendered in two very different places: the canonical API Keys
 * tab, and the inline "shortcut" input each scan section shows when its key is
 * missing. Both read from here, so a key cannot acquire one label in Settings
 * and a different one on the scan card, and a key added to a source registry
 * without a description here fails a parity test rather than rendering blank.
 *
 * Every `name` is a UserSettings column and MUST also appear in the writable
 * `fields` list in api/users/[id]/settings/route.ts. A name missing there is
 * accepted by the form and silently never persisted.
 */

import {
  TRUFFLEHOG_SOURCES,
  trufflehogCredentialRequirement,
  type CredentialRequirement,
} from './trufflehogSources'

export interface CredentialField {
  /** The UserSettings column, camelCase. */
  name: string
  label: string
  hint: string
  signupUrl?: string
  /**
   * Masked on read and rendered behind a reveal toggle. False for plain
   * configuration values (a hostname) that are not credentials.
   */
  secret?: boolean
  /** The group this key is rendered under in Global Settings. */
  source?: string
  /** Overrides the generic "Enter <label>" placeholder where a sample value
   *  says more than the label repeated (a hostname, an id format). */
  placeholder?: string
}

/** TruffleHog's per-source keys. `source` is the source id it belongs to. */
export const TRUFFLEHOG_KEY_FIELDS: (CredentialField & { source: string })[] = [
  {
    name: 'trufflehogGithubToken', label: 'Secret Multiscanner GitHub Token', source: 'github',
    signupUrl: 'https://github.com/settings/tokens',
    hint: 'Mandatory for the GitHub and GitHub-deleted-commits sources — even for public repos, because unauthenticated GitHub allows only 60 requests/hour, which this scan exhausts immediately. Use repo scope for private repositories.',
  },
  {
    name: 'trufflehogGitlabToken', label: 'Secret Multiscanner GitLab Token', source: 'gitlab',
    signupUrl: 'https://gitlab.com/-/user_settings/personal_access_tokens',
    hint: 'Mandatory for the GitLab source. With no repository or group set, it scans every project the token can reach.',
  },
  {
    name: 'trufflehogPostmanToken', label: 'Secret Multiscanner Postman Token', source: 'postman',
    hint: 'Mandatory for the Postman source.',
  },
  {
    name: 'trufflehogCircleciToken', label: 'Secret Multiscanner CircleCI Token', source: 'circleci',
    hint: 'Mandatory for the CircleCI source; the token defines the scan scope.',
  },
  {
    name: 'trufflehogTravisciToken', label: 'Secret Multiscanner Travis CI Token', source: 'travisci',
    hint: 'Mandatory for the Travis CI source; the token defines the scan scope.',
  },
  {
    name: 'trufflehogDockerToken', label: 'Secret Multiscanner Docker Token', source: 'docker',
    signupUrl: 'https://app.docker.com/settings/personal-access-tokens',
    hint: 'Optional for a single public image. Mandatory for a namespace scan: Docker Hub allows only 10 anonymous pulls/hour per IP, which a namespace scan exhausts at once. Used as both the bearer and the registry token.',
  },
  {
    name: 'trufflehogAwsAccessKeyId', label: 'Secret Multiscanner AWS Access Key ID', source: 's3',
    hint: "Mandatory for the S3 source unless 'Use cloud environment IAM' is enabled on the scan.",
  },
  {
    name: 'trufflehogAwsSecretKey', label: 'Secret Multiscanner AWS Secret Key', source: 's3',
    hint: "Mandatory for the S3 source unless 'Use cloud environment IAM' is enabled on the scan.",
  },
  {
    name: 'trufflehogAwsSessionToken', label: 'Secret Multiscanner AWS Session Token', source: 's3',
    hint: 'Optional. Only for temporary (STS) credentials.',
  },
  {
    name: 'trufflehogGcpServiceAccount', label: 'Secret Multiscanner GCP Service Account (JSON)', source: 'gcs',
    hint: "Mandatory for the GCS source unless 'Without auth' (public buckets) is enabled. Paste the service-account JSON.",
  },
  {
    name: 'trufflehogHuggingfaceToken', label: 'Secret Multiscanner Hugging Face Token', source: 'huggingface',
    signupUrl: 'https://huggingface.co/settings/tokens',
    hint: 'Optional. Public models, spaces and datasets scan without it; set it for private or gated assets, or for higher rate limits.',
  },
  {
    name: 'trufflehogJenkinsUsername', label: 'Secret Multiscanner Jenkins Username', source: 'jenkins',
    hint: 'Optional. An exposed, unauthenticated Jenkins scans without it (and is itself a finding). Set both username and password for an instance behind a login.',
  },
  {
    name: 'trufflehogJenkinsPassword', label: 'Secret Multiscanner Jenkins Password', source: 'jenkins',
    hint: 'Optional. Pairs with the Jenkins username above.',
  },
  {
    name: 'trufflehogElasticUsername', label: 'Secret Multiscanner Elasticsearch Username', source: 'elasticsearch',
    hint: 'Optional. An exposed cluster scans without it. If secured, provide exactly ONE of: username+password, API key, or service token.',
  },
  {
    name: 'trufflehogElasticPassword', label: 'Secret Multiscanner Elasticsearch Password', source: 'elasticsearch',
    hint: 'Optional. Pairs with the Elasticsearch username above.',
  },
  {
    name: 'trufflehogElasticApiKey', label: 'Secret Multiscanner Elasticsearch API Key', source: 'elasticsearch',
    hint: 'Optional. Use INSTEAD of username+password or a service token, not alongside them.',
  },
  {
    name: 'trufflehogElasticServiceToken', label: 'Secret Multiscanner Elasticsearch Service Token', source: 'elasticsearch',
    hint: 'Optional. Use INSTEAD of username+password or an API key, not alongside them.',
  },
  {
    name: 'trufflehogGitUsername', label: 'Secret Multiscanner Git Username', source: 'git',
    hint: 'Optional. Public Git URLs clone anonymously. Set both username and token only to reach a private repository over HTTPS.',
  },
  {
    name: 'trufflehogGitToken', label: 'Secret Multiscanner Git Token', source: 'git',
    hint: 'Optional. Pairs with the Git username above.',
  },
]

/**
 * The github.com and GitHub Enterprise credentials, one per consumer.
 *
 * Secret Hunt and Supply Chain each hold their own github.com PAT: they scan a
 * different set of repositories, and an operator has to be able to scope them
 * differently or revoke one without stopping the other. The Enterprise PAT is
 * deliberately NOT split the same way - it is one credential for one server,
 * and its whole point is that it never leaves that server.
 */
export const SHARED_SCANNER_KEY_FIELDS: CredentialField[] = [
  {
    name: 'githubAccessToken', label: 'GitHub Access Token', source: 'github-secret-hunt',
    signupUrl: 'https://github.com/settings/tokens',
    hint: 'One github.com token for four features. Required for GitHub Secret Hunt, which searches public GitHub for secrets mentioning your target: unauthenticated GitHub search is rate-limited to the point of being unusable. Optional for Tradecraft Lookup, which fetches resources from GitHub with it, and for Workspace URL import and White-box source code, which download private GitHub repositories with it and lift GitHub\'s limit of 60 requests an hour without a token. A read-only token is enough; a private repository needs the repo scope (classic token) or read access to Contents (fine-grained token).',
  },
  {
    name: 'supplyChainGithubToken', label: 'Supply Chain GitHub Token', source: 'supply-chain',
    signupUrl: 'https://github.com/settings/tokens',
    hint: 'Only for Supply Chain scans of a PRIVATE repository - public repos clone anonymously. Use repo scope, or a fine-grained token limited to the repositories you are allowed to scan. For a repo on your own GitHub Enterprise server, the Enterprise token below is used instead.',
  },
  {
    name: 'githubEnterpriseHost', label: 'GitHub Enterprise Host', secret: false,
    source: 'github-enterprise', placeholder: 'ghe.example.com',
    hint: 'Optional. A self-hosted or custom-domain GitHub Enterprise server, hostname only (no https://, port or path). This is also the allowlist: a Supply Chain target may name this host and github.com, nothing else.',
  },
  {
    name: 'githubEnterpriseToken', label: 'GitHub Enterprise Token',
    source: 'github-enterprise',
    hint: 'The PAT for the host above. Kept separate from both github.com tokens on purpose: an Enterprise credential is never sent to github.com, and a github.com credential is never sent to an internal server.',
  },
]

/**
 * The agent's and the recon pipeline's tool keys: one box each on the API Keys tab, and the
 * inline editor of every section that uses one, so a key is set where it is missing.
 */
export const TOOL_KEY_FIELDS: CredentialField[] = [
  { name: 'tavilyApiKey', label: 'Tavily API Key', signupUrl: 'https://app.tavily.com/home',
    hint: 'Enables web_search tool for CVE research and exploit lookups' },
  { name: 'shodanApiKey', label: 'Shodan API Key', signupUrl: 'https://account.shodan.io/',
    hint: 'Enables the shodan tool for internet-wide OSINT (search, host info, DNS, count)' },
  { name: 'serpApiKey', label: 'SerpAPI Key', signupUrl: 'https://serpapi.com/manage-api-key',
    hint: 'Enables google_dork tool for Google dorking OSINT (site:, inurl:, filetype:). Free: 250 searches/month' },
  { name: 'wpscanApiToken', label: 'WPScan API Token', signupUrl: 'https://wpscan.com/register',
    hint: 'Enriches execute_wpscan results with vulnerability data from the WPScan database. Free: 25 requests/day' },
  { name: 'pdcpApiKey', label: 'PDCP API Key', signupUrl: 'https://cloud.projectdiscovery.io',
    hint: "Optional. Enriches the cve_intel tool by lifting the 10 req/min anonymous rate limit on ProjectDiscovery's CVE database (vulnx)." },
  { name: 'nvdApiKey', label: 'NVD API Key', signupUrl: 'https://nvd.nist.gov/developers/request-an-api-key',
    hint: 'NIST NVD API key - increases CVE lookup rate limit from 5 to 120 requests/30s' },
  { name: 'vulnersApiKey', label: 'Vulners API Key', signupUrl: 'https://vulners.com/#register',
    hint: 'Vulners CVE database - alternative to NVD for vulnerability lookups with richer exploit data' },
  { name: 'urlscanApiKey', label: 'URLScan API Key', signupUrl: 'https://urlscan.io/user/signup',
    hint: "Optional - used by the recon pipeline's URLScan.io enrichment for higher rate limits, and passed to the agent's execute_gau for its URLScan source. Works without a key (public results only)" },
  { name: 'censysApiToken', label: 'Censys API Token', signupUrl: 'https://accounts.censys.io/settings/personal-access-tokens',
    hint: 'Censys Platform personal access token - used by Recon Pipeline and Uncover engine' },
  { name: 'censysOrgId', label: 'Censys Organization ID', signupUrl: 'https://accounts.censys.io/settings/personal-access-tokens',
    hint: 'Censys Organization ID - paired with API Token above. Found on your Censys account page' },
  { name: 'fofaApiKey', label: 'FOFA API Key', signupUrl: 'https://en.fofa.info/',
    hint: 'FOFA cyberspace search - asset discovery by banner, certificate, domain. Key format: email:key' },
  { name: 'otxApiKey', label: 'AlienVault OTX Key', signupUrl: 'https://otx.alienvault.com/settings',
    hint: 'Open Threat Exchange - threat intelligence pulses, malware indicators, passive DNS, reputation scoring' },
  { name: 'netlasApiKey', label: 'Netlas API Key', signupUrl: 'https://app.netlas.io/profile/',
    hint: 'Netlas.io - internet-wide scan data with banners, certificates, and WHOIS info' },
  { name: 'virusTotalApiKey', label: 'VirusTotal API Key', signupUrl: 'https://www.virustotal.com/gui/my-apikey',
    hint: 'Multi-engine reputation for IPs and domains. Free tier: 4 lookups/min, 500/day' },
  { name: 'zoomEyeApiKey', label: 'ZoomEye API Key', signupUrl: 'https://www.zoomeye.ai/profile',
    hint: 'ZoomEye cyberspace search - host/device discovery with port, banner, and geo data' },
  { name: 'criminalIpApiKey', label: 'Criminal IP API Key', signupUrl: 'https://search.criminalip.io/mypage/information',
    hint: 'AI-powered threat intelligence - IP/domain risk scoring, vulnerability detection, proxy/VPN/Tor identification' },
  { name: 'securitytrailsApiKey', label: 'SecurityTrails API Key', signupUrl: 'https://securitytrails.com/corp/api',
    hint: "SecurityTrails DNS history - reveals a domain's pre-CDN origin IPs. Used by Origin Discovery. Free tier available" },
  { name: 'viewdnsApiKey', label: 'ViewDNS API Key', signupUrl: 'https://viewdns.info/api/',
    hint: 'ViewDNS.info IP history - historical A records exposing the origin behind a CDN. Used by Origin Discovery' },
  { name: 'quakeApiKey', label: 'Quake API Key', signupUrl: 'https://quake.360.net/quake/#/index',
    hint: '360 Quake cyberspace search - asset discovery by service, certificate, and banner' },
  { name: 'hunterApiKey', label: 'Hunter API Key', signupUrl: 'https://hunter.qianxin.com/',
    hint: 'Qianxin Hunter cyberspace search - Chinese threat intelligence platform' },
  { name: 'publicWwwApiKey', label: 'PublicWWW API Key', signupUrl: 'https://publicwww.com/profile/signup.html',
    hint: 'Search engine for source code - find websites using specific technologies, scripts, or snippets' },
  { name: 'hunterHowApiKey', label: 'HunterHow API Key', signupUrl: 'https://hunter.how/',
    hint: 'hunter.how internet search - asset discovery and reconnaissance' },
  { name: 'googleApiKey', label: 'Google Custom Search API Key', signupUrl: 'https://developers.google.com/custom-search/v1/introduction',
    hint: 'Google Custom Search JSON API - for Uncover Google search engine (different from SerpAPI)' },
  { name: 'googleApiCx', label: 'Google Custom Search CX', signupUrl: 'https://programmablesearchengine.google.com/controlpanel/create',
    hint: 'Programmable Search Engine ID - paired with Google API Key above' },
  { name: 'onypheApiKey', label: 'Onyphe API Key', signupUrl: 'https://search.onyphe.io/signup',
    hint: 'Onyphe - cyber defense search engine for exposed assets, threat detection, and attack surface management' },
  { name: 'driftnetApiKey', label: 'Driftnet API Key', signupUrl: 'https://driftnet.io/auth?state=signup',
    hint: 'Driftnet - fast internet-wide port and service discovery' },
]

const ALL_FIELDS: CredentialField[] = [...TRUFFLEHOG_KEY_FIELDS, ...SHARED_SCANNER_KEY_FIELDS, ...TOOL_KEY_FIELDS]

const BY_NAME: Record<string, CredentialField> = Object.fromEntries(
  ALL_FIELDS.map(f => [f.name, f]),
)

/** Every credential this app can prompt for inline. */
export const CREDENTIAL_FIELD_NAMES = ALL_FIELDS.map(f => f.name)

/**
 * Look a credential up by its UserSettings column. Returns undefined for an
 * unknown key so a caller can decide between rendering nothing and throwing;
 * the parity test is what makes an unknown key a build-time problem instead.
 */
export function credentialField(name: string): CredentialField | undefined {
  return BY_NAME[name]
}

/** A field is a masked secret unless it explicitly opts out. */
export function isSecretField(name: string): boolean {
  return credentialField(name)?.secret !== false
}

/**
 * The label with the scanner name taken off the front.
 *
 * The stored label has to name its scanner, because the inline shortcut renders
 * it inside a project form where nothing else says which scanner wants the key.
 * Under a header that already says "Secret Multiscanner", repeating it 19 times
 * is the noise the grouping exists to remove.
 */
export function shortCredentialLabel(label: string): string {
  return label.replace(/^Secret Multiscanner /, '')
}

export interface KeyGroupSpec {
  /** Group id, also the anchor: `<drawer id>-<source>`. */
  source: string
  label: string
  /** Other sources reading the same keys - the GitHub token feeds two. */
  alsoUsedBy: string[]
  /** The strongest requirement in the group, which is what the header shows. */
  requirement: CredentialRequirement
  fields: (CredentialField & { requirement: CredentialRequirement })[]
}

const REQUIREMENT_RANK: Record<CredentialRequirement, number> = {
  required: 2, conditional: 1, optional: 0,
}

/**
 * The Secret Multiscanner keys grouped by the source they authenticate.
 *
 * Order follows TRUFFLEHOG_KEY_FIELDS, which is deliberate: the keys that block
 * a scan outright are declared first and so stay at the top of the drawer.
 */
export function trufflehogKeyGroups(): KeyGroupSpec[] {
  const groups = new Map<string, KeyGroupSpec>()

  for (const field of TRUFFLEHOG_KEY_FIELDS) {
    const requirement = trufflehogCredentialRequirement(field.name)
    let group = groups.get(field.source)
    if (!group) {
      group = {
        source: field.source,
        label: TRUFFLEHOG_SOURCES[field.source]?.label ?? field.source,
        alsoUsedBy: [],
        requirement: 'optional',
        fields: [],
      }
      groups.set(field.source, group)
    }
    group.fields.push({ ...field, requirement })
    if (REQUIREMENT_RANK[requirement] > REQUIREMENT_RANK[group.requirement]) {
      group.requirement = requirement
    }
  }

  for (const group of groups.values()) {
    const keys = new Set(group.fields.map(f => f.name))
    group.alsoUsedBy = Object.values(TRUFFLEHOG_SOURCES)
      .filter(s => s.id !== group.source && s.credentials.some(c => keys.has(c.settingsKey)))
      .map(s => s.label)
  }

  return [...groups.values()]
}

/**
 * The github.com / GitHub Enterprise keys, grouped by what consumes them.
 *
 * Static rather than derived: unlike a Secret Multiscanner source, no registry
 * declares these, and the requirement of each is a property of the scanner that
 * reads it. Secret Hunt cannot run at all without its token; Supply Chain only
 * needs one for a private repository.
 */
const GITHUB_GROUPS: { source: string; label: string; requirement: CredentialRequirement; alsoUsedBy: string[] }[] = [
  // The requirement is Secret Hunt's; the others work without the token,
  // so the row names them beside it rather than under a "Required" of its own.
  { source: 'github-secret-hunt', label: 'GitHub Secret Hunt', requirement: 'required',
    alsoUsedBy: ['Tradecraft Lookup', 'Workspace URL import', 'White-box source code'] },
  { source: 'supply-chain', label: 'Supply Chain', requirement: 'conditional', alsoUsedBy: [] },
  { source: 'github-enterprise', label: 'GitHub Enterprise', requirement: 'optional', alsoUsedBy: [] },
]

export function githubKeyGroups(): KeyGroupSpec[] {
  return GITHUB_GROUPS.map(spec => ({
    ...spec,
    fields: SHARED_SCANNER_KEY_FIELDS
      .filter(f => f.source === spec.source)
      .map(f => ({ ...f, requirement: spec.requirement })),
  }))
}
