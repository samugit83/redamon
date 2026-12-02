/**
 * The built-in presets' ids, without the presets: the project form shows and saves which one a
 * project started from on its first paint, and loads the catalog itself (about 250 KB of
 * parameters and descriptions) only when the preset picker opens. ids.test.ts keeps this list
 * equal to RECON_PRESETS.
 */
export const BUILTIN_PRESET_IDS: ReadonlySet<string> = new Set([
  'full-active-scan',
  'full-passive-scan',
  'full-maximum-scan',
  'bug-bounty-quick',
  'bug-bounty-deep',
  'api-security',
  'graphql-recon',
  'infrastructure-mapper',
  'osint-investigator',
  'web-app-pentester',
  'secret-miner',
  'subdomain-takeover',
  'stealth-recon',
  'cve-hunter',
  'red-team-operator',
  'directory-discovery',
  'cloud-exposure',
  'compliance-audit',
  'secret-hunter',
  'parameter-injection',
  'dns-email-security',
  'large-network',
  'internal-network',
  'ai-surface-recon',
  'web-cache-poisoning',
  'supply-chain-audit',
])
