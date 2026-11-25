/**
 * One synthetic project in the graph's own shapes, for the Insights live tier
 * (insights.integration.test.ts): every disposition, a lead, a stale and a
 * muted finding (one both muted and stale), secrets of both validation
 * vocabularies, CVEs with and without intel, proof by GVM and by the agent, a
 * chain with step content, and a second tenant that scanned the same host.
 *
 * Synthetic only: `.test` hosts, RFC 5737 / RFC 3849 addresses, CVE-2099 ids
 * made unique per run (CVE nodes are global and shared by every project).
 */
export interface FixtureIds {
  uid: string
  pid: string
  otherUid: string
  otherPid: string
  cve: (n: number) => string
  chainId: string
}

export function fixtureIds(): FixtureIds {
  const run = Math.random().toString(36).slice(2, 10)
  return {
    uid: `ins-owner-${run}`,
    pid: `INSIGHTS_LIVE_${run}`,
    otherUid: `ins-other-${run}`,
    otherPid: `INSIGHTS_OTHER_${run}`,
    cve: (n: number) => `CVE-2099-${run.toUpperCase()}${String(n).padStart(2, '0')}`,
    chainId: `chain-${run}`,
  }
}

const factors = (C: number, L: number, I: number, R: number) => JSON.stringify({
  C: { value: C, evidence: 'synthetic' }, L: { value: L, evidence: 'synthetic' },
  I: { value: I, evidence: 'synthetic' }, R: { value: R, evidence: 'synthetic' },
})

/** The findings of the owner's project, as property bags (label separate). */
export function fixtureFindings(ids: FixtureIds) {
  const scored = { triage_run_id: 'run-1', triaged_at: '2026-11-24T21:31:00Z' }
  return [
    { label: 'Vulnerability', parent: 'baseApp', props: { id: 'v-proven', name: 'Path traversal', source: 'nuclei', severity: 'critical', ...scored,
      triage_state: 'open', triage_status: 'unreviewed', triage_tier: 'T1', triage_tier_rule: 'proven', triage_priority_score: 95.0,
      triage_disposition: 'reportable', triage_factors: factors(1, 0.9, 0.9, 1), triage_group_key: 'g-apache', triage_fix_lever: 'Upgrade the web server',
      triage_host: 'app.example.test', triage_decided_by: 'rules', cves: [ids.cve(1)] } },
    { label: 'Vulnerability', parent: 'baseApp', props: { id: 'v-cand-t2', name: 'Exposed admin', source: 'nuclei', severity: 'high', ...scored,
      triage_state: 'open', triage_status: 'unreviewed', triage_tier: 'T2', triage_tier_rule: 'likely real, likely exploited, real impact, reachable',
      triage_priority_score: 60.0, triage_disposition: 'candidate', triage_blocker: 'reachable now unknown', triage_factors: factors(0.8, 0.6, 0.7, 0.8),
      triage_group_key: 'g-apache', triage_host: 'app.example.test', triage_decided_by: 'rules', cve_id: ids.cve(3) } },
    { label: 'Vulnerability', parent: 'baseApi', props: { id: 'v-cand-t3', name: 'Weak TLS', source: 'security_check', severity: 'medium', ...scored,
      triage_state: 'open', triage_status: 'unreviewed', triage_tier: 'T3', triage_tier_rule: 'credible, with impact worth planning for',
      triage_priority_score: 31.0, triage_disposition: 'candidate', triage_blocker: 'credible, with impact worth planning for',
      triage_factors: factors(0.7, 0.3, 0.4, 0.6), triage_group_key: 'g-tls', triage_host: 'api.example.test', triage_decided_by: 'rules' } },
    { label: 'Vulnerability', parent: 'baseApi', props: { id: 'v-info', name: 'Banner', source: 'nuclei', severity: 'info', ...scored,
      triage_state: 'open', triage_status: 'unreviewed', triage_tier: 'T4', triage_tier_rule: 'nothing here has any impact',
      triage_priority_score: 2.0, triage_disposition: 'info', triage_factors: factors(0.9, 0.1, 0.05, 0.5), triage_host: 'api.example.test',
      triage_decided_by: 'rules' } },
    { label: 'Vulnerability', parent: 'baseApp', props: { id: 'v-person-fp', name: 'Old directory listing', source: 'nuclei', severity: 'low', ...scored,
      triage_state: 'false_positive', triage_status: 'likely_noise', triage_source: 'human', triage_tier: 'T4',
      triage_tier_rule: 'marked a false positive by you', triage_priority_score: 0, triage_decided_by: 'person', triage_host: 'app.example.test' } },
    { label: 'Vulnerability', parent: 'baseApp', props: { id: 'v-resolved', name: 'Patched issue', source: 'nuclei', severity: 'high', ...scored,
      triage_state: 'fixed', triage_status: 'unreviewed', triage_tier: 'T4', triage_tier_rule: 'the scanner confirmed it is patched',
      triage_priority_score: 0, triage_decided_by: 'rules', triage_host: 'app.example.test' } },
    { label: 'Vulnerability', parent: 'baseApi', props: { id: 'v-ai-fp', name: 'Reflected parameter', source: 'nuclei', severity: 'medium', ...scored,
      triage_state: 'false_positive', triage_status: 'unreviewed', triage_ai_verdict: 'false_positive', triage_ai_channel: 'builtin',
      triage_tier: 'T4', triage_tier_rule: 'the AI review found it a false positive', triage_priority_score: 0, triage_decided_by: 'review',
      triage_disposition: 'candidate', triage_blocker: 'AI review: likely false positive', triage_host: 'api.example.test' } },
    { label: 'Vulnerability', parent: 'baseApi', props: { id: 'v-untriaged', name: 'New finding', source: 'nuclei', severity: 'high' } },
    { label: 'Vulnerability', parent: 'baseApp', props: { id: 'v-person-real', name: 'Confirmed by hand', source: 'nuclei', severity: 'medium',
      triage_status: 'confirmed', triage_source: 'human' } },
    { label: 'Secret', parent: 'baseApp', props: { id: 's-live', name: 'API token', source: 'js_recon', severity: 'high', ...scored,
      secret_type: 'Generic API Key', validation_status: 'validated', triage_state: 'open', triage_status: 'unreviewed', triage_tier: 'T3',
      triage_tier_rule: 'credible, with impact worth planning for', triage_priority_score: 40.0, triage_disposition: 'candidate',
      triage_blocker: 'attributed unknown', triage_factors: factors(0.8, 0.5, 0.6, 0.7), triage_host: 'app.example.test', triage_decided_by: 'rules' } },
    { label: 'Secret', parent: 'baseApp', props: { id: 's-public', name: 'Publishable key', source: 'js_recon', severity: 'low',
      secret_type: 'Stripe Publishable Key', public_client_key: true, validation_status: 'format_validated' } },
    { label: 'MultiscannerFinding', parent: null, props: { id: 'm-rejected', name: 'Leaked password', source: 'docker', severity: 'high', ...scored,
      validation_status: 'unvalidated', validated_at: '2026-11-20T00:00:00Z', triage_state: 'inactive', triage_status: 'unreviewed',
      triage_tier: 'T4', triage_tier_rule: 'a validator tested the credential and the service rejected it', triage_priority_score: 0,
      triage_decided_by: 'rules' } },
    { label: 'ExploitGvm', parent: null, props: { id: 'g-exploit', name: 'Remote file read', source: 'gvm', severity: 'critical', ...scored,
      triage_state: 'open', triage_status: 'unreviewed', triage_tier: 'T1', triage_tier_rule: 'proven', triage_priority_score: 92.0,
      triage_disposition: 'reportable', triage_factors: factors(1, 0.9, 0.8, 1), triage_group_key: 'g-apache', triage_host: '192.0.2.10',
      triage_decided_by: 'rules', target_ip: '192.0.2.10' } },
    { label: 'Vulnerability', parent: 'baseApi', props: { id: 'lead-open', name: 'Anonymous export', source: 'route_exposure', severity: 'info',
      needs_agent_confirmation: true } },
    { label: 'Vulnerability', parent: 'baseApi', props: { id: 'lead-confirmed', name: 'Anonymous orders', source: 'route_exposure', severity: 'info',
      needs_agent_confirmation: true } },
    { label: 'Vulnerability', parent: 'baseApp', muted: true, props: { id: 'muted-one', name: 'Noise', source: 'nuclei', severity: 'low' } },
    { label: 'JsReconFinding', parent: null, muted: true, stale: true, props: { id: 'muted-stale', name: 'Old source map', source: 'js_recon', severity: 'low' } },
    { label: 'Vulnerability', parent: 'baseApp', stale: true, props: { id: 'stale-one', name: 'No longer reported', source: 'nuclei', severity: 'medium' } },
  ] as const
}
