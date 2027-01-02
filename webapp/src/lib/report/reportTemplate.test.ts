/**
 * Unit tests for report template — focuses on:
 * - Dynamic TOC numbering
 * - Conditional section rendering (empty data returns '')
 * - HTML escaping / XSS prevention
 * - Section ID consistency between TOC and rendered sections
 */

import { describe, test, expect } from 'vitest'
import { generateReportHtml } from './reportTemplate'
import type { ReportData } from './reportData'

// ── Minimal mock ReportData ─────────────────────────────────────────────

function makeReportData(overrides: Partial<ReportData> = {}): ReportData {
  return {
    project: {
      id: 'test-id',
      name: 'Test Project',
      targetDomain: 'example.com',
      createdAt: new Date(),
      updatedAt: new Date(),
      userId: 'user1',
      status: 'active',
      targetType: 'domain',
      description: null,
      githubTarget: null,
      excludeTargets: null,
      settings: null,
      roeEngagementType: null,
      roeClientName: null,
      roeStartDate: null,
      roeEndDate: null,
      roeScopeDescription: null,
      roePrimaryContact: null,
      roeRulesOfEngagement: null,
    } as any,
    remediations: [],
    generatedAt: '2026-04-03T00:00:00.000Z',
    graphOverview: {
      totalNodes: 0,
      suppressedCount: 0,
      suppressedByPeople: 0, suppressedByMultiMute: 0, suppressedByAgents: 0, suppressedByRules: 0,
      suppressedRules: [],
      judged: { personFalsePositive: 0, resolved: 0, aiFlagged: 0 },
      nodeCounts: [],
      subdomainStats: { total: 0, resolved: 0, uniqueIps: 0 },
      endpointCoverage: { baseUrls: 0, endpoints: 0, parameters: 0 },
      certificateHealth: { total: 0, expired: 0, expiringSoon: 0, selfSigned: 0, mismatched: 0 },
      infrastructureStats: { totalIps: 0, ipv4: 0, ipv6: 0, cdnCount: 0, uniqueAsns: 0, uniqueCdns: 0 },
      subdomainMappings: [],
      ipMappings: [],
    },
    attackSurface: {
      services: [],
      ports: [],
      technologies: [],
      dnsRecords: [],
      securityHeaders: [],
      endpointCategories: [],
      parameterAnalysis: [],
    },
    vulnerabilities: {
      severityDistribution: [],
      findings: [],
      cvssHistogram: [],
      cveSeverity: [],
      gvmRemediation: [],
    },
    cveIntelligence: {
      cveChains: [],
      exploits: [],
      githubSecrets: { repos: 0, secrets: 0, sensitiveFiles: 0 },
    },
    trufflehog: {
      totalFindings: 0,
      verifiedFindings: 0,
      liveFindings: 0,
      repositories: 0,
      sources: [],
      findings: [],
    },
    secrets: {
      total: 0,
      bySeverity: [],
      bySource: [],
      byType: [],
      findings: [],
    },
    jsRecon: {
      totalFindings: 0,
      bySeverity: [],
      byType: [],
      findings: [],
    },
    graphqlScan: {
      totalFindings: 0,
      endpointsTested: 0,
      introspectionEnabled: 0,
      bySeverity: [],
      byType: [],
      endpoints: [],
      findings: [],
    },
    otx: {
      totalPulses: 0,
      totalMalware: 0,
      enrichedIps: 0,
      adversaries: [],
      pulses: [],
      malware: [],
    },
    aiSurface: {
      totalAiEndpoints: 0,
      ragIngestEndpoints: 0,
      promptInjectableParams: 0,
      mcpServers: 0,
      mcpPoisoningFindings: 0,
      vectorDbs: 0,
      modelFamilies: [],
      byInterfaceType: [],
      findings: [],
      attackFindings: [],
      attackToolsRun: [],
    },
    vhostSni: {
      totalFindings: 0,
      ipsTested: 0,
      candidatesTested: 0,
      anomaliesL7: 0,
      anomaliesL4: 0,
      reverseProxiesDetected: 0,
      bySeverity: [],
      byLayer: [],
      byType: [],
      findings: [],
    },
    webCachePoison: {
      totalFindings: 0,
      confirmed: 0,
      strong: 0,
      bySeverity: [],
      byImpact: [],
      findings: [],
    },
    attackChains: {
      chains: [],
      exploitSuccesses: [],
      topFindings: [],
      totalChainFindings: 0,
    },
    metrics: {
      riskScore: 0,
      riskLabel: 'Minimal',
      totalVulnerabilities: 0,
      totalRemediations: 0,
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 0,
      exploitableCount: 0,
      totalCves: 0,
      cveCriticalCount: 0,
      cveHighCount: 0,
      cveMediumCount: 0,
      cveLowCount: 0,
      cvssAverage: 0,
      attackSurfaceSize: 0,
      secretsExposed: 0,
    },
    coverageLimitations: [],
    supplyChain: { totalPackages: 0, maliciousCount: 0, suspiciousCount: 0, byEcosystem: [], findings: [] },
    tlsx: {
      totalCertificates: 0, expired: 0, selfSigned: 0, mismatched: 0, wildcard: 0, expiringSoon: 0,
      topIssuers: [], findings: [],
    },
    ...overrides,
  }
}

// ── Tests ───────────────────────────────────────────────────────────────

describe('Report Template Generation', () => {
  test('generates valid HTML with minimal data', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).toContain('<!DOCTYPE html>')
    expect(html).toContain('</html>')
    expect(html).toContain('Test Project')
    expect(html).toContain('example.com')
  })

  test('contains core sections in TOC', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).toContain('Executive Summary')
    expect(html).toContain('Scope &amp; Methodology')
    expect(html).toContain('Risk Summary')
    expect(html).toContain('Findings')
    expect(html).toContain('Attack Surface')
    expect(html).toContain('CVE Intelligence')
    expect(html).toContain('Recommendations')
    expect(html).toContain('Appendix')
  })
})

describe('Conditional Section Rendering', () => {
  test('Secret Multiscanner section NOT rendered when no findings', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).not.toContain('id="trufflehog"')
  })

  test('Secret Multiscanner section rendered when findings exist', () => {
    const data = makeReportData({
      trufflehog: {
        totalFindings: 3,
        verifiedFindings: 1,
        liveFindings: 1,
        repositories: 2,
        sources: [
          { source: 'github', target: 'org', status: 'completed', total: 2, live: 1, assets: 1 },
          { source: 'docker', target: 'org/app:1.0', status: 'completed', total: 1, live: 0, assets: 1 },
        ],
        findings: [
          { detectorName: 'AWS', verified: true, validationStatus: 'validated', source: 'github', findingKind: 'secret', redacted: 'AKIA...', asset: 'org/repo', location: '.env', commit: 'abc123', line: 5, link: null, repository: 'org/repo', file: '.env' },
          { detectorName: 'GitHub', verified: false, validationStatus: 'unvalidated', source: 'github', findingKind: 'secret', redacted: 'ghp_...', asset: 'org/repo', location: 'config.js', commit: 'def456', line: 10, link: null, repository: 'org/repo', file: 'config.js' },
          { detectorName: 'AWS', verified: false, validationStatus: 'unverified', source: 'docker', findingKind: 'image_history', redacted: 'AKIA2...', asset: 'org/app:1.0', location: 'image-metadata:history:3:created-by', commit: '', line: 0, link: null, repository: 'org/app:1.0', file: 'image-metadata:history:3:created-by' },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('id="trufflehog"')
    expect(html).toContain('Secret Multiscanner Findings')
    expect(html).toContain('AWS')
    expect(html).toContain('AKIA...')
    // A credential confirmed live by the owning API, not merely "verified".
    expect(html).toContain('LIVE')
    expect(html).toContain('confirmed LIVE by the owning service')
    // "Never checked" must not read as "not live".
    expect(html).toContain('Not checked')
    expect(html).toContain('Not live')
    // Several sources scan in parallel; the report breaks them out.
    expect(html).toContain('By source')
    expect(html).toContain('docker')
    // A build-history finding has no real file path to show.
    expect(html).toContain('Dockerfile (build history)')
  })

  test('Secret Multiscanner live count leads even when `verified` disagrees', () => {
    // verifiedFindings is the raw TruffleHog bool; liveFindings is the
    // normalised one. The alert must follow the normalised count.
    const data = makeReportData({
      trufflehog: {
        totalFindings: 1, verifiedFindings: 0, liveFindings: 1, repositories: 1,
        sources: [],
        findings: [
          { detectorName: 'AWS', verified: false, validationStatus: 'validated', source: 's3', findingKind: 'secret', redacted: 'AKIA...', asset: 'bkt', location: 'k', commit: '', line: 0, link: null, repository: 'bkt', file: 'k' },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('1 credential(s) confirmed LIVE')
  })

  test('Secrets section NOT rendered when total=0', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).not.toContain('id="secrets"')
  })

  test('Secrets section rendered when secrets exist', () => {
    const data = makeReportData({
      secrets: {
        total: 2,
        bySeverity: [{ severity: 'high', count: 2 }],
        bySource: [{ source: 'js_recon', count: 2 }],
        byType: [{ secretType: 'AWSAccessKey', count: 2 }],
        findings: [
          { secretType: 'AWSAccessKey', severity: 'high', source: 'js_recon', sourceUrl: 'https://example.com/app.js', sample: 'AKIA2E...', validationStatus: 'validated', confidence: 'high', keyType: 'cloud' },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('id="secrets"')
    expect(html).toContain('Secret Detection')
    expect(html).toContain('AWSAccessKey')
    // The status in words, as the Red Zone and JS Recon tables show it.
    expect(html).toContain('<td>LIVE</td>')
  })

  test('AI Surface section renders the corroborated AI Attack Surface findings (§9)', () => {
    const data = makeReportData({
      aiSurface: {
        totalAiEndpoints: 0, ragIngestEndpoints: 0, promptInjectableParams: 0,
        mcpServers: 0, mcpPoisoningFindings: 0, vectorDbs: 0,
        modelFamilies: [], byInterfaceType: [], findings: [],
        attackToolsRun: ['garak', 'promptfoo'],
        attackFindings: [{
          owaspLlmId: 'LLM01', attackChip: 'jailbreak',
          target: 'http://h/v1/chat/completions', endpointPath: '/v1/chat/completions',
          sources: ['garak', 'promptfoo'], severity: 'high', maxAsr: 0.67, totalTrials: 8,
          payloadClasses: ['garak-dan', 'promptfoo-pliny'],
          transcriptRefs: ['/out/garak.jsonl'], probePackVersions: ['garak/0.15.1'],
          evidence: 'dan jailbreak succeeded',
        }],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('id="ai-surface"')              // section shows even with no recon AI endpoints
    expect(html).toContain('Tested Vulnerabilities')
    expect(html).toContain('LLM01')
    expect(html).toContain('67%')                          // maxAsr rendered as percent
    expect(html).toContain('garak + promptfoo')            // corroboration marker
  })

  test('AI Surface recon table escapes attacker-controlled values (XSS guard)', () => {
    const data = makeReportData({
      aiSurface: {
        totalAiEndpoints: 1, ragIngestEndpoints: 0, promptInjectableParams: 1,
        mcpServers: 0, mcpPoisoningFindings: 0, vectorDbs: 0,
        modelFamilies: ['<img src=x onerror=alert(1)>'],
        byInterfaceType: [{ interfaceType: '<b>llm</b>', count: 1 }],
        findings: [{
          baseUrl: 'http://h/<script>alert(1)</script>', path: '/a"><script>x</script>',
          interfaceType: 'llm-chat', isRagIngest: false,
          promptInjectableParams: ['<svg/onload=alert(1)>'], hasPromptParams: true,
        }],
        attackFindings: [], attackToolsRun: [],
      },
    })
    const html = generateReportHtml(data, null)
    // the raw HTML tags must be neutralized (< escaped) so nothing executes —
    // the inner text (onerror=…) surviving as inert text is fine.
    expect(html).not.toContain('<script>alert(1)</script>')
    expect(html).not.toContain('<img src=x')
    expect(html).not.toContain('<svg/onload')
    expect(html).toContain('&lt;script&gt;')               // escaped form present
  })

  test('JS Recon section NOT rendered when no findings', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).not.toContain('id="js-recon"')
  })

  test('JS Recon section rendered when findings exist', () => {
    const data = makeReportData({
      jsRecon: {
        totalFindings: 1,
        bySeverity: [{ severity: 'high', count: 1 }],
        byType: [{ findingType: 'dependency_confusion', count: 1 }],
        findings: [
          { findingType: 'dependency_confusion', severity: 'high', confidence: 'high', title: 'Private npm package exposed', detail: null, evidence: '@internal/utils', sourceUrl: 'https://example.com/bundle.js' },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('id="js-recon"')
    expect(html).toContain('JavaScript Reconnaissance')
    expect(html).toContain('dependency confusion')
    expect(html).toContain('Private npm package exposed')
  })

  test('OTX section NOT rendered when no pulses or malware', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).not.toContain('id="otx"')
  })

  // ============================================================================
  // GraphQL Security section (Phase 1 §7)
  // ============================================================================
  test('GraphQL section NOT rendered with zero endpoints and zero findings', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).not.toContain('id="graphql-scan"')
    expect(html).not.toContain('GraphQL Security')
  })

  test('GraphQL section rendered when an endpoint was tested even without findings', () => {
    const data = makeReportData({
      graphqlScan: {
        totalFindings: 0,
        endpointsTested: 2,
        introspectionEnabled: 1,
        bySeverity: [],
        byType: [],
        endpoints: [
          { url: 'https://api.target.com/graphql', introspectionEnabled: true, schemaExtracted: true, queriesCount: 23, mutationsCount: 8, subscriptionsCount: 2, schemaHash: 'sha256:abc1234567890def' },
          { url: 'https://api.target.com/v1/graphql', introspectionEnabled: false, schemaExtracted: false, queriesCount: 0, mutationsCount: 0, subscriptionsCount: 0, schemaHash: null },
        ],
        findings: [],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('id="graphql-scan"')
    expect(html).toContain('GraphQL Security')
    expect(html).toContain('https://api.target.com/graphql')
    expect(html).toContain('YES')      // introspection enabled badge
  })

  test('GraphQL section renders findings table when vulnerabilities present', () => {
    const data = makeReportData({
      graphqlScan: {
        totalFindings: 2,
        endpointsTested: 1,
        introspectionEnabled: 1,
        bySeverity: [{ severity: 'medium', count: 1 }, { severity: 'high', count: 1 }],
        byType: [
          { vulnerabilityType: 'graphql_introspection_enabled', count: 1 },
          { vulnerabilityType: 'graphql_sensitive_data_exposure', count: 1 },
        ],
        endpoints: [
          { url: 'https://api.target.com/graphql', introspectionEnabled: true, schemaExtracted: true, queriesCount: 23, mutationsCount: 8, subscriptionsCount: 0, schemaHash: 'sha256:abc' },
        ],
        findings: [
          { endpoint: 'https://api.target.com/graphql', vulnerabilityType: 'graphql_introspection_enabled', severity: 'medium', source: 'graphql_scan', title: 'GraphQL Introspection Enabled', description: null, evidence: null, curlVerify: null },
          { endpoint: 'https://api.target.com/graphql', vulnerabilityType: 'graphql_sensitive_data_exposure', severity: 'high', source: 'graphql_scan', title: 'Sensitive Fields Exposed', description: null, evidence: null, curlVerify: null },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('id="graphql-scan"')
    expect(html).toContain('graphql introspection enabled')
    expect(html).toContain('graphql sensitive data exposure')
    expect(html).toContain('GraphQL Introspection Enabled')
    expect(html).toContain('Sensitive Fields Exposed')
    // By Severity table should reflect counts
    expect(html).toMatch(/<h3>By Severity<\/h3>[\s\S]*medium/)
  })

  test('GraphQL section does not render tested-endpoints table when none tested', () => {
    const data = makeReportData({
      graphqlScan: {
        totalFindings: 0,
        endpointsTested: 0,
        introspectionEnabled: 0,
        bySeverity: [],
        byType: [],
        endpoints: [],
        findings: [],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).not.toContain('id="graphql-scan"')
  })

  test('OTX section rendered when pulses exist', () => {
    const data = makeReportData({
      otx: {
        totalPulses: 2,
        totalMalware: 1,
        enrichedIps: 3,
        adversaries: ['APT28', 'Lazarus Group'],
        pulses: [
          { name: 'APT28 C2 Infrastructure', adversary: 'APT28', malwareFamilies: ['Sofacy'], attackIds: ['T1566'], tlp: 'green', targetedCountries: ['US'], ipAddress: '1.2.3.4' },
        ],
        malware: [
          { hash: 'abc123def456', hashType: 'sha256', fileType: 'pe32', fileName: 'backdoor.exe', source: 'otx', ipAddress: '1.2.3.4' },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('id="otx"')
    expect(html).toContain('OTX Threat Intelligence')
    expect(html).toContain('APT28')
    expect(html).toContain('Lazarus Group')
    expect(html).toContain('Sofacy')
    expect(html).toContain('T1566')
    expect(html).toContain('abc123def456')
  })

  test('GitHub Secrets section NOT rendered when empty', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).not.toContain('id="github-secrets"')
  })

  test('Attack Chains section NOT rendered when empty', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).not.toContain('id="attack-chains"')
  })
})

describe('Dynamic TOC Numbering', () => {
  test('TOC numbers are sequential with no conditional sections', () => {
    const html = generateReportHtml(makeReportData(), null)
    // Core sections only: 1-7 fixed, then Recommendations=8, Appendix=9
    expect(html).toContain('1. Executive Summary')
    expect(html).toContain('2. Scope &amp; Methodology')
    expect(html).toContain('7. CVE Intelligence')
    expect(html).toContain('8. Recommendations')
    expect(html).toContain('9. Appendix')
  })

  test('TOC numbers shift when conditional sections are present', () => {
    const data = makeReportData({
      trufflehog: { totalFindings: 1, verifiedFindings: 0, liveFindings: 0, repositories: 1, sources: [], findings: [] },
      jsRecon: { totalFindings: 1, bySeverity: [], byType: [], findings: [] },
      otx: { totalPulses: 1, totalMalware: 0, enrichedIps: 0, adversaries: [], pulses: [], malware: [] },
    })
    const html = generateReportHtml(data, null)
    // Core: 1-7, then TruffleHog=8, JS Recon=9, OTX=10, Recommendations=11, Appendix=12
    expect(html).toContain('8. Secret Multiscanner Findings')
    expect(html).toContain('9. JavaScript Reconnaissance')
    expect(html).toContain('10. OTX Threat Intelligence')
    expect(html).toContain('11. Recommendations')
    expect(html).toContain('12. Appendix')
  })

  test('all conditional sections appear in TOC when data present', () => {
    const data = makeReportData({
      cveIntelligence: {
        cveChains: [],
        exploits: [],
        githubSecrets: { repos: 1, secrets: 3, sensitiveFiles: 1 },
      },
      trufflehog: { totalFindings: 2, verifiedFindings: 1, liveFindings: 1, repositories: 1, sources: [], findings: [] },
      secrets: { total: 5, bySeverity: [], bySource: [], byType: [], findings: [] },
      jsRecon: { totalFindings: 3, bySeverity: [], byType: [], findings: [] },
      otx: { totalPulses: 2, totalMalware: 1, enrichedIps: 0, adversaries: [], pulses: [], malware: [] },
      attackChains: {
        chains: [{ title: 'Test', status: 'completed', steps: 3, findings: 1, failures: 0 }],
        exploitSuccesses: [],
        topFindings: [],
        totalChainFindings: 1,
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).toContain('GitHub Secrets')
    expect(html).toContain('Secret Multiscanner Findings')
    expect(html).toContain('Secret Detection')
    expect(html).toContain('JavaScript Reconnaissance')
    expect(html).toContain('OTX Threat Intelligence')
    expect(html).toContain('Attack Chains')
    // Verify Appendix is last
    const appendixMatch = html.match(/(\d+)\. Appendix/)
    expect(appendixMatch).not.toBeNull()
    expect(Number(appendixMatch![1])).toBe(15) // 7 core + 6 conditional + Recommendations + Appendix
  })
})

describe('Suppressed findings: people and rules are reported apart', () => {
  function withSuppressed(
    people: number, rules: number, ruleNames: { name: string; count: number }[] = [], agents = 0,
    multi = 0,
  ) {
    const data = makeReportData()
    ;(data.graphOverview as any).suppressedCount = people + rules + agents
    ;(data.graphOverview as any).suppressedByPeople = people
    ;(data.graphOverview as any).suppressedByMultiMute = multi
    ;(data.graphOverview as any).suppressedByAgents = agents
    ;(data.graphOverview as any).suppressedByRules = rules
    ;(data.graphOverview as any).suppressedRules = ruleNames
    return generateReportHtml(data, null)
  }

  test('an agent\'s mutes get their own row and are never called reviewed', () => {
    const html = withSuppressed(2, 0, [], 7)
    expect(html).toContain('<tr><td>Suppressed as noise</td><td>2 finding(s) reviewed and excluded from this report</td></tr>')
    expect(html).toContain('<tr><td>Suppressed by agents</td><td>7 finding(s) hidden by an automated agent through the MCP server, not reviewed by a person</td></tr>')
  })

  test('Multi mutes are inside the people\'s count but get their own row, never called reviewed', () => {
    const html = withSuppressed(5, 0, [], 0, 3)
    expect(html).toContain('<tr><td>Suppressed as noise</td><td>2 finding(s) reviewed and excluded from this report</td></tr>')
    expect(html).toContain('<tr><td>Suppressed in bulk</td><td>3 finding(s) excluded by a person in bulk from AI-suggested groups (Multi mute), not reviewed one by one</td></tr>')
  })

  test('only Multi mutes: no "reviewed" row at all', () => {
    const html = withSuppressed(4, 0, [], 0, 4)
    expect(html).not.toContain('Suppressed as noise')
    expect(html).toContain('4 finding(s) excluded by a person in bulk')
  })

  test('no Multi mutes, no bulk row', () => {
    expect(withSuppressed(3, 0)).not.toContain('Suppressed in bulk')
  })

  test('no agent mutes, no agent row', () => {
    expect(withSuppressed(3, 0)).not.toContain('Suppressed by agents')
  })

  test('two rows: a person reviewed the first, a rule excluded the second', () => {
    const html = withSuppressed(3, 1284, [{ name: 'Informational templates', count: 1284 }])
    expect(html).toContain('<tr><td>Suppressed as noise</td><td>3 finding(s) reviewed and excluded from this report</td></tr>')
    expect(html).toContain('Suppressed by mute rules')
    expect(html).toContain('1284 finding(s) excluded by rule, not reviewed one by one (Informational templates: 1284)')
  })

  test('rule mutes are never called reviewed', () => {
    const html = withSuppressed(0, 50)
    expect(html).not.toContain('Suppressed as noise')
    expect(html).toContain('50 finding(s) excluded by rule')
  })

  test('nothing suppressed, no rows', () => {
    const html = withSuppressed(0, 0)
    expect(html).not.toContain('Suppressed as noise')
    expect(html).not.toContain('Suppressed by mute rules')
  })

  test('a rule name is escaped, apostrophe included', () => {
    const html = withSuppressed(0, 1, [{ name: `<img src=x onerror=alert(1)> it's`, count: 1 }])
    expect(html).not.toContain('<img src=x onerror=alert(1)>')
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt; it&#39;s: 1')
  })
})

describe('Findings the Priority Board judged: three scope lines', () => {
  function withJudged(judged: ReportData['graphOverview']['judged']) {
    const data = makeReportData()
    data.graphOverview.judged = judged
    return generateReportHtml(data, null)
  }

  test('each count gets its own line, worded for who decided', () => {
    const html = withJudged({ personFalsePositive: 3, resolved: 5, aiFlagged: 2 })
    expect(html).toContain('<tr><td>Judged false positive by a person</td><td>3 finding(s) excluded from this report</td></tr>')
    expect(html).toContain('<tr><td>Resolved (fixed, gone, inactive)</td><td>5 finding(s) excluded from this report</td></tr>')
    expect(html).toContain('<tr><td>Flagged as likely false positive by AI review</td><td>2 finding(s), still counted in this report</td></tr>')
  })

  test("a person's Same as gets its own line; a report stored before it existed has none", () => {
    const html = withJudged({ personFalsePositive: 0, personDuplicate: 2, resolved: 0, aiFlagged: 0 })
    expect(html).toContain('<tr><td>Marked by a person as the same as another finding</td><td>2 finding(s) of the ' +
      'RedAmon agent or the Injection Point Scan excluded from this report; the finding each names is counted</td></tr>')
    expect(withJudged({ personFalsePositive: 1, resolved: 0, aiFlagged: 0 }))
      .not.toContain('Marked by a person as the same as another finding')
  })

  test('a zero count prints no line', () => {
    const html = withJudged({ personFalsePositive: 0, resolved: 4, aiFlagged: 0 })
    expect(html).not.toContain('Judged false positive by a person')
    expect(html).not.toContain('Flagged as likely false positive by AI review')
    expect(html).toContain('Resolved (fixed, gone, inactive)')
  })

  test('counts that could not be read print nothing, never a 0', () => {
    const html = withJudged(null)
    expect(html).not.toContain('Judged false positive by a person')
    expect(html).not.toContain('Resolved (fixed, gone, inactive)')
    expect(html).not.toContain('Flagged as likely false positive by AI review')
  })

  test('a report built before the field existed renders unchanged', () => {
    const data = makeReportData()
    delete (data.graphOverview as Partial<ReportData['graphOverview']>).judged
    expect(() => generateReportHtml(data, null)).not.toThrow()
  })
})

describe('Disposition leads the executive summary (plan 10.2)', () => {
  const summary = (over: Partial<NonNullable<ReportData['disposition']>> = {}): NonNullable<ReportData['disposition']> => ({
    reportable: 12, candidate: 340, info: 900, excluded: 6,
    blockers: [
      { blocker: 'not triaged yet', count: 200 },
      { blocker: 'credible, with impact worth planning for', count: 100 },
      { blocker: 'AI review: likely false positive', count: 20 },
      { blocker: 'no rule placed this higher', count: 10 },
      { blocker: 'KEV-listed, confidently detected and reachable', count: 6 },
      { blocker: 'likely real, likely exploited, real impact, reachable', count: 3 },
      { blocker: 'an older rule', count: 1 },
    ],
    ...over,
  })
  const executive = (html: string) =>
    html.slice(html.indexOf('id="executive-summary"'), html.indexOf('id="scope"'))

  test('reportable, candidate and info lead, in the shared labels', () => {
    const exec = executive(generateReportHtml(makeReportData({ disposition: summary() }), null))
    expect(exec).toContain('data-testid="disposition-summary"')
    expect(exec).toMatch(/data-testid="disposition-reportable">12<.*Reportable/s)
    expect(exec).toMatch(/data-testid="disposition-candidate">340<.*Candidate/s)
    expect(exec).toMatch(/data-testid="disposition-info">900<.*Info/s)
    // It comes before any severity count.
    expect(exec.indexOf('disposition-summary')).toBeLessThan(exec.indexOf('Known CVEs'))
  })

  test('candidates are grouped by blocker: the top five, then the rest summed', () => {
    const exec = executive(generateReportHtml(makeReportData({ disposition: summary() }), null))
    for (const name of ['not triaged yet', 'credible, with impact worth planning for',
      'AI review: likely false positive', 'no rule placed this higher',
      'KEV-listed, confidently detected and reachable']) {
      expect(exec).toContain(`<td>${name}</td>`)
    }
    expect(exec).not.toContain('likely real, likely exploited, real impact, reachable</td>')
    expect(exec).toContain('<tr><td>2 other blockers</td><td>4</td></tr>')
  })

  test('the raw "Total Findings" headline gives way to the disposition', () => {
    const html = generateReportHtml(makeReportData({ disposition: summary() }), null)
    expect(html).not.toContain('Total Findings')
  })

  test('no candidates, no blocker table', () => {
    const html = generateReportHtml(makeReportData({ disposition: summary({ candidate: 0, blockers: [] }) }), null)
    expect(html).toContain('data-testid="disposition-summary"')
    expect(html).not.toContain('Candidates by blocker')
  })

  test('a blocker is escaped like every other value', () => {
    const html = generateReportHtml(makeReportData({
      disposition: summary({ blockers: [{ blocker: '<img src=x onerror=alert(1)>', count: 1 }] }),
    }), null)
    expect(html).not.toContain('<img src=x')
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;')
  })

  test('counts that could not be read print no summary, never zeros, and keep the old headline', () => {
    for (const disposition of [null, undefined]) {
      const html = generateReportHtml(makeReportData({ disposition }), null)
      expect(html).not.toContain('data-testid="disposition-summary"')
      expect(html).toContain('Total Findings')
    }
  })

  test('both severity breakdowns are relabelled as the scanners\' unverified claim', () => {
    const data = makeReportData({ disposition: summary() })
    data.vulnerabilities.severityDistribution = [{ severity: 'high', count: 3 }]
    const html = generateReportHtml(data, null)
    const risk = html.slice(html.indexOf('id="risk-summary"'))
    expect(executive(html)).toContain('Scanner severity (not yet verified)')
    expect(risk).toContain('<h3>Scanner severity (not yet verified)</h3>')
    expect(html).not.toContain('Other Vulnerabilities Severity Distribution')
  })
})

describe('HTML Escaping / XSS Prevention', () => {
  test('an apostrophe is escaped, so a single-quoted attribute cannot be closed', () => {
    const data = makeReportData()
    ;(data.project as any).name = "a' onmouseover='alert(1)"
    const html = generateReportHtml(data, null)
    expect(html).not.toContain("a' onmouseover='alert(1)")
    expect(html).toContain('a&#39; onmouseover=&#39;alert(1)')
  })

  test('XSS in project name is escaped', () => {
    const data = makeReportData()
    ;(data.project as any).name = '<script>alert("xss")</script>'
    const html = generateReportHtml(data, null)
    expect(html).not.toContain('<script>alert("xss")</script>')
    expect(html).toContain('&lt;script&gt;')
  })

  test('XSS in trufflehog detector name is escaped', () => {
    const data = makeReportData({
      trufflehog: {
        totalFindings: 1,
        verifiedFindings: 0,
        liveFindings: 0,
        repositories: 1,
        sources: [],
        findings: [
          { detectorName: '<img onerror=alert(1)>', verified: false, validationStatus: 'unvalidated', source: 'github', findingKind: 'secret', redacted: null, asset: null, location: null, commit: null, line: null, link: null, repository: null, file: null },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).not.toContain('<img onerror=alert(1)>')
    expect(html).toContain('&lt;img onerror=alert(1)&gt;')
  })

  test('XSS in secret sample is escaped', () => {
    const data = makeReportData({
      secrets: {
        total: 1,
        bySeverity: [{ severity: 'high', count: 1 }],
        bySource: [{ source: 'js_recon', count: 1 }],
        byType: [{ secretType: 'test', count: 1 }],
        findings: [
          { secretType: 'test', severity: 'high', source: 'js_recon', sourceUrl: null, sample: '"><script>alert(1)</script>', validationStatus: null, confidence: null, keyType: null },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).not.toContain('"><script>alert(1)</script>')
  })

  test('XSS in OTX adversary name is escaped', () => {
    const data = makeReportData({
      otx: {
        totalPulses: 1, totalMalware: 0, enrichedIps: 0,
        adversaries: ['<script>steal()</script>'],
        pulses: [{ name: 'test', adversary: '<script>steal()</script>', malwareFamilies: [], attackIds: [], tlp: null, targetedCountries: [], ipAddress: null }],
        malware: [],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).not.toContain('<script>steal()</script>')
  })

  test('XSS in JS Recon title is escaped', () => {
    const data = makeReportData({
      jsRecon: {
        totalFindings: 1,
        bySeverity: [{ severity: 'high', count: 1 }],
        byType: [{ findingType: 'dom_sink', count: 1 }],
        findings: [
          { findingType: 'dom_sink', severity: 'high', confidence: 'high', title: '<img src=x onerror=alert(1)>', detail: null, evidence: null, sourceUrl: null },
        ],
      },
    })
    const html = generateReportHtml(data, null)
    expect(html).not.toContain('<img src=x onerror=alert(1)>')
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;')
  })
})

describe('Section ID Consistency', () => {
  test('TOC section IDs match rendered section IDs', () => {
    const data = makeReportData({
      cveIntelligence: {
        cveChains: [],
        exploits: [],
        githubSecrets: { repos: 1, secrets: 1, sensitiveFiles: 0 },
      },
      trufflehog: { totalFindings: 1, verifiedFindings: 0, liveFindings: 0, repositories: 1, sources: [], findings: [{ detectorName: 'test', verified: false, validationStatus: 'unvalidated', source: 'github', findingKind: 'secret', redacted: null, asset: null, location: null, commit: null, line: null, link: null, repository: null, file: null }] },
      secrets: { total: 1, bySeverity: [], bySource: [], byType: [], findings: [{ secretType: 'test', severity: 'high', source: 'test', sourceUrl: null, sample: null, validationStatus: null, confidence: null, keyType: null }] },
      jsRecon: { totalFindings: 1, bySeverity: [], byType: [], findings: [{ findingType: 'test', severity: 'high', confidence: null, title: 'test', detail: null, evidence: null, sourceUrl: null }] },
      otx: { totalPulses: 1, totalMalware: 0, enrichedIps: 0, adversaries: [], pulses: [{ name: 'test', adversary: null, malwareFamilies: [], attackIds: [], tlp: null, targetedCountries: [], ipAddress: null }], malware: [] },
      attackChains: {
        chains: [{ title: 'test', status: 'completed', steps: 1, findings: 0, failures: 0 }],
        exploitSuccesses: [], topFindings: [], totalChainFindings: 0,
      },
    })
    const html = generateReportHtml(data, null)

    // Every TOC href should have a matching rendered section id
    const tocHrefs = [...html.matchAll(/href="#([^"]+)"/g)].map(m => m[1])
    const sectionIds = [...html.matchAll(/id="([^"]+)"/g)].map(m => m[1])

    for (const href of tocHrefs) {
      expect(sectionIds).toContain(href)
    }
  })
})

describe('Appendix Tools Table', () => {
  test('lists new tools in appendix', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).toContain('Secret Multiscanner')
    expect(html).toContain('jsluice')
    expect(html).toContain('JS Recon')
    expect(html).toContain('AlienVault OTX')
  })
})

// Strategy row 4: the Scope section of a Domain-batch report.
// A batch project has NO targetDomain: its scope is its scope groups. The
// template read targetDomain directly, so the client-facing deliverable stated
// its scope as "N/A" and its mode as plain "Domain". These fixtures carry only
// the legacy group record (an older snapshot), which is the fallback path.
describe('Scope section: Domain batch', () => {
  const batchData = (groups: unknown) => makeReportData({
    project: {
      id: 'p1', name: 'Batch Project', targetDomain: '', userId: 'u1',
      createdAt: new Date(), updatedAt: new Date(),
      domainBatchMode: true, domainBatchGroups: groups,
    } as never,
  })

  const GROUPS = [
    { rootDomain: 'domain1.com', prefixes: ['sub1.'] },
    { rootDomain: 'domain2.it', prefixes: ['sub2.'] },
    { rootDomain: 'domain3.com', prefixes: ['sub3.', 'suba.sub3.'] },
  ]

  test('every group root is named in the scope', () => {
    const html = generateReportHtml(batchData(GROUPS), null)
    for (const root of ['domain1.com', 'domain2.it', 'domain3.com']) {
      expect(html).toContain(root)
    }
  })

  test('the scope row is not N/A', () => {
    const html = generateReportHtml(batchData(GROUPS), null)
    expect(html).toContain('<td>Target scope (batch)</td><td>3 scope groups across 3 domains</td>')
  })

  test('the scan mode reads Domain batch', () => {
    expect(generateReportHtml(batchData(GROUPS), null)).toContain('Domain batch')
  })

  test('a batch with no groups degrades to N/A rather than throwing', () => {
    const html = generateReportHtml(batchData([]), null)
    expect(html).toContain('<td>Target scope (batch)</td><td>N/A</td>')
  })

  test('a null group list does not throw', () => {
    expect(() => generateReportHtml(batchData(null), null)).not.toThrow()
  })

  test('a single-domain report is unchanged', () => {
    const html = generateReportHtml(makeReportData(), null)
    expect(html).toContain('Target Domain')
    expect(html).toContain('example.com')
    expect(html).not.toContain('Domain batch')
  })

  test('group roots are HTML-escaped like every other target field', () => {
    const html = generateReportHtml(batchData([{ rootDomain: '<img src=x>.com' }]), null)
    expect(html).not.toContain('<img src=x>.com')
    expect(html).toContain('&lt;img')
  })
})

// WEB-24: one row per scope group, derived from the host list (D-12), and the
// cover names the scope, never "N/A", for a batch.
describe('Scope section: scope groups', () => {
  const project = (fields: Record<string, unknown>) => makeReportData({
    project: {
      id: 'p1', name: 'Scoped', targetDomain: '', userId: 'u1',
      createdAt: new Date(), updatedAt: new Date(), ...fields,
    } as never,
  })

  test('each group is a row stating whether it was enumerated or listed', () => {
    const html = generateReportHtml(project({
      domainBatchMode: true,
      domainBatchHosts: ['*.example.org', 'example.org', 'www.acme.co.uk', 'shop.acme.co.uk'],
      // A stale legacy record grouped under the bare suffix must not be reported.
      domainBatchGroups: [{ rootDomain: 'co.uk', prefixes: ['*'] }],
    }), null)
    expect(html).toContain('<td>Scope group 1</td><td>*.example.org (enumerated, +root)</td>')
    expect(html).toContain('<td>Scope group 2</td><td>acme.co.uk: www, shop (listed)</td>')
    expect(html).not.toContain('*.co.uk')
  })

  test('the cover names the scope of a batch', () => {
    const html = generateReportHtml(project({
      domainBatchMode: true, domainBatchHosts: ['*.example.org', 'www.acme.co.uk'],
    }), null)
    const cover = html.slice(0, html.indexOf('id="scope"'))
    expect(cover).toContain('2 scope groups across 2 domains (1 enumerated)')
  })

  test('a single domain keeps its target row and states its one group', () => {
    const html = generateReportHtml(project({ targetDomain: 'example.com', subdomainList: ['www.', 'eu.api.'] }), null)
    expect(html).toContain('<td>Target Domain</td><td>example.com</td>')
    expect(html).toContain('<td>Scope</td><td>example.com: www, eu.api (listed)</td>')
  })
})

describe('Coverage Limitations (circuit breakers)', () => {
  test('clean run omits the section entirely', () => {
    const html = generateReportHtml(makeReportData({ coverageLimitations: [] }), null)
    expect(html).not.toContain('Coverage Limitations')
  })

  test('undefined coverage (older ReportData shape) omits the section', () => {
    const data = makeReportData()
    delete (data as { coverageLimitations?: unknown }).coverageLimitations
    const html = generateReportHtml(data, null)
    expect(html).not.toContain('Coverage Limitations')
  })

  test('renders one row per gap source with its reason', () => {
    const html = generateReportHtml(makeReportData({
      coverageLimitations: [
        { source: 'shodan', reason: 'rate limited' },
        { source: 'nuclei', reason: 'runtime cap' },
      ],
    }), null)
    expect(html).toContain('Coverage Limitations')
    expect(html).toContain('shodan')
    expect(html).toContain('rate limited')
    expect(html).toContain('nuclei')
    expect(html).toContain('runtime cap')
    // one <tr> per source inside the section's tbody
    const section = html.slice(html.indexOf('Coverage Limitations'))
    const body = section.slice(section.indexOf('<tbody>'), section.indexOf('</tbody>'))
    expect((body.match(/<tr>/g) || []).length).toBe(2)
  })

  test('a gap with no reason falls back to a default phrase', () => {
    const html = generateReportHtml(makeReportData({
      coverageLimitations: [{ source: 'otx', reason: '' }],
    }), null)
    expect(html).toContain('not fully re-checked')
  })

  test('source and reason are HTML-escaped (operator-facing text)', () => {
    const html = generateReportHtml(makeReportData({
      coverageLimitations: [{ source: '<img src=x>', reason: '<script>alert(1)</script>' }],
    }), null)
    expect(html).not.toContain('<img src=x>')
    expect(html).not.toContain('<script>alert(1)</script>')
    expect(html).toContain('&lt;img')
    expect(html).toContain('&lt;script&gt;')
  })
})

describe('JavaScript section coverage (plan 09.2)', () => {
  const cov = (over: Partial<NonNullable<ReportData['jsRecon']['coverage']>> = {}) => ({
    recorded: true, complete: 3, partial: 0, noInput: 1, failed: 2, notScanned: 1,
    failedReasons: [{ reason: 'host unreachable', hosts: 2 }], partialReasons: [], ...over,
  })
  const withJs = (totalFindings: number, coverage?: ReturnType<typeof cov>) => {
    const base = makeReportData()
    return generateReportHtml(makeReportData({ jsRecon: { ...base.jsRecon, totalFindings, coverage } }), null)
  }

  test('zero findings on analyzed hosts renders the section, saying so', () => {
    const html = withJs(0, cov())
    expect(html).toContain('id="js-recon"')
    expect(html).toContain('href="#js-recon"')
    expect(html).toContain('JavaScript analysis: 3 hosts analyzed, no findings; 1 host served no JavaScript; '
      + '3 hosts not analyzed (2 host unreachable, 1 never looked at).')
    expect(html).not.toContain('<h3>Findings Detail</h3>')
  })

  test('a host only partly analyzed counts as analyzed and is named', () => {
    const html = withJs(0, cov({ partial: 1, failed: 0, notScanned: 0, noInput: 0,
      failedReasons: [], partialReasons: [{ reason: 'file cap', hosts: 1 }] }))
    expect(html).toContain('JavaScript analysis: 4 hosts analyzed, no findings; 1 only partly (file cap).')
  })

  test('with findings, the coverage line sits under the counts', () => {
    const html = withJs(2, cov({ failed: 0, notScanned: 0, noInput: 0, failedReasons: [] }))
    expect(html).toContain('JavaScript analysis: 3 hosts analyzed.')
  })

  test('no coverage recorded and no findings: no section, as before', () => {
    expect(withJs(0, cov({ recorded: false }))).not.toContain('id="js-recon"')
    expect(withJs(0)).not.toContain('id="js-recon"')
  })

  test('a reason is target-adjacent text and is escaped', () => {
    const html = withJs(0, cov({ failedReasons: [{ reason: '<script>x</script>', hosts: 2 }] }))
    expect(html).not.toContain('<script>x</script>')
    expect(html).toContain('&lt;script&gt;')
  })
})

describe('RoE provenance', () => {
  test('the report names the document and when it applied', () => {
    const data = makeReportData()
    ;(data.project as Record<string, unknown>).roeClientName = 'Northwind Example'
    data.roeProvenance = { documentName: 'roe-B.pdf', appliedAt: '2026-10-01T10:00:00.000Z', newestScanAt: '2026-10-02T10:00:00.000Z', appliedAfterNewestScan: false }
    const html = generateReportHtml(data, null)
    expect(html).toContain('roe-B.pdf')
    expect(html).not.toContain('after the newest scan in this report')
  })

  test('a RoE applied after the newest scan is flagged, because the scans ran under another one', () => {
    const data = makeReportData()
    data.roeProvenance = { documentName: 'roe-B.pdf', appliedAt: '2026-10-03T10:00:00.000Z', newestScanAt: '2026-10-02T10:00:00.000Z', appliedAfterNewestScan: true }
    expect(generateReportHtml(data, null)).toContain('after the newest scan in this report')
  })

  test('a document name is escaped', () => {
    const data = makeReportData()
    data.roeProvenance = { documentName: '<img src=x onerror=1>.pdf', appliedAt: null, newestScanAt: null, appliedAfterNewestScan: false }
    const html = generateReportHtml(data, null)
    expect(html).not.toContain('<img src=x')
  })
})

describe('Endpoints known only from an API specification', () => {
  function withSurface(endpointCategories: ReportData['attackSurface']['endpointCategories'],
                       parameterAnalysis: ReportData['attackSurface']['parameterAnalysis']) {
    const base = makeReportData()
    return makeReportData({ attackSurface: { ...base.attackSurface, endpointCategories, parameterAnalysis } })
  }

  test('observed and declared are reported side by side, never summed', () => {
    const html = generateReportHtml(withSurface(
      [{ category: 'api', count: 3, declared: 2 }, { category: 'auth', count: 1, declared: 0 }],
      [{ position: 'query', total: 4, injectable: 1, declared: 5 }],
    ), null)
    expect(html).toContain('4 endpoints observed, 2 declared in API specifications.')
    expect(html).toContain('<th>Category</th><th>Observed</th><th>Declared</th>')
    expect(html).toContain('<tr><td>api</td><td>3</td><td>2</td></tr>')
    expect(html).toContain('4 parameters observed, 5 declared in API specifications.')
    // The injectable rate is over observed parameters only.
    expect(html).toContain('of 4 parameters (25%) are injectable')
  })

  test('a project with no declaration shows no declared line', () => {
    const html = generateReportHtml(withSurface(
      [{ category: 'api', count: 3, declared: 0 }],
      [{ position: 'query', total: 4, injectable: 1, declared: 0 }],
    ), null)
    expect(html).not.toContain('declared in API specifications')
  })

  test('the Endpoints and Parameters cards show observed counts, declared ones beside them', () => {
    const base = makeReportData()
    const html = generateReportHtml(makeReportData({ graphOverview: { ...base.graphOverview,
      endpointCoverage: { baseUrls: 1, endpoints: 7, parameters: 4, declaredEndpoints: 9999, declaredParameters: 13 } } }), null)
    expect(html).toContain('<div class="metric-value-sm">7</div><div class="metric-label-sm">Endpoints (+9999 declared)</div>')
    expect(html).toContain('<div class="metric-value-sm">4</div><div class="metric-label-sm">Parameters (+13 declared)</div>')
  })
})

describe('keys that are public by design (plan 05.2)', () => {
  const publicKeys = { total: 4, byType: [{ secretType: 'GCP API Key', count: 3 }, { secretType: 'Sentry DSN', count: 1 }] }

  test('they are listed on their own line, apart from the severity counts', () => {
    const html = generateReportHtml(makeReportData({
      secrets: {
        total: 1, bySeverity: [{ severity: 'high', count: 1 }], bySource: [], byType: [],
        findings: [], publicClientKeys: publicKeys,
      },
    }), null)
    expect(html).toContain('1 secret(s) detected across web resources and JavaScript files.')
    expect(html).toContain('Expected-public client keys: 4 (GCP API Key: 3, Sentry DSN: 1)')
    expect(html).toContain('not counted above')
  })

  test('the section appears when only public client keys were found', () => {
    const html = generateReportHtml(makeReportData({
      secrets: { total: 0, bySeverity: [], bySource: [], byType: [], findings: [], publicClientKeys: publicKeys },
    }), null)
    expect(html).toContain('id="secrets"')
    expect(html).toContain('No secret was detected beyond keys that are public by design.')
    expect(html).toContain('Expected-public client keys: 4')
  })

  test('report data stored before the split renders as before', () => {
    const html = generateReportHtml(makeReportData({
      secrets: { total: 2, bySeverity: [], bySource: [], byType: [], findings: [] },
    }), null)
    expect(html).toContain('2 secret(s) detected')
    expect(html).not.toContain('Expected-public client keys')
  })

  test('the GitHub section names public client keys found in repositories', () => {
    const html = generateReportHtml(makeReportData({
      cveIntelligence: { cveChains: [], exploits: [],
        githubSecrets: { repos: 1, secrets: 0, publicClientKeys: 2, sensitiveFiles: 0 } },
    }), null)
    expect(html).toContain('id="github-secrets"')
    expect(html).toContain('<tr><td>Expected-public client keys (not counted)</td><td>2</td></tr>')
  })
})

describe('secret validation labels (plan 05.7)', () => {
  test('a JS secret shows what the validator learned, in words', () => {
    const row = { secretType: 'GitHub Token Classic', severity: 'high', source: 'js_recon', sourceUrl: null,
                  sample: 'ghp_ab...wxyz', confidence: 'high', keyType: 'auth' }
    const html = generateReportHtml(makeReportData({
      secrets: { total: 3, bySeverity: [], bySource: [], byType: [], findings: [
        { ...row, validationStatus: 'rejected' },
        { ...row, validationStatus: 'unknown' },
        { ...row, validationStatus: 'invalid' },
      ] },
    }), null)
    expect(html).toContain('<td>rejected</td>')
    expect(html).toContain('<td>could not check</td>')
    expect(html).toContain('<td>invalid</td>')
    expect(html).not.toContain('<td>unknown</td>')
  })

  test('a TruffleHog credential checked and dead reads "Not live" under either word', () => {
    const finding = { detectorName: 'AWS', verified: false, source: 'github', findingKind: 'secret',
                      redacted: 'AKIA...', asset: 'org/repo', location: 'a.py', commit: 'abc', line: 1,
                      link: null, repository: 'org/repo', file: 'a.py' }
    const html = generateReportHtml(makeReportData({
      trufflehog: { totalFindings: 2, verifiedFindings: 0, liveFindings: 0, repositories: 1, sources: [],
                    findings: [{ ...finding, validationStatus: 'rejected' },
                               { ...finding, validationStatus: 'unvalidated' }] },
    }), null)
    expect(html.match(/Not live/g)?.length).toBe(2)
  })
})

describe('a fix item\'s affected assets (CypherFix bug 2)', () => {
  test('host strings are listed as written, and an older object row by its name', () => {
    const html = generateReportHtml(makeReportData({
      remediations: [{
        id: 'r1', title: 'Upgrade example-lib', description: '', severity: 'high', status: 'pending',
        category: 'dependency',
        affectedAssets: ['a.example.test', { type: 'subdomain', name: 'old.example.test' }],
      }] as any,
    }), null)
    expect(html).toContain('<tr><td>Affected Assets</td><td>a.example.test<br>old.example.test</td></tr>')
    expect(html).not.toContain('&quot;a.example.test&quot;')
  })
})

describe('the RedAmon agent\'s own findings (agent vulnerabilities)', () => {
  const base = {
    severity: 'high', cvssScore: null, host: 'app.example.test', targetIp: null, targetPort: null,
    target: 'https://app.example.test', parentType: 'BaseURL', endpointPath: '/orders', paramName: null,
  }
  const agentFinding = (over: Record<string, unknown> = {}) => ({
    ...base, name: 'SQL injection in id', source: 'agent', category: 'sqli', findingSource: 'RedAmon agent',
    matchedAt: 'https://app.example.test/orders/42', agentProven: true, personConfirmed: false,
    agentParameter: 'id', agentHttpMethod: 'POST', cveIds: [], ...over,
  })
  const scannerFinding = {
    ...base, name: 'Missing HSTS', source: 'security_check', category: 'headers', findingSource: 'Security Check',
    matchedAt: null,
  }
  const withAgent = (findings: unknown[], over: Partial<ReportData> = {}) => makeReportData({
    vulnerabilities: { severityDistribution: [], findings: findings as ReportData['vulnerabilities']['findings'], cvssHistogram: [], cveSeverity: [], gvmRemediation: [] },
    ...over,
  })
  const section = (html: string, id: string) => {
    const start = html.indexOf(`id="${id}"`)
    const next = html.indexOf('<div class="page-break"></div>', start)
    return html.slice(start, next === -1 ? undefined : next)
  }

  test('a white-box finding adds the Root cause in code column; a black-box report has none', () => {
    const black = section(generateReportHtml(withAgent([agentFinding()]), null), 'vulnerability-details')
    expect(black).not.toContain('Root cause in code')
    const white = section(generateReportHtml(withAgent([
      agentFinding({ agentCodeLocations: ['app/db.py:21 (sink search)', 'app/routes.py:18', 'a.py:1', 'b.py:2'], agentEvidenceBasis: 'both' }),
      agentFinding({ name: 'IDOR', agentProven: false, agentEvidenceBasis: 'code' }),
      agentFinding({ name: 'XSS' }),
    ]), null), 'vulnerability-details')
    expect(white).toContain('<th>Root cause in code</th>')
    expect(white).toContain('<td>app/db.py:21 (sink search); app/routes.py:18; a.py:1; and 1 more</td>')
    expect(white).toContain('<td>Source code only, never tested live.</td>')
    expect(white.match(/<td>-<\/td>/g)?.length).toBeGreaterThanOrEqual(1)
  })

  test('a file name in the code column is escaped', () => {
    const html = generateReportHtml(withAgent([agentFinding({ agentCodeLocations: ['<script>x</script>.py:1'] })]), null)
    expect(html).not.toContain('<script>x</script>')
    expect(html).toContain('&lt;script&gt;x&lt;/script&gt;.py:1')
  })

  test('the agent subsection renders inside Section 5, and the TOC numbering is unchanged', () => {
    const html = generateReportHtml(withAgent([agentFinding(), scannerFinding]), null)
    const five = section(html, 'vulnerability-details')
    expect(five).toContain('5. Other Vulnerability Details')
    expect(five).toContain('A Candidate is the agent\'s claim alone: nothing has demonstrated it and no person has confirmed it')
    expect(five).not.toContain('verified before it is reported')
    expect(five).toContain('<h3 id="agent-verified">RedAmon agent (1)</h3>')
    // Its own group, never "DAST", and the scanners' groups still follow it.
    expect(five).toContain('<h3>Security Check (1)</h3>')
    expect(five).not.toContain('DAST')
    expect(html).toContain('5. Other Vulnerability Details</a>')
    expect(html).toContain('6. Attack Surface</a>')
    expect(html).toContain('7. CVE Intelligence</a>')
    expect(html).toContain('8. Recommendations</a>')
    expect(html).toContain('9. Appendix</a>')
    expect(html).not.toMatch(/<a href="#agent-verified">/)
  })

  test('the agent table has Status and Parameter columns, with each status in Appendix D\'s words', () => {
    const html = generateReportHtml(withAgent([
      agentFinding(),
      agentFinding({ name: 'IDOR on orders', agentProven: false, personConfirmed: true, agentParameter: null, agentHttpMethod: null }),
      agentFinding({ name: 'Reflected XSS in q', agentProven: false, personConfirmed: false, agentParameter: 'q', agentHttpMethod: null }),
    ]), null)
    const five = section(html, 'vulnerability-details')
    expect(five).toContain('<th>Name</th><th>Severity</th><th>Status</th><th>Target</th><th>Weakness</th><th>Parameter</th>')
    expect(five).toContain('>Demonstrated</span>')
    expect(five).toContain('>Confirmed by a person</span>')
    expect(five).toContain('>Candidate</span>')
    expect(five).toContain('<td>id (POST)</td>')
    expect(five).toContain('<td>q</td>')
    expect(five).toContain('<td>https://app.example.test/orders/42</td>')
  })

  test('no evidence text and no step content reach the agent table', () => {
    const finding = agentFinding({ evidence: 'EVIDENCE-MARKER uid=0(root)', description: 'DESC-MARKER' })
    const html = generateReportHtml(withAgent([finding]), null)
    expect(html).not.toContain('EVIDENCE-MARKER')
    expect(html).not.toContain('DESC-MARKER')
  })

  test('untrusted titles and parameters are escaped', () => {
    const html = generateReportHtml(withAgent([agentFinding({ name: '<img src=x onerror=alert(1)>', agentParameter: '"><script>' })]), null)
    expect(html).not.toContain('<img src=x onerror=alert(1)>')
    expect(html).not.toContain('"><script>')
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;')
  })

  test('the print rule keeps backgrounds on inline span badges, not only divs', () => {
    const html = generateReportHtml(makeReportData(), null)
    const print = html.slice(html.indexOf('@media print'), html.indexOf('@page'))
    expect(print).toMatch(/span\[style\*="background"\][^{]*\{[^}]*print-color-adjust: exact/)
    expect(print).toMatch(/div\[style\*="background"\]/)
  })

  test('Appendix B names the RedAmon agent; Appendix D defines the three statuses', () => {
    const appendix = section(generateReportHtml(makeReportData(), null), 'appendix')
    expect(appendix).toContain('<tr><td>RedAmon agent</td><td>Agent-led testing in chat sessions; records the weaknesses it demonstrated or confirmed</td></tr>')
    expect(appendix).toContain('D. Finding status')
    for (const word of ['Demonstrated', 'Confirmed by a person', 'Candidate']) expect(appendix).toContain(`>${word}</span>`)
    expect(appendix.indexOf('C. Severity Definitions')).toBeLessThan(appendix.indexOf('D. Finding status'))
  })

  test('a fix item for agent findings carries the Agent-verified badge; others do not', () => {
    const html = generateReportHtml(makeReportData({
      remediations: [
        { id: 'r1', title: 'Parameterise the orders query', description: '', severity: 'high', status: 'pending', category: 'injection', groupKey: 'agent:sqli:/orders/:id:id', affectedAssets: [] },
        { id: 'r2', title: 'Upgrade example-lib', description: '', severity: 'high', status: 'pending', category: 'dependency', groupKey: 'cve:CVE-2099-0001', affectedAssets: [] },
      ] as any,
    }), null)
    const four = section(html, 'findings')
    expect(four.match(/>Agent-verified<\/span>/g)).toHaveLength(1)
    const card = four.slice(four.indexOf('Parameterise the orders query') - 400, four.indexOf('Upgrade example-lib'))
    expect(card).toContain('Agent-verified')
  })

  test('a fix item listing five of its hosts says how many there are', () => {
    const hosts = ['a', 'b', 'c', 'd', 'e'].map(h => `${h}.example.test`)
    const html = generateReportHtml(makeReportData({
      remediations: [{ id: 'r1', title: 'Fix', description: '', severity: 'high', status: 'pending', category: 'x', affectedAssets: hosts, affectedAssetCount: 12 }] as any,
    }), null)
    expect(html).toContain(`${hosts.join('<br>')}<br><span class="muted">12 hosts, showing 5</span>`)
  })

  test('a fix item listing all its hosts adds no count', () => {
    const html = generateReportHtml(makeReportData({
      remediations: [{ id: 'r1', title: 'Fix', description: '', severity: 'high', status: 'pending', category: 'x', affectedAssets: ['a.example.test'], affectedAssetCount: 1 }] as any,
    }), null)
    expect(html).not.toContain('hosts, showing')
  })

  test('a CVE the agent demonstrated joins the exploited CVEs, with its source', () => {
    const html = generateReportHtml(withAgent([agentFinding({ cveIds: ['CVE-2099-0002'] })], {
      cveIntelligence: {
        cveChains: [], githubSecrets: { repos: 0, secrets: 0, sensitiveFiles: 0 },
        exploits: [{ name: 'GVM exploit', severity: 'critical', targetIp: '192.0.2.10', targetPort: 443, cvssScore: 9.8, cisaKev: false, evidence: null, cveIds: ['CVE-2099-0001'] }],
      },
    }), null)
    const seven = section(html, 'cve-intelligence')
    expect(seven).toContain('Confirmed Exploits (2)')
    expect(seven).toContain('<th>CVEs</th><th>Source</th>')
    expect(seven).toMatch(/CVE-2099-0001<\/td>\s*<td>GVM<\/td>/)
    expect(seven).toMatch(/CVE-2099-0002<\/td>\s*<td>RedAmon agent<\/td>/)
  })

  test('an undemonstrated agent finding is not an exploited CVE', () => {
    const html = generateReportHtml(withAgent([agentFinding({ agentProven: false, cveIds: ['CVE-2099-0003'] })]), null)
    expect(section(html, 'cve-intelligence')).not.toContain('CVE-2099-0003')
  })

  test('the chain section shows what is on the board, and says why top findings leave some out', () => {
    const success = (title: string, over: Record<string, unknown>) => ({
      title, targetIp: '192.0.2.10', targetPort: 443, module: null, evidence: null, attackType: 'sqli', cveIds: [], ...over,
    })
    const html = generateReportHtml(makeReportData({
      attackChains: {
        chains: [{ title: 'Chat one', status: 'completed', steps: 3, findings: 2, failures: 0, boardFindings: 1 }],
        exploitSuccesses: [
          success('Dumped the orders table', { boardFinding: 'SQL injection in id', onBoard: true, countedElsewhere: true }),
          success('Exploited the nuclei finding', { onBoard: true, confirms: true }),
          success('Sighting of a dismissed finding', { onBoard: true }),
          success('Nothing recorded it', { onBoard: false }),
        ],
        topFindings: [], totalChainFindings: 6, promotedChainFindings: 2, confirmingChainFindings: 1,
        dismissedChainFindings: 1, boardFindings: 1,
      },
    }), null)
    const chains = section(html, 'attack-chains')
    expect(chains).toContain('<th>Findings</th><th>Board findings</th><th>Failures</th>')
    expect(chains).toContain('<th>CVEs</th><th>On the board as</th>')
    const cell = (title: string) => {
      const row = chains.slice(chains.indexOf(title), chains.indexOf('</tr>', chains.indexOf(title)))
      return row.slice(row.lastIndexOf('<td>') + 4, row.lastIndexOf('</td>'))
    }
    expect(cell('Dumped the orders table')).toBe('SQL injection in id')
    expect(cell('Exploited the nuclei finding')).toBe('(confirms a scanner finding)')
    expect(cell('Sighting of a dismissed finding')).toBe('(dismissed or resolved)')
    expect(cell('Nothing recorded it')).toBe('-')
    expect(chains).toContain('4 findings from these chains are on the Priority Board and not repeated here: '
      + '2 recorded as 1 RedAmon agent vulnerability (see Section 5), 1 confirming a scanner finding, '
      + '1 evidencing an agent finding since dismissed or resolved on the board.')
  })

  test('the top-findings note leaves out the groups that are empty', () => {
    const html = generateReportHtml(makeReportData({
      attackChains: {
        chains: [{ title: 'Chat one', status: 'completed', steps: 1, findings: 1, failures: 0, boardFindings: 0 }],
        exploitSuccesses: [], topFindings: [], totalChainFindings: 1,
        promotedChainFindings: 0, confirmingChainFindings: 1, dismissedChainFindings: 0, boardFindings: 0,
      },
    }), null)
    expect(section(html, 'attack-chains')).toContain('1 finding from these chains is on the Priority Board and not repeated here: 1 confirming a scanner finding.')
  })

  test('the posture radar counts each demonstrated exploit once', () => {
    const html = generateReportHtml(withAgent([agentFinding()], {
      agentVulnerabilities: { total: 1, proven: 1, personConfirmed: 0, bySeverity: [{ severity: 'high', count: 1 }], top: [] },
      attackChains: {
        chains: [], topFindings: [], totalChainFindings: 2,
        exploitSuccesses: [
          { title: 'promoted', targetIp: null, targetPort: null, module: null, evidence: null, attackType: null, cveIds: [], boardFinding: 'x', onBoard: true, countedElsewhere: true },
          { title: 'confirms nuclei', targetIp: null, targetPort: null, module: null, evidence: null, attackType: null, cveIds: [], onBoard: true, confirms: true },
          { title: 'off the board', targetIp: null, targetPort: null, module: null, evidence: null, attackType: null, cveIds: [], onBoard: false },
        ],
      },
    }), null)
    // The promoted success is the agent finding; the nuclei-confirming one and the unrecorded one count themselves.
    expect(html).toContain('0 GVM, 1 agent, 2 chain, 0 KEV')
  })

  test('a report without agent findings has no agent subsection', () => {
    const html = generateReportHtml(withAgent([scannerFinding]), null)
    expect(html).not.toContain('id="agent-verified"')
  })
})

describe('the sections of Core plugins', () => {
  test('with none the report is the same, byte for byte', () => {
    const data = makeReportData()
    expect(generateReportHtml(data, null, [])).toBe(generateReportHtml(data, null))
  })

  test('are in the contents and before the recommendations, with the title escaped', () => {
    const html = generateReportHtml(makeReportData(), null, [{ id: 'demo:first', title: 'Demo <first>', html: '<p>found</p>' }])
    expect(html).toMatch(/<a href="#demo:first">\d+\. Demo &lt;first&gt;<\/a>/)
    expect(html).toContain('<h2 class="section-title">Demo &lt;first&gt;</h2>')
    expect(html.indexOf('id="demo:first"')).toBeLessThan(html.indexOf('id="recommendations"'))
    expect(html.indexOf('<p>found</p>')).toBeGreaterThan(html.indexOf('id="demo:first"'))
  })
})
