/**
 * GET /api/insights/surface (plan §5.4): the attack surface as counts and short
 * lists (each list at most 12). The asset counts come from the builders the
 * report counts with (queries.ts), so the two never disagree.
 *
 * `Subdomain.status` "resolved" means DNS only, never probed; the report's
 * "resolved" means a current RESOLVES_TO. The two are shown apart.
 */
import { int } from 'neo4j-driver'
import prisma from '@/lib/prisma'
import { DECLARED_ONLY } from '@/lib/declaredOnly'
import { currentDns } from '@/lib/graph/forwardDns'
import { admittedByCurrentPolicy } from '@/lib/ipHostnamePreview'
import {
  certificateCountsCypher, endpointCountsCypher, ipCountsCypher, readCertificateCounts, readEndpointCounts,
  observedTechnologiesCypher, readIpCounts, readSubdomainCounts, subdomainCountsCypher, tenant, toNum, TECH_RELS, type TenantKeys,
} from './queries'
import { block } from './summary'
import type { SurfaceAnswer } from './types'

export const LIST_CAP = 12

type Rec = { get: (key: string) => unknown }
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Session = any

export function subdomainStatusCypher(): string {
  return `MATCH (s:Subdomain) WHERE ${tenant('s')}
     WITH CASE WHEN s.status IS NULL THEN 'unknown' ELSE toString(s.status) END AS st
     RETURN CASE
       WHEN st IN ['unknown', 'unverified', 'resolved', 'no_http'] THEN st
       WHEN st STARTS WITH '2' THEN '2xx' WHEN st STARTS WITH '3' THEN '3xx'
       WHEN st IN ['401', '403'] THEN '401/403' WHEN st = '404' THEN '404'
       WHEN st STARTS WITH '5' THEN '5xx' WHEN st =~ '[0-9]+' THEN 'other http' ELSE 'other' END AS bucket,
       count(*) AS n`
}

export function domainCypher(): string {
  return `MATCH (d:Domain) WHERE ${tenant('d')}
     RETURN count(CASE WHEN NOT coalesce(d.is_mock, false) THEN 1 END) AS domains,
            head([x IN collect(CASE WHEN NOT coalesce(d.is_mock, false) THEN {name: d.name, wildcard: coalesce(d.is_wildcard_zone, false)} END) WHERE x IS NOT NULL]) AS first`
}

export function ipOwnershipCypher(): string {
  return `MATCH (ip:IP) WHERE ${tenant('ip')}
     RETURN coalesce(ip.ownership, 'unknown') AS ownership,
            CASE WHEN coalesce(ip.is_cdn, false) THEN coalesce(ip.cdn_name, 'unnamed CDN') END AS cdn, count(*) AS n`
}

/** Open ports by how many addresses answer on them, with the service the scan named. */
export function portsCypher(): string {
  return `MATCH (ip:IP)-[:HAS_PORT]->(p:Port) WHERE ${tenant('ip')} AND coalesce(p.state, 'open') = 'open'
     OPTIONAL MATCH (p)-[:RUNS_SERVICE]->(svc:Service)
     WITH p, ip, head(collect(svc.name)) AS service
     RETURN p.number AS number, head(collect(service)) AS service,
            count(DISTINCT ip) AS hosts, count(DISTINCT CASE WHEN coalesce(p.passive_only, false) THEN ip END) AS passiveOnly
     ORDER BY hosts DESC, number
     LIMIT $listCap`
}

export function portTotalsCypher(): string {
  return `MATCH (ip:IP)-[:HAS_PORT]->(p:Port) WHERE ${tenant('ip')} AND coalesce(p.state, 'open') = 'open'
     RETURN count(DISTINCT p) AS ports, count(DISTINCT CASE WHEN coalesce(p.passive_only, false) THEN p END) AS passiveOnly`
}

/** Port → Service, with the CVE and KEV counts of the technologies seen on that port or service. */
export function servicesCypher(): string {
  return `MATCH (ip:IP)-[:HAS_PORT]->(p:Port)-[:RUNS_SERVICE]->(svc:Service) WHERE ${tenant('ip')}
     WITH ip, p, svc, [(p)-[:${TECH_RELS}]->(t:Technology) | t] + [(svc)-[:${TECH_RELS}]->(t2:Technology) | t2] AS techs
     UNWIND CASE WHEN size(techs) = 0 THEN [null] ELSE techs END AS t
     OPTIONAL MATCH (t)-[:HAS_KNOWN_CVE]->(c:CVE)
     WITH coalesce(svc.name, '') AS service, coalesce(svc.product, p.product, '') AS product,
          coalesce(svc.version, p.version) AS version, p.number AS port, ip, c
     RETURN service, product, version, port, count(DISTINCT ip) AS hosts,
            count(DISTINCT c) AS cveCount, count(DISTINCT CASE WHEN c.kev = true THEN c END) AS kev
     ORDER BY kev DESC, cveCount DESC, hosts DESC, port
     LIMIT $listCap`
}

export function serviceTotalCypher(): string {
  return `MATCH (ip:IP)-[:HAS_PORT]->(:Port)-[:RUNS_SERVICE]->(svc:Service) WHERE ${tenant('ip')}
     RETURN count(DISTINCT svc) AS services`
}

/** Endpoints the way the report counts them: under a BaseURL, declared-only apart. */
export function endpointCategoriesCypher(): string {
  return `MATCH (b:BaseURL)-[:HAS_ENDPOINT]->(e:Endpoint) WHERE ${tenant('b')}
     WITH DISTINCT e, ${DECLARED_ONLY('e')} AS declared
     RETURN coalesce(e.category, 'other') AS category,
            count(CASE WHEN NOT declared THEN 1 END) AS observed,
            count(CASE WHEN declared THEN 1 END) AS declaredOnly,
            count(CASE WHEN coalesce(e.quarantined, false) THEN 1 END) AS quarantined,
            count(CASE WHEN e.anon_status >= 200 AND e.anon_status < 300 THEN 1 END) AS anon2xx,
            count(CASE WHEN coalesce(e.is_graphql, false) THEN 1 END) AS graphql,
            count(CASE WHEN coalesce(e.graphql_introspection_enabled, false) THEN 1 END) AS introspection,
            count(CASE WHEN coalesce(e.graphql_graphiql_exposed, false) THEN 1 END) AS ide`
}

export function parameterCategoriesCypher(): string {
  return `MATCH (b:BaseURL)-[:HAS_ENDPOINT]->(e:Endpoint)-[:HAS_PARAMETER]->(p:Parameter) WHERE ${tenant('b')}
     WITH DISTINCT p
     RETURN coalesce(p.category, 'other') AS category, count(p) AS n`
}



export function originsCypher(): string {
  return `MATCH (s:Subdomain)-[:HAS_ORIGIN]->(ip:IP) WHERE ${tenant('s')}
     WITH count(DISTINCT ip) AS originsFound
     OPTIONAL MATCH (v:Vulnerability) WHERE ${tenant('v')} AND v.type = 'waf_bypass'
       AND NONE(l IN labels(v) WHERE l = 'Muted') AND v.stale_since IS NULL
     RETURN originsFound, count(v) AS wafBypass`
}

/** IP mode: the names the hostname selection scanned (the current policy filters them in TypeScript). */
export function ipScannedHostnamesCypher(): string {
  return `MATCH (s:Subdomain {source: 'ip_hostname_selection'})-[r:RESOLVES_TO]->(ip:IP)
     WHERE ${tenant('s')} AND ${tenant('ip')} AND s.ip_hostname_reason = 'scanned'
       AND (${currentDns('r')} OR r.source = 'ip_hostname_selection')
     RETURN collect(DISTINCT s.name) AS names`
}

/** IP mode: names only recorded on a target IP, by why they were not scanned. */
export function ipRecordedHostnamesCypher(): string {
  return `MATCH (ed:ExternalDomain)-[:SEEN_ON]->(ip:IP) WHERE ${tenant('ed')} AND ${tenant('ip')}
     RETURN coalesce(ed.ip_hostname_reason, 'not evaluated') AS reason, count(DISTINCT ed) AS n`
}

const STATUS_LABEL: Record<string, string> = {
  '2xx': 'Live · 2xx', '3xx': 'Live · 3xx', '401/403': 'Live · 401/403', '404': 'Live · 404', '5xx': 'Live · 5xx',
  'other http': 'Live · other code', no_http: 'Resolved · no HTTP', resolved: 'Resolved · not probed',
  unverified: 'Unverified (passive only)', unknown: 'No status recorded', other: 'Other status',
}
const STATUS_ORDER = ['2xx', '3xx', '401/403', '404', '5xx', 'other http', 'no_http', 'resolved', 'unverified', 'unknown', 'other']

const WEB = new Set(['http', 'https', 'http-alt', 'https-alt', 'http-proxy', 'ssl/http', 'ssl/https'])
const ADMIN = new Set(['ssh', 'rdp', 'ms-wbt-server', 'telnet', 'vnc', 'winrm', 'snmp'])
const DATABASE = new Set(['mysql', 'postgresql', 'redis', 'mongodb', 'ms-sql-s', 'oracle', 'memcached', 'elasticsearch', 'cassandra'])
const WEB_PORTS = new Set([80, 443, 8080, 8443, 8000, 8008, 8888, 3000])

export function portClass(service: string | null, port: number): 'web' | 'admin' | 'database' | 'other' {
  const s = (service ?? '').toLowerCase()
  if (WEB.has(s) || s.startsWith('http') || (!s && WEB_PORTS.has(port))) return 'web'
  if (ADMIN.has(s) || [22, 3389, 23, 5900, 5985, 5986].includes(port)) return 'admin'
  if (DATABASE.has(s) || [3306, 5432, 6379, 27017, 1433, 1521, 11211, 9200].includes(port)) return 'database'
  return 'other'
}

async function one(session: Session, cypher: string, keys: TenantKeys, extra: Record<string, unknown> = {}): Promise<Rec | undefined> {
  return (await session.run(cypher, { ...keys, ...extra })).records[0]
}

/** Every block; `null` is never returned here, a failed read throws and the route answers internalError. */
export async function readSurface(keys: TenantKeys): Promise<SurfaceAnswer> {
  const project = await prisma.project.findUnique({
    where: { id: keys.pid },
    select: { ipMode: true, ipHostnameMode: true, ipHostnameInclude: true, ipHostnameExclude: true },
  })
  const ipMode = project?.ipMode === true
  const results = await Promise.all([
    block('subdomains', s => one(s, subdomainCountsCypher(), keys).then(readSubdomainCounts)),
    block('ips', s => one(s, ipCountsCypher(), keys).then(readIpCounts)),
    block('endpoints', s => one(s, endpointCountsCypher(), keys).then(readEndpointCounts)),
    block('certificates', s => one(s, certificateCountsCypher(), keys).then(readCertificateCounts)),
    block('subdomain status', async s => (await s.run(subdomainStatusCypher(), { ...keys })).records as Rec[]),
    block('domain', s => one(s, domainCypher(), keys)),
    block('ip ownership', async s => (await s.run(ipOwnershipCypher(), { ...keys })).records as Rec[]),
    block('ports', async s => (await s.run(portsCypher(), { ...keys, listCap: int(LIST_CAP) })).records as Rec[]),
    block('port totals', s => one(s, portTotalsCypher(), keys)),
    block('services', async s => (await s.run(servicesCypher(), { ...keys, listCap: int(LIST_CAP) })).records as Rec[]),
    block('service total', s => one(s, serviceTotalCypher(), keys)),
    block('endpoint categories', async s => (await s.run(endpointCategoriesCypher(), { ...keys })).records as Rec[]),
    block('parameter categories', async s => (await s.run(parameterCategoriesCypher(), { ...keys })).records as Rec[]),
    block('technologies', async s => (await s.run(observedTechnologiesCypher(), { ...keys })).records as Rec[]),
    block('origins', s => one(s, originsCypher(), keys)),
    ipMode ? block('ip hostnames scanned', s => one(s, ipScannedHostnamesCypher(), keys)) : Promise.resolve(null),
    ipMode ? block('ip hostnames recorded', async s => (await s.run(ipRecordedHostnamesCypher(), { ...keys })).records as Rec[]) : Promise.resolve(null),
  ])
  const [sub, ips, eps, certs, status, dom, own, ports, portTotals, services, svcTotal, epCats, paramCats, techs, origins, scanned, recorded] = results
  // An unread block would read as "none" in a list or a zero in the asset path: the whole answer fails instead.
  const required = ipMode ? results : results.slice(0, 15)
  if (required.some(r => r === null)) throw new Error('a surface block could not be read')
  if (!sub || !ips || !eps || !certs) throw new Error('the asset counts could not be read')

  const ownership = { dedicated: 0, shared_edge: 0, unknown: 0, cdn: [] as { name: string; count: number }[] }
  const cdn = new Map<string, number>()
  for (const r of own ?? []) {
    const o = String(r.get('ownership') ?? 'unknown')
    const n = toNum(r.get('n'))
    if (o === 'dedicated' || o === 'shared_edge') ownership[o] += n
    else ownership.unknown += n
    const name = r.get('cdn')
    if (typeof name === 'string') cdn.set(name, (cdn.get(name) ?? 0) + n)
  }
  ownership.cdn = [...cdn.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count).slice(0, LIST_CAP)

  const categories = (epCats ?? []).map(r => ({
    category: String(r.get('category') ?? 'other'), observed: toNum(r.get('observed')), declaredOnly: toNum(r.get('declaredOnly')),
    quarantined: toNum(r.get('quarantined')), anon2xx: toNum(r.get('anon2xx')),
    graphql: toNum(r.get('graphql')), introspection: toNum(r.get('introspection')), ide: toNum(r.get('ide')),
  })).sort((a, b) => (b.observed + b.declaredOnly) - (a.observed + a.declaredOnly))

  let ipHostnames: SurfaceAnswer['ipHostnames'] = null
  if (ipMode) {
    const names = ((scanned?.get('names') as unknown[]) ?? []).filter((n): n is string => typeof n === 'string')
    const admitted = admittedByCurrentPolicy(names, { ...project, ipMode: true })
    const reasons = (recorded ?? []).map(r => ({ reason: String(r.get('reason') ?? 'not evaluated'), count: toNum(r.get('n')) }))
      .sort((a, b) => b.count - a.count).slice(0, LIST_CAP)
    ipHostnames = { scanned: new Set(admitted).size, recorded: reasons.reduce((n, r) => n + r.count, 0), reasons }
  }
  const first = dom?.get('first') as { name?: unknown; wildcard?: unknown } | null | undefined

  return {
    ipMode,
    counts: {
      domains: toNum(dom?.get('domains')),
      subdomains: sub.total,
      subdomainsResolved: sub.resolved,
      ips: ips.totalIps,
      ports: toNum(portTotals?.get('ports')),
      portsPassiveOnly: toNum(portTotals?.get('passiveOnly')),
      services: toNum(svcTotal?.get('services')),
      baseUrls: eps.baseUrls,
      endpoints: eps.endpoints,
      endpointsDeclaredOnly: eps.declaredEndpoints,
      endpointsQuarantined: categories.reduce((n, c) => n + c.quarantined, 0),
      parameters: eps.parameters,
      parametersDeclaredOnly: eps.declaredParameters,
      // The report's technology list (observedTechnologiesCypher): the same rows, so the same count.
      technologies: (techs ?? []).length,
      techWithCves: (techs ?? []).filter(r => toNum(r.get('cveCount')) > 0).length,
      certificates: certs.total,
    },
    domain: first && typeof first.name === 'string' ? { name: first.name, isWildcardZone: first.wildcard === true } : null,
    subdomainStatus: (status ?? []).map(r => ({ status: String(r.get('bucket') ?? 'other'), count: toNum(r.get('n')) }))
      .filter(x => x.count > 0)
      .sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status))
      .map(x => ({ ...x, label: STATUS_LABEL[x.status] ?? x.status })),
    ipOwnership: ownership,
    ports: (ports ?? []).map(r => {
      const number = toNum(r.get('number'))
      const service = typeof r.get('service') === 'string' ? (r.get('service') as string) : ''
      return { number, service: service || 'unknown', hosts: toNum(r.get('hosts')), cls: portClass(service, number), passiveOnly: toNum(r.get('passiveOnly')) }
    }),
    services: (services ?? []).map(r => ({
      service: String(r.get('service') ?? ''), product: String(r.get('product') || r.get('service') || 'unknown'),
      version: typeof r.get('version') === 'string' && r.get('version') ? (r.get('version') as string) : null,
      port: toNum(r.get('port')), hosts: toNum(r.get('hosts')), cves: toNum(r.get('cveCount')), kev: toNum(r.get('kev')),
    })),
    endpointCategories: categories.slice(0, LIST_CAP).map(({ category, observed, declaredOnly, quarantined, anon2xx }) =>
      ({ category, observed, declaredOnly, quarantined, anon2xx })),
    parameterCategories: (paramCats ?? []).map(r => ({ category: String(r.get('category') ?? 'other'), count: toNum(r.get('n')) }))
      .sort((a, b) => b.count - a.count).slice(0, LIST_CAP),
    certificates: certs,
    origins: { originsFound: toNum(origins?.get('originsFound')), wafBypass: toNum(origins?.get('wafBypass')) },
    graphql: {
      endpoints: categories.reduce((n, c) => n + c.graphql, 0),
      introspection: categories.reduce((n, c) => n + c.introspection, 0),
      ideExposed: categories.reduce((n, c) => n + c.ide, 0),
    },
    ipHostnames,
  }
}
