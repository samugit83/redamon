'use client'

import Link from 'next/link'
import { Cloud, LockKeyhole, Network, Server, Share2 } from 'lucide-react'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { InsightsSummary, SurfaceAnswer } from '@/lib/insights/types'
import { Card, Legend, SegBar, fmt } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { ChartCard, HBars, HStack, type Series } from '../charts/ChartKit'
import { AssetPath } from '../overview/AssetPath'
import { COVERAGE_LABEL, COVERAGE_PARTS, ReconGapsList } from '../overview/CoverageCard'

const PORT_CLASS = { web: 'Web', admin: 'Remote admin', database: 'Database', other: 'Other' } as const

export function SurfaceTab({ projectId, s, surface, state, c }: {
  projectId: string; s: InsightsSummary; surface: SurfaceAnswer | undefined; state: 'ok' | 'loading' | 'error'; c: ChartColors
}) {
  if (!surface) {
    return <Card>{state === 'loading' ? <div className={cx('loading')}>Reading the attack surface…</div> : <div className={cx('err')}>The attack surface could not be read.</div>}</Card>
  }
  const own = surface.ipOwnership
  const ownParts = [
    { label: 'Dedicated', value: own.dedicated, color: c['chart-cat-1'] },
    { label: 'Shared edge', value: own.shared_edge, color: c['chart-cat-2'] },
    { label: 'Unknown (or not attributed)', value: own.unknown, color: c['chart-cat-3'] },
  ]
  const portCls: Record<keyof typeof PORT_CLASS, string> = { web: c['chart-cat-1'], admin: c['chart-cat-2'], database: c['chart-cat-3'], other: c['chart-cat-4'] }
  const covKeys: Series[] = COVERAGE_PARTS.map(p => ({ key: p.key, label: p.label[0].toUpperCase() + p.label.slice(1), color: c[p.token] }))
  const covRows = (['nuclei', 'js_recon'] as const).flatMap(m => {
    const x = s.coverage?.[m]
    return x && x.recorded ? [{ name: COVERAGE_LABEL[m], ...x }] : []
  })
  const params = surface.parameterCategories.filter(p => p.category !== 'other')
    .map(p => ({ ...p, label: p.category.replace('_params', '').replace(/_/g, ' ') }))
  const hasStatus = surface.subdomainStatus.length > 0
  const cert = surface.certificates
  const graphHref = `/graph?project=${encodeURIComponent(projectId)}`
  return (
    <div className={cx('col')}>
      <Card icon={Network} title="Asset path" flush
        sub={surface.ipMode ? 'IP mode: the listed addresses are the targets; hostnames seen on them are recorded, not scanned.' : 'Domain → Subdomain → IP → Port → Service → BaseURL → Endpoint → Parameter, as the graph holds it.'}
        actions={<Link className={cx('btn')} href={graphHref}><Share2 size={13} />Open Graph Map</Link>}>
        <AssetPath s={surface} />
      </Card>

      <section className={cx('chart-group')} aria-label="Hosts and addresses">
        <div className={cx('chart-group-h')}><h3>Hosts and addresses</h3><p>What the discovered hosts answer, and whose server answers for them</p></div>
        <div className={cx('chart-grid')}>
          {hasStatus && (
            <ChartCard span={6} source="Recon" q="What do discovered hosts answer?" id="chart-subdomain-status"
              sub="Subdomain.status: the last HTTP answer, “no_http”, “resolved” (DNS only, not probed) or unverified (only a passive source named it). Not the report's “resolved”, which means a current DNS answer."
              table={{ cols: ['Status', 'Subdomains'], rows: surface.subdomainStatus.map(x => [x.label, x.count]) }}
              foot={`${fmt(surface.counts.subdomainsResolved)} of ${fmt(surface.counts.subdomains)} have a current DNS answer · unverified names were never resolved by the scan`}>
              <HBars c={c} data={surface.subdomainStatus} cat="label" val="count" color={c['chart-cat-1']} catWidth={168} name="Subdomains" />
            </ChartCard>
          )}
          <Card className={cx(hasStatus ? 'span-6' : 'span-12')} icon={Cloud} title="Edge & origins" flush
            sub="IP.ownership from IP attribution: a CDN edge serving many tenants is not the target's server.">
            <div style={{ padding: '14px 16px 6px' }}><SegBar parts={ownParts} tall /><div style={{ marginTop: 8 }}><Legend items={ownParts} /></div></div>
            {own.cdn.map(x => <div className={cx('kv')} key={x.name}><span className={cx('k')}>CDN · {x.name}</span><span className={cx('v')}>{fmt(x.count)}</span></div>)}
            {surface.ipMode && surface.ipHostnames && <>
              <div className={cx('kv')}><span className={cx('k')}>Hostnames scanned (the current policy admits)</span><span className={cx('v')}>{fmt(surface.ipHostnames.scanned)}</span></div>
              <div className={cx('kv')}><span className={cx('k')}>Hostnames recorded, not scanned</span><span className={cx('v')}>{fmt(surface.ipHostnames.recorded)}</span></div>
              {surface.ipHostnames.reasons.map(x => (
                <div className={cx('kv')} key={x.reason}><span className={cx('k', 'mono')} style={{ paddingLeft: 12, fontSize: 11 }}>{x.reason}</span><span className={cx('v')} style={{ fontWeight: 400 }}>{fmt(x.count)}</span></div>
              ))}
            </>}
            {!surface.ipMode && <div className={cx('kv')}><span className={cx('k')}>Origins found behind the CDN (HAS_ORIGIN)</span><span className={cx('v')}>{fmt(surface.origins.originsFound)}</span></div>}
            {!surface.ipMode && <div className={cx('kv')}><span className={cx('k')}>WAF bypass findings</span><span className={cx('v')}>{fmt(surface.origins.wafBypass)}</span></div>}
          </Card>
        </div>
      </section>

      <section className={cx('chart-group')} aria-label="Ports and services">
        <div className={cx('chart-group-h')}><h3>Ports and services</h3><p>What listens, on how many hosts, and with which known CVEs</p></div>
        <div className={cx('chart-grid')}>
          <ChartCard span={5} source="Recon" q="Which ports are open on the most hosts?" id="chart-ports"
            sub="Port nodes with state open, coloured by service class. Passive-only ports are a provider's report the scan did not confirm."
            legend={(Object.keys(PORT_CLASS) as (keyof typeof PORT_CLASS)[]).map(k => ({ label: PORT_CLASS[k], color: portCls[k] }))}
            table={{ cols: ['Port', 'Service', 'Class', 'Hosts', 'Passive only'], rows: surface.ports.map(p => [p.number, p.service, PORT_CLASS[p.cls], p.hosts, p.passiveOnly]) }}>
            {surface.ports.length ? <HBars c={c} data={surface.ports.map(p => ({ ...p, label: `${p.number} · ${p.service}` }))} cat="label" val="hosts"
              colorOf={p => portCls[p.cls as keyof typeof PORT_CLASS]} catWidth={120} name="Hosts" />
              : <div className={cx('empty')}>No open port recorded.</div>}
          </ChartCard>
          <Card className={cx('span-7')} icon={Server} title="Exposed services" sub="Port → Service → Technology, with the CVEs known for the detected version." flush>
            {surface.services.length ? (
              <div className={cx('tbl-wrap')}>
                <table className={cx('tbl')}>
                  <thead><tr><th scope="col">Service · product</th><th scope="col" className={cx('r')}>Port</th><th scope="col" className={cx('r')}>Hosts</th><th scope="col" className={cx('r')}>CVEs</th><th scope="col" className={cx('r')}>KEV</th></tr></thead>
                  <tbody>
                    {surface.services.map(x => (
                      <tr key={`${x.product}|${x.port}|${x.version ?? ''}`}>
                        <td><div className={cx('t1')} style={{ fontSize: 12 }}>{x.product}</div><div className={cx('t2')}>{x.service}{x.version ? ` · ${x.version}` : ' · version unknown'}</div></td>
                        <td className={cx('r', 'num', 'mono')}>{x.port}</td><td className={cx('r', 'num')}>{fmt(x.hosts)}</td>
                        <td className={cx('r', 'num')}>{x.cves || <span className={cx('faint')}>0</span>}</td>
                        <td className={cx('r', 'num')}>{x.kev ? <span className={cx('signal', 'kev')}>{x.kev}</span> : <span className={cx('faint')}>0</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <div className={cx('empty')}>No service recorded.</div>}
          </Card>
        </div>
      </section>

      <section className={cx('chart-group')} aria-label="Web surface">
        <div className={cx('chart-group-h')}><h3>Web surface</h3><p>Where the web surface can be entered, and what can be tested on it</p></div>
        <div className={cx('chart-grid')}>
          <ChartCard span={7} source="Recon" q="Where can the web surface be entered?" id="chart-entry-points"
            sub="Endpoint.category under a BaseURL: observed by a crawler or probe, against declared only by an API specification and never observed."
            legend={[{ label: 'Observed', color: c['chart-cat-1'] }, { label: 'Declared only', color: c['chart-cat-2'] }]}
            table={{ cols: ['Category', 'Observed', 'Declared only', 'Quarantined', 'Anonymous 2xx'], rows: surface.endpointCategories.map(e => [e.category, e.observed, e.declaredOnly, e.quarantined, e.anon2xx]) }}
            foot="Anonymous 2xx (Table view): the route exposure scan's anonymous GET answered with content · a quarantined endpoint is counted, never linked">
            {surface.endpointCategories.length ? <HStack c={c} data={surface.endpointCategories} cat="category" catWidth={110} barSize={13}
              series={[{ key: 'observed', label: 'Observed', color: c['chart-cat-1'] }, { key: 'declaredOnly', label: 'Declared only', color: c['chart-cat-2'] }]} />
              : <div className={cx('empty')}>No endpoint recorded under a base URL.</div>}
          </ChartCard>
          <ChartCard span={5} source="Recon" q="Which parameters can be tested?" id="chart-parameters"
            sub="Parameter.category. Redirect and URL-typed parameters are open-redirect and SSRF candidates."
            table={{ cols: ['Category', 'Parameters'], rows: params.map(p => [p.label, p.count]) }}
            foot={`GraphQL: ${fmt(surface.graphql.endpoints)} endpoints · introspection on ${fmt(surface.graphql.introspection)} · IDE exposed on ${fmt(surface.graphql.ideExposed)}`}>
            {params.length ? <HBars c={c} data={params} cat="label" val="count" color={c['chart-cat-1']} catWidth={120} name="Parameters" />
              : <div className={cx('empty')}>No categorised parameter recorded.</div>}
          </ChartCard>
        </div>
      </section>

      <section className={cx('chart-group')} aria-label="Certificates and coverage">
        <div className={cx('chart-group-h')}><h3>Certificates and coverage</h3><p>Certificate health, and whether a missing finding can be trusted</p></div>
        <div className={cx('chart-grid')}>
          <Card className={cx('span-4')} icon={LockKeyhole} title="TLS certificates" flush
            sub="Certificates on a BaseURL or IP, as the report counts them: expiry from not_after, then the tlsx flags. A certificate can carry several flags.">
            {([['Expiring within 30 days', cert.expiringSoon, 'warn'], ['Expired', cert.expired, 'danger'], ['Self-signed', cert.selfSigned, 'amber'], ['Name mismatch', cert.mismatched, 'amber']] as const).map(([k, v, cls]) => (
              <div className={cx('kv')} key={k}><span className={cx('k')}>{k}</span><span className={cx('v')}>{v ? <span className={cx('chip', cls, 'sm')}>{fmt(v)}</span> : 0}</span></div>
            ))}
            <div className={cx('kv')}><span className={cx('k')}>Total</span><span className={cx('v')}>{fmt(cert.total)}</span></div>
          </Card>
          <ChartCard span={8} source="Recon" q="Can a missing finding be read as clean?" id="chart-coverage"
            sub="Base URLs by what Nuclei and JS analysis did in their last run. Not scanned and failed hosts prove nothing."
            legend={covKeys} table={{ cols: ['Module', ...covKeys.map(k => k.label)], rows: covRows.map(r => [r.name, ...COVERAGE_PARTS.map(p => r[p.key])]) }}
            foot="BaseURL nuclei_* / js_recon_* coverage stamps">
            {s.coverage === null ? <div className={cx('err')}>Coverage could not be read.</div>
              : covRows.length ? <HStack c={c} data={covRows} cat="name" catWidth={84} barSize={22} height={110} series={covKeys} />
                : <div className={cx('empty')}>Coverage not recorded for this project: its hosts were scanned before the stamps existed, or never by these modules.</div>}
            <ReconGapsList gaps={s.reconGaps} />
          </ChartCard>
        </div>
      </section>
    </div>
  )
}
