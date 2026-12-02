'use client'

import { useEffect, useState } from 'react'
import { ArrowUpRight, Bug, ChevronLeft, ChevronRight, Search, ShieldCheck } from 'lucide-react'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { CvesAnswer } from '@/lib/insights/types'
import { AGENT_SOURCE, GRADES, sourceLabel, type Grade } from '@/lib/insights/vocab'
import { Card, Segmented, activate, fmt } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { useCves } from '../../hooks/useInsights'
import { ChartCard, Dots, HBars, HStack, type Series } from '../charts/ChartKit'

const EVIDENCE: Record<Grade, { cls: string; text: string }> = {
  proven: { cls: 'reportable', text: 'Proven on the target' },
  scanner: { cls: 'candidate', text: 'Scanner hit' },
  association: { cls: '', text: 'Association only' },
}
/** `scanner` means a counted finding cites the CVE, and that finding may be the agent's own. */
const GRADE_TITLE: Record<Grade, string> = {
  proven: 'Exploited on this target: a GVM active check or a proof-grade agent finding',
  scanner: 'Cited by a finding (a scanner or the RedAmon agent)',
  association: 'Known for a technology seen on the target; no finding cites it',
}
const FILTERS = [
  { value: 'all', label: 'All' }, { value: 'kev', label: 'KEV' }, { value: 'epss', label: 'EPSS ≥ 0.1' },
  { value: 'hit', label: 'Scanner hit' }, { value: 'proven', label: 'Proven' }, { value: 'assoc', label: 'Association only' },
] as const
type Filter = (typeof FILTERS)[number]['value']
const GRADE_FILTER: Record<Grade, Filter> = { association: 'assoc', scanner: 'hit', proven: 'proven' }
const PAGE = 50
// Each search re-reads every CVE of the project on the server (5 Neo4j queries, then an
// in-memory filter), so the box asks once per pause in typing.
const SEARCH_DEBOUNCE_MS = 300

export function CvesTab({ projectId, c, onOpenFinding }: { projectId: string; c: ChartColors; onOpenFinding: (id: string) => void }) {
  const [filter, setFilter] = useState<Filter>('all')
  const [q, setQ] = useState('')
  const [typed, setTyped] = useState('')
  const [cursor, setCursor] = useState(0)
  useEffect(() => {
    if (typed === q) return
    const t = setTimeout(() => { setQ(typed); setCursor(0) }, SEARCH_DEBOUNCE_MS)
    return () => clearTimeout(t)
  }, [typed, q])
  const query = useCves(projectId, filter, q, cursor)
  // The charts read every CVE; they come with any page, so the first answer keeps them while the table pages.
  const v: CvesAnswer | undefined = query.data
  if (!v) {
    return <Card>{query.isError ? <div className={cx('err')}>The CVE exposure could not be read.</div> : <div className={cx('loading')}>Reading the CVE exposure…</div>}</Card>
  }
  const k = v.kpis
  // A chart narrows the CVE table in place: a search term or an evidence filter, then the table.
  const narrow = ({ term = '', to = 'all' }: { term?: string; to?: Filter }) => {
    setTyped(term); setQ(term); setFilter(to); setCursor(0)
    document.getElementById('insights-cve-table')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }
  const ev = { general: c['chart-ev-general'], scanner: c['chart-ev-scanner'], proven: c['chart-ev-proven'] }
  const gradeSeries: Series[] = [
    { key: 'association', label: 'Association only', color: ev.general },
    { key: 'scanner', label: 'Scanner hit on the target', color: ev.scanner },
    { key: 'proven', label: 'Proven on the target', color: ev.proven },
  ]
  const kevSeries: Series[] = [{ key: 'kev', label: 'KEV CVEs', color: c['chart-kev'] }, { key: 'other', label: 'Other CVEs', color: c['chart-kev-other'] }]
  const byEpss = [...v.scatter].sort((a, b) => b.epss - a.epss)
  const page = Math.floor(cursor / PAGE) + 1
  return (
    <div className={cx('col')}>
      <section className={cx('card')} aria-label="CVE figures">
        <div className={cx('stats')} style={{ '--cols': 6 } as React.CSSProperties}>
          {([
            ['CVEs on observed technology', k.total, `${fmt(k.noIntel)} never looked up`],
            ['In CISA KEV', k.kev, 'CVE.kev'],
            ['EPSS ≥ 0.5', k.epss50, 'CVE.epss_score'],
            ['Public PoC', k.poc, 'CVE.has_poc'],
            ['Scanner hit on the target', k.corroborated, 'a counted finding (a scanner or the RedAmon agent) cites it'],
            ['Proven on the target', k.proven, 'EXPLOITED_CVE or agent proof'],
          ] as const).map(([l, n, d]) => (
            <div className={cx('stat')} key={l}><div className={cx('v')}>{fmt(n)}</div><div className={cx('l')}>{l}</div><div className={cx('d', 'mono')}>{d}</div></div>
          ))}
        </div>
      </section>

      <Card icon={ShieldCheck} title="Proof recorded on the target" flush
        sub="The findings whose stored tier rule is “proven”, the same ones the Reportable card counts as proven: GVM active checks, the agent's exploits and confirmations, provider-validated credentials, malicious-package verdicts."
        actions={<span className={cx('count-pill')}>{v.evidence ? `${fmt(v.evidence.length)} records` : 'unknown'}</span>}>
        {v.evidence === null ? <div className={cx('err')}>The proof list could not be read.</div>
          : !v.evidence.length ? <div className={cx('empty')}><ShieldCheck size={22} /><b>No proof recorded yet</b>A triage run stores the rule “proven” when an exploit, a validator or the agent shows a finding.</div> : (
            <div className={cx('tbl-wrap')}>
              <table className={cx('tbl')}>
                <thead><tr><th scope="col">Evidence</th><th scope="col">Finding</th><th scope="col">Target</th><th scope="col">CVE</th><th scope="col">What was shown</th><th aria-label="Open" /></tr></thead>
                <tbody>
                  {v.evidence.map(e => (
                    <tr key={`${e.label}:${e.findingId}`} className={cx('click')} tabIndex={0} onClick={() => onOpenFinding(e.findingId)}
                      onKeyDown={activate(() => onOpenFinding(e.findingId))} aria-label={`${e.title}: open evidence`}>
                      <td><span className={cx('chip', 'reportable')}>{e.kind}</span></td>
                      <td><div className={cx('t1')}>{e.title || e.findingId}</div></td>
                      <td className={cx('mono')} style={{ fontSize: 11 }}>{e.target}</td>
                      <td className={cx('mono', 'nowrap')} style={{ fontSize: 11 }}>{e.cves.join(', ') || <span className={cx('faint')}>—</span>}</td>
                      <td className={cx('muted')} style={{ fontSize: 11.5 }}>{e.text}</td>
                      <td className={cx('r')}><button type="button" className={cx('open-btn')} tabIndex={-1} aria-hidden="true"
                        onClick={ev2 => { ev2.stopPropagation(); onOpenFinding(e.findingId) }}><ArrowUpRight size={13} /></button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </Card>

      <div className={cx('chart-grid')}>
        <ChartCard span={7} source="Graph" q="Which CVEs are both severe and likely to be exploited?" id="chart-cvss-epss"
          sub="CVEs on observed technology by CVSS and EPSS (at most 300). Top right is where to look first; KEV is known exploited in the wild."
          legend={[{ label: 'In CISA KEV', color: c['chart-kev'] }, { label: 'Not in KEV', color: c['chart-kev-other'] }]}
          table={{ cols: ['CVE', 'CVSS', 'EPSS', 'KEV', 'Technology'], rows: byEpss.map(p => [p.id, p.cvss, `${(p.epss * 100).toFixed(1)}%`, p.kev ? 'yes' : 'no', p.tech]), onRow: i => narrow({ term: byEpss[i].id }) }}
          foot={`${fmt(k.noIntel)} CVEs never looked up are not plotted · a dot finds the CVE in the table`}>
          {v.scatter.length ? <Dots c={c} data={v.scatter} x="cvss" y="epss" xLabel="CVSS" yLabel="EPSS" xDomain={[0, 10]} yDomain={[0, 1]} refX={7} refY={0.1}
            yFmt={x => `${Math.round(x * 100)}%`} groupOf={p => (p.kev ? 'kev' : 'no')}
            groups={[{ key: 'no', label: 'Not in KEV', color: c['chart-kev-other'] }, { key: 'kev', label: 'In CISA KEV', color: c['chart-kev'] }]} height={270}
            onClick={p => narrow({ term: String(p.id) })}
            title={p => (<>
              <div style={{ fontWeight: 600 }} className={cx('mono')}>{String(p.id)}</div>
              <div className={cx('tt-h')}>{String(p.tech)}</div>
              <div className={cx('tt-row')}><b>{Number(p.cvss).toFixed(1)}</b><span>CVSS</span></div>
              <div className={cx('tt-row')}><b>{(Number(p.epss) * 100).toFixed(1)}%</b><span>EPSS</span></div>
              {p.kev ? <div className={cx('tt-row')}><span className={cx('signal', 'kev')}>KEV</span></div> : null}
              <div className={cx('tt-row')}><span>evidence: {String(p.grade)}</span></div>
            </>)} />
            : <div className={cx('empty')}>{k.total
              ? 'No CVE here was looked up with an EPSS score: intel not looked up, not zero.'
              : 'No CVE is associated with observed technology.'}</div>}
        </ChartCard>
        <ChartCard span={5} source="Graph" q="How much of each severity is evidenced?" id="chart-severity-grade"
          sub="CVEs by CVSS severity, split by the strongest evidence on this target. A critical CVE that is only associated is a lead, not a finding."
          legend={gradeSeries}
          table={{ cols: ['Severity', ...gradeSeries.map(g => g.label)], rows: v.severityGrade.map(r => [r.severity, ...GRADES.map(g => r[g])]) }}
          foot="A segment filters the table by its evidence">
          {v.severityGrade.length ? <HStack c={c} data={v.severityGrade} cat="severity" series={gradeSeries} catWidth={70} barSize={26} height={250}
            onClick={(_r, key) => narrow({ to: GRADE_FILTER[key as Grade] })} />
            : <div className={cx('empty')}>No CVE is associated with observed technology.</div>}
        </ChartCard>
      </div>

      <Card id="insights-cve-table" icon={Bug} title="CVE exposure on observed technology" flush
        sub="Each CVE is joined to where its technology was seen and to any finding that cites it. Severity and EPSS are context; only the evidence column says what was shown."
        actions={<Segmented label="Evidence filter" value={filter} onChange={x => { setFilter(x); setCursor(0) }} options={[...FILTERS]} />}>
        <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border-default)' }}>
          <label className={cx('search')}><Search size={13} />
            <input aria-label="Search CVEs" placeholder="Search CVE, technology, CWE or host…" value={typed} onChange={e => setTyped(e.target.value)} />
          </label>
        </div>
        <div className={cx('tbl-wrap')}>
          <table className={cx('tbl')}>
            <thead><tr><th scope="col">CVE · weakness</th><th scope="col">CVSS</th><th scope="col">Threat intel</th><th scope="col">Technology</th><th scope="col">Observed on</th><th scope="col">Evidence</th></tr></thead>
            <tbody>
              {v.rows.map(r => (
                <tr key={r.id} data-cve={r.id}>
                  <td><div className={cx('t1', 'mono')} style={{ fontSize: 12 }}>{r.id}</div><div className={cx('t2')}>{r.cwe ? `${r.cwe}${r.cweName ? ` · ${r.cweName}` : ''}` : 'weakness not recorded'}</div></td>
                  <td style={{ whiteSpace: 'nowrap' }}><span className={cx('sev', r.severity ?? 'unknown')}>{r.cvss === null ? '—' : r.cvss.toFixed(1)}</span></td>
                  <td>{r.intelAt === null
                    ? <span className={cx('faint')} style={{ fontSize: 11 }} title="No triage run looked this CVE up: KEV, EPSS and PoC are unknown, not zero">intel not looked up</span>
                    : <span className={cx('signals')}>
                      {r.kev && <span className={cx('signal', 'kev')}>KEV</span>}
                      {r.epss !== null ? <span className={cx('signal')}>EPSS {(r.epss * 100).toFixed(r.epss < 0.1 ? 1 : 0)}%</span> : <span className={cx('signal')}>no EPSS score</span>}
                      {r.has_poc && <span className={cx('signal')}>PoC</span>}
                      {r.has_template && <span className={cx('signal')}>template</span>}
                    </span>}
                  </td>
                  <td><div className={cx('t1')} style={{ fontSize: 12, fontWeight: 500 }}>{r.tech ?? '—'}</div><div className={cx('t2')}>{r.version ?? ''}</div></td>
                  <td>{r.hosts.length ? <><div className={cx('mono')} style={{ fontSize: 11 }}>{r.hosts[0]}</div>{r.hostCount > 1 && <span className={cx('sub')}>+{r.hostCount - 1} more</span>}</> : <span className={cx('faint')}>not recorded</span>}</td>
                  <td>
                    <span className={cx('chip', EVIDENCE[r.grade].cls)} title={GRADE_TITLE[r.grade]}>{EVIDENCE[r.grade].text}</span>
                    {r.citedBy.length > 0 && (
                      <span className={cx('sub')}>
                        cited by {r.citedBy.length}{r.citedBy.some(x => x.disposition === 'excluded') ? ' (some excluded)' : ''}
                        {r.citedBy.some(x => x.source === AGENT_SOURCE) ? ` · ${sourceLabel(AGENT_SOURCE)}` : ''}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
              {!v.rows.length && <tr><td colSpan={6}><div className={cx('empty')}><b>No CVE matches</b></div></td></tr>}
            </tbody>
          </table>
        </div>
        <div className={cx('card-f')}>
          <span>{query.isFetching ? 'Reading… · ' : ''}Proven first, then KEV, EPSS, CVSS{v.truncated ? ' · the CVE list was cut at its cap' : ''}</span><span className={cx('grow')} />
          <span className={cx('pager')}>
            <button type="button" className={cx('icon-btn')} disabled={cursor <= 0} aria-label="Previous page" onClick={() => setCursor(Math.max(0, cursor - PAGE))}><ChevronLeft size={14} /></button>
            <span className={cx('num')}>Page {page}</span>
            <button type="button" className={cx('icon-btn')} disabled={!v.next} aria-label="Next page" onClick={() => v.next && setCursor(Number(v.next))}><ChevronRight size={14} /></button>
          </span>
        </div>
      </Card>

      <section className={cx('chart-group')} aria-label="Where the exposure comes from">
        <div className={cx('chart-group-h')}><h3>Where the exposure comes from</h3><p>How strong the signals are, which technologies and hosts carry them, and which weaknesses recur · a bar finds them in the table above</p></div>
        <div className={cx('chart-grid')}>
          <ChartCard span={5} source="Graph" q="How strong is the CVE evidence?" id="chart-ladder"
            sub="Each step is a stricter signal. Colour says whether it is about the CVE in general or about this target."
            legend={[['general', 'About the CVE in general'], ['scanner', 'Seen on this target'], ['proven', 'Proven on this target']].map(([key, l]) => ({ label: l, color: ev[key as keyof typeof ev] }))}
            table={{ cols: ['Signal', 'Class', 'CVEs'], rows: v.ladder.map(l => [l.step, l.cls, l.count]) }} foot="Steps are counts, not a nested funnel">
            <HBars c={c} data={v.ladder} cat="step" val="count" colorOf={r => ev[r.cls as keyof typeof ev]} catWidth={200} name="CVEs" />
          </ChartCard>
          <ChartCard span={7} source="Graph" q="Which technologies carry them?" legend={kevSeries} id="chart-techs"
            sub="Technology · version by known CVEs, KEV entries first. A version detected by a banner may not be what runs behind it."
            table={{ cols: ['Technology', 'Version', 'CVEs', 'KEV', 'Max EPSS', 'Hosts'], rows: (v.techs ?? []).map(t => [t.tech, t.version ?? '—', t.cves, t.kev, t.maxEpss === null ? '—' : `${(t.maxEpss * 100).toFixed(0)}%`, t.hosts]), onRow: i => narrow({ term: v.techs![i].tech }) }}
            foot="A bar finds the technology's CVEs in the table">
            {v.techs === null ? <div className={cx('err')}>Where the technologies were seen could not be read.</div>
              : v.techs.length ? <HStack c={c} data={v.techs.slice(0, 8).map(t => ({ name: `${t.tech}${t.version ? ` ${t.version}` : ''}`, tech: t.tech, kev: t.kev, other: t.cves - t.kev }))}
                cat="name" catWidth={190} series={kevSeries} onClick={r => narrow({ term: String(r.tech) })} />
                : <div className={cx('empty')}>No technology carries a known CVE.</div>}
          </ChartCard>
          <ChartCard span={6} source="Graph" q="Which hosts carry the most CVE exposure?" legend={kevSeries} id="chart-cve-hosts"
            sub="Hosts by the CVEs associated with technology seen on them, KEV first. Association, not proof: the evidence column says which were shown."
            table={{ cols: ['Host', 'KEV CVEs', 'Other CVEs'], rows: (v.hostsTop ?? []).map(h => [h.host, h.kev, h.other]), onRow: i => narrow({ term: v.hostsTop![i].host }) }}
            foot="A bar finds the host's CVEs in the table">
            {v.hostsTop === null ? <div className={cx('err')}>Where the technologies were seen could not be read.</div>
              : v.hostsTop.length ? <HStack c={c} data={v.hostsTop} cat="host" catWidth={190} series={kevSeries} onClick={r => narrow({ term: String(r.host) })} />
                : <div className={cx('empty')}>No host carries a technology with a known CVE.</div>}
          </ChartCard>
          <ChartCard span={6} source="Graph" q="Which weakness classes recur?" id="chart-cwes"
            sub="CWE of those CVEs (CVE → HAS_CWE → MitreData.cwe_id). A class that recurs points at a practice, not a patch."
            table={{ cols: ['CWE', 'Name', 'CVEs'], rows: v.cwes.map(w => [w.cwe, w.name ?? '—', w.count]), onRow: i => narrow({ term: v.cwes[i].cwe }) }}
            foot="A bar finds the class's CVEs in the table">
            {v.cwes.length ? <HBars c={c} data={v.cwes.map(w => ({ ...w, label: w.name ? `${w.cwe} · ${w.name}` : w.cwe }))} cat="label" val="count" color={c['chart-cat-1']} catWidth={270} name="CVEs"
              onClick={r => narrow({ term: String(r.cwe) })} />
              : <div className={cx('empty')}>No weakness class recorded.</div>}
          </ChartCard>
        </div>
      </section>
    </div>
  )
}
