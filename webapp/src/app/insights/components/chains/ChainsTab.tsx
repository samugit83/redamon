'use client'

import { Fragment, useState, type ReactNode } from 'react'
import { ChevronDown, ChevronRight, Info, Lightbulb, Link2, Route } from 'lucide-react'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { ChainsAnswer } from '@/lib/insights/types'
import { PROOF_TYPES } from '@/lib/insights/vocab'
import { Card, activate, ago, fmt } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { useChains } from '../../hooks/useInsights'
import { ChartCard, HBars, HStack, VStack, type Series } from '../charts/ChartKit'

const PHASES = ['informational', 'exploitation', 'post_exploitation']
const HIDDEN = <span className={cx('hidden-raw')}>hidden below raw-data access</span>
const isProof = (t: string | null) => !!t && (PROOF_TYPES as readonly string[]).includes(t)

function ChainDetail({ projectId, chainId, raw, onOpenFinding }: { projectId: string; chainId: string; raw: boolean; onOpenFinding: (id: string) => void }) {
  const q = useChains(projectId, chainId)
  if (q.isLoading) return <div className={cx('loading')}>Reading the steps…</div>
  if (q.isError || !q.data?.steps) return <div className={cx('err')}>The steps could not be read.</div>
  const d = q.data
  const hidden = (v: string | null): ReactNode => (v ?? (raw ? <span className={cx('faint')}>—</span> : HIDDEN))
  return (
    <div className={cx('expander-inner')}>
      <div>
        <div className={cx('muted')} style={{ fontSize: 11, marginBottom: 6 }}>Recorded steps · {d.steps!.length}{d.steps!.length >= 200 ? ' (the first 200)' : ''}</div>
        <ol className={cx('steps')}>
          {d.steps!.map((st, i) => (
            <li key={`${st.iteration ?? 'x'}-${i}`} className={cx(st.success === false && 'fail')}>
              <span className={cx('it')}>#{st.iteration ?? '?'}</span>
              <span className={cx('tool')}>{st.tool ?? '—'}</span>
              <span className={cx('out')}>
                {st.targets[0] && <span className={cx('tgt')}>{st.targets[0]}</span>}
                {hidden(st.output)}
                {st.produced.map((p, j) => (
                  <span key={j} className={cx('chip', 'sm', isProof(p.type) && 'reportable')} style={{ marginLeft: 6 }}>PRODUCED {p.type}</span>
                ))}
              </span>
            </li>
          ))}
          {!d.steps!.length && <li><span className={cx('faint')}>No step recorded for this chain.</span></li>}
        </ol>
        {d.finalOutcome !== undefined && (
          <div className={cx('muted')} style={{ fontSize: 11.5, marginTop: 8 }}>Final outcome: {hidden(d.finalOutcome ?? null)}</div>
        )}
      </div>
      <div>
        <div className={cx('muted')} style={{ fontSize: 11, marginBottom: 6 }}>Findings produced</div>
        {(d.chainFindings ?? []).map((f, i) => (
          <div key={i} style={{ display: 'flex', gap: 8, alignItems: 'baseline', padding: '5px 0', fontSize: 12, borderBottom: '1px solid var(--border-subtle)' }}>
            <span className={cx('chip', 'sm', isProof(f.type) && 'reportable')}>{(f.type ?? 'finding').replace(/_/g, ' ')}</span>
            <span style={{ flex: 1 }}>{f.title ?? ''}</span>
            {f.confirms && <button type="button" className={cx('link')} onClick={() => onOpenFinding(f.confirms!)}><Link2 size={11} />CONFIRMS</button>}
            {f.board && <span className={cx('muted')} data-testid="on-board-as">→ on the board as {f.board}</span>}
          </div>
        ))}
        {!d.chainFindings?.length && <div className={cx('faint')} style={{ fontSize: 12 }}>None recorded.</div>}
        <div className={cx('muted')} style={{ fontSize: 11, margin: '12px 0 6px' }}>Lessons from failures</div>
        {(d.chainFailures ?? []).map((f, i) => (
          <div key={i} style={{ fontSize: 11.5, color: 'var(--text-secondary)', lineHeight: 1.55, padding: '3px 0' }}>
            <span className={cx('mono')} style={{ color: 'var(--text-primary)' }}>{f.type ?? 'failure'}</span> · {f.tool ?? '—'} · {hidden(f.lesson)}
          </div>
        ))}
        {!d.chainFailures?.length && <div className={cx('faint')} style={{ fontSize: 12 }}>None recorded.</div>}
      </div>
    </div>
  )
}

/** `raw` is the summary's word on raw-data access; until it answers, the chains answer's own `raw` stands in (the same check). */
export function ChainsTab({ projectId, raw, c, onOpenFinding }: { projectId: string; raw?: boolean; c: ChartColors; onOpenFinding: (id: string) => void }) {
  const q = useChains(projectId)
  const [open, setOpen] = useState<string | null>(null)
  const v: ChainsAnswer | undefined = q.data
  if (!v) return <Card>{q.isError ? <div className={cx('err')}>The agent chains could not be read.</div> : <div className={cx('loading')}>Reading the agent chains…</div>}</Card>
  if (!v.chains.length && !v.kpis.chains) {
    return <Card><div className={cx('empty')}><Route size={22} /><b>No agent chains in this project</b>An AttackChain is written for each agent session; none has run here.</div></Card>
  }
  const k = v.kpis
  const outcome: Series[] = [{ key: 'ok', label: 'Succeeded', color: c['chart-ok'] }, { key: 'failed', label: 'Failed', color: c['chart-fail'] }]
  const kindColor = (t: string) => (isProof(t) ? c['chart-ev-proven'] : c['chart-ev-general'])
  return (
    <div className={cx('col')}>
      <section className={cx('card')} aria-label="Agent chain figures">
        <div className={cx('stats')} style={{ '--cols': 4 } as React.CSSProperties}>
          <div className={cx('stat')}><div className={cx('v')}>{fmt(k.chains)}</div><div className={cx('l')}>Attack chains</div><div className={cx('d')}>{fmt(k.active)} active · {fmt(k.completed)} completed · {fmt(k.aborted)} aborted</div></div>
          <div className={cx('stat')}><div className={cx('v')}>{fmt(k.steps)}</div><div className={cx('l')}>Tool steps</div><div className={cx('d')}>{fmt(k.ok)} succeeded · {fmt(k.failed)} failed</div></div>
          <div className={cx('stat')}><div className={cx('v')}>{fmt(k.findings)}</div><div className={cx('l')}>Agent findings (ChainFinding)</div><div className={cx('d')}>agent-reported; proof types are marked below · {fmt(k.promoted)} on the Priority Board as RedAmon agent findings</div></div>
          <div className={cx('stat')}><div className={cx('v', 'proof-ink')}>{fmt(k.confirmsProof)}</div><div className={cx('l')}>Recon findings the agent proved</div><div className={cx('d')}>{fmt(k.confirms)} confirmed; proof needs a proof type and confidence ≥ 70</div></div>
        </div>
      </section>

      <div className={cx('chart-grid')}>
        <ChartCard span={8} source="Agent" q="What did the agent do each day?" id="chart-activity"
          sub="Tool steps per day over the last 30 days, by outcome. Findings produced each day are in the Table view."
          legend={outcome} table={{ cols: ['Day', 'Succeeded', 'Failed', 'Findings'], rows: v.activity.map(a => [a.date, a.succeeded, a.failed, a.findings]) }}
          foot="ChainStep.created_at, grouped by day (UTC)">
          <VStack c={c} data={v.activity} cat="date" height={210} barSize={14} tickFmt={x => x.slice(5)}
            series={[{ key: 'succeeded', label: 'Succeeded', color: c['chart-ok'] }, { key: 'failed', label: 'Failed', color: c['chart-fail'] }]} />
        </ChartCard>
        <ChartCard span={4} source="Agent" q="Which agent tools succeed?" id="chart-tools"
          sub="ChainStep.success by tool_name. A failed step is often a target defence, not a tool fault."
          legend={outcome} table={{ cols: ['Tool', 'Uses', 'Succeeded'], rows: v.tools.map(t => [t.tool, t.uses, t.succeeded]) }}>
          {v.tools.length ? <HStack c={c} data={v.tools.map(t => ({ tool: t.tool, ok: t.succeeded, failed: t.uses - t.succeeded }))} cat="tool" catWidth={118} barSize={11} series={outcome} />
            : <div className={cx('empty')}>No agent steps.</div>}
        </ChartCard>
      </div>

      <Card icon={Route} title="Attack chains" flush
        sub="One AttackChain per agent session. Steps are read by chain and iteration; targets and findings are the recorded STEP_TARGETED and PRODUCED edges, never inferred."
        foot={<><Info size={12} /><span>A successful tool step is execution evidence, not a vulnerability. {v.raw ? 'Step output is shown because your access reaches raw data (R*).' : 'Your access is below raw data (R*): step output, commands and lessons are not sent to this page.'}</span></>}>
        <div className={cx('tbl-wrap')}>
          <table className={cx('tbl')}>
            <thead><tr><th style={{ width: 28 }} aria-label="Expand" /><th scope="col">Chain</th><th scope="col">Status</th><th scope="col">Phases reached</th><th scope="col" className={cx('r')}>Steps ok / total</th><th scope="col" className={cx('r')}>Findings</th><th scope="col" className={cx('r')} title="The RedAmon agent's own findings this chain put on the Priority Board">Board findings</th><th scope="col" className={cx('r')}>Failures</th><th scope="col">Updated</th></tr></thead>
            <tbody>
              {v.chains.map(ch => {
                const isOpen = open === ch.chainId
                const toggle = () => setOpen(isOpen ? null : ch.chainId)
                return (
                  <Fragment key={ch.chainId}>
                    <tr className={cx('click')} tabIndex={0} aria-expanded={isOpen} onClick={toggle} onKeyDown={activate(toggle)} data-chain={ch.chainId}>
                      <td>{isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
                      <td><div className={cx('t1')}>{ch.title}</div><div className={cx('t2')}>{ch.chainId}{ch.pathType ? ` · ${ch.pathType}` : ''}</div></td>
                      <td><span className={cx('status', ch.status ?? 'unknown')}>{ch.status ?? 'unknown'}</span></td>
                      <td><span className={cx('phase-pills')}>{PHASES.map(p => <span key={p} className={cx(ch.phases.includes(p) && 'on')}>{p.replace('_', ' ')}</span>)}</span></td>
                      <td className={cx('r', 'num')}>{ch.ok} / {ch.steps}</td>
                      <td className={cx('r', 'num')}>{ch.findings}</td>
                      <td className={cx('r', 'num')}>{ch.boardFindings || <span className={cx('faint')}>0</span>}</td>
                      <td className={cx('r', 'num')}>{ch.failures}</td>
                      <td className={cx('muted')} style={{ whiteSpace: 'nowrap' }}>{ago(ch.updatedAt)}</td>
                    </tr>
                    {isOpen && (
                      <tr className={cx('expander')}><td colSpan={9}>
                        <ChainDetail projectId={projectId} chainId={ch.chainId} raw={raw ?? v.raw} onOpenFinding={onOpenFinding} />
                      </td></tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </div>
      </Card>

      <div className={cx('chart-grid')}>
        <ChartCard span={6} source="Agent" q="What did the agent find?" id="chart-agent-findings"
          sub="ChainFinding.finding_type. The five proof types count as proof of a recon finding they CONFIRM (with confidence ≥ 70); the rest are observations."
          legend={[{ label: 'Proof type', color: c['chart-ev-proven'] }, { label: 'Observation', color: c['chart-ev-general'] }]}
          table={{ cols: ['Finding type', 'Kind', 'Findings'], rows: v.findingTypes.map(t => [t.type.replace(/_/g, ' '), t.proof ? 'proof' : 'observation', t.count]) }}
          foot="Agent-reported: proof only where it confirms a finding">
          {v.findingTypes.length ? <HBars c={c} data={v.findingTypes.map(t => ({ ...t, label: t.type.replace(/_/g, ' ') }))} cat="label" val="count"
            colorOf={t => kindColor(String(t.type))} catWidth={170} name="Findings" />
            : <div className={cx('empty')}>The agent has reported no finding.</div>}
        </ChartCard>
        <Card className={cx('span-6')} icon={Lightbulb} title="Failure lessons" flush
          sub={v.raw ? 'ChainFailure.lesson_learned, newest first: what the agent will not retry.' : 'ChainFailure type and tool only: lesson_learned is raw data, hidden below R*.'}>
          {v.failures.map((f, i) => (
            <div key={i} className={cx('kv')} style={{ alignItems: 'flex-start', flexDirection: 'column', gap: 2 }}>
              <span style={{ fontSize: 12 }}><span className={cx('mono')} style={{ fontSize: 11 }}>{f.type ?? 'failure'}</span> <span className={cx('faint')}>· {f.tool ?? '—'} · {f.chain}</span></span>
              <span className={cx('muted')} style={{ fontSize: 11.5, lineHeight: 1.5 }}>{f.lesson ?? (v.raw ? '—' : HIDDEN)}</span>
            </div>
          ))}
          {!v.failures.length && <div className={cx('note')}><Info size={13} />No failure recorded.</div>}
        </Card>
      </div>
    </div>
  )
}
