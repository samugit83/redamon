'use client'

import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Cell } from 'recharts'
import type { ChartColors } from '@/app/insights/utils/chartTheme'
import type { FindingsCharts } from '@/lib/insights/types'
import {
  DISPOSITION_TITLE, DISPOSITIONS, LABEL_SHORT, SECRET_BUCKETS, TIER_NAME, TIERS, sourceLabel, type DecidedBy, type Tier,
} from '@/lib/insights/vocab'
import type { Disposition } from '@/lib/triage/disposition'
import { Legend, SegBar, dispColor, tierColor } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { useFindingsCharts } from '../../hooks/useInsights'
import { ChartCard, Dots, HBars, HStack, TT, VStack, type Series } from '../charts/ChartKit'

type Filter = (f: { tier?: Tier | null; disp?: Disposition | null; label?: string | null; source?: string | null; decided?: DecidedBy | null; host?: string | null; blocker?: string | null }) => void

const SECRET_NAME: Record<(typeof SECRET_BUCKETS)[number], [string, keyof ChartColors]> = {
  live: ['Live · the provider accepted it', 'chart-sec-live'],
  no_verdict: ['No verdict (the check failed)', 'chart-sec-noverdict'],
  never_checked: ['Never checked', 'chart-sec-never'],
  format_only: ['Format only', 'chart-sec-format'],
  rejected: ['Rejected', 'chart-sec-rejected'],
}
const OPEN: Disposition[] = ['reportable', 'candidate', 'info']
/** A 5-point bin's tier band: 25 x tier + 25 x risk, so no bin straddles two tiers. */
export const bucketTier = (lo: number): Tier => (lo >= 75 ? 'T1' : lo >= 50 ? 'T2' : lo >= 25 ? 'T3' : 'T4')
const sum = (r: Record<string, unknown>, keys: readonly string[]) => keys.reduce((n, k) => n + (Number(r[k]) || 0), 0)
const short = (t: string, n: number) => (t.length > n ? `${t.slice(0, n - 1).trimEnd()}…` : t)

function series(c: ChartColors) {
  const disp: Series[] = DISPOSITIONS.map(k => ({ key: k, label: DISPOSITION_TITLE[k], color: dispColor(c, k) }))
  return {
    disp,
    open: disp.filter(x => (OPEN as string[]).includes(x.key)),
    tiers: TIERS.map(t => ({ key: t, label: `${t} · ${TIER_NAME[t]}`, color: tierColor(c, t) })),
  }
}

const NO_RANK = 'No ranked finding yet. Run triage on the Priority Board to rank them.'
const Unreadable = () => <div className={cx('err')}>This chart could not be read.</div>

function State({ q, isLoading, isError }: { q: string; isLoading: boolean; isError: boolean }) {
  if (isLoading) return <div className={cx('loading')}>Reading the {q}…</div>
  if (isError) return <div className={cx('err')}>The {q} could not be read.</div>
  return null
}

/** Above the worklist: how the board placed the counted findings. Each segment and table row filters the worklist. */
export function FindingsStrip({ projectId, c, filter }: { projectId: string; c: ChartColors; filter: Filter }) {
  const query = useFindingsCharts(projectId)
  const d = query.data
  const { disp } = series(c)
  if (!d) return <div className={cx('chart-grid')}><div className={cx('card', 'span-12')}><State q="finding charts" isLoading={query.isLoading} isError={query.isError} /></div></div>
  const dec = d.decidedBy ?? { rules: 0, review: 0, person: 0 }
  const ai = d.ai ?? { real: 0, doubtful: 0, unclear: 0, false_positive: 0 }
  const decParts = [
    { key: 'rules' as const, label: 'Rules only', value: dec.rules, color: c['chart-cat-1'] },
    { key: 'review' as const, label: 'A review set it', value: dec.review, color: c['chart-cat-2'] },
    { key: 'person' as const, label: 'A person decided', value: dec.person, color: c['chart-cat-3'] },
  ]
  const aiParts = [
    { label: 'Real', value: ai.real, color: c['chart-cat-1'] },
    { label: 'Doubtful', value: ai.doubtful, color: c['chart-cat-2'] },
    { label: 'Unclear', value: ai.unclear, color: c['chart-cat-3'] },
    { label: 'False positive', value: ai.false_positive, color: c['chart-cat-4'] },
  ]
  const reviewed = aiParts.reduce((n, p) => n + p.value, 0)
  const tierRows = (d.tierDisp ?? []).map(r => ({ ...r, name: `${r.tier} · ${TIER_NAME[r.tier]}` }))
  const blockers = d.blockers ?? []
  return (
    <div className={cx('chart-grid')}>
      <ChartCard span={4} source="Priority Board" q="Where do ranked findings sit?" id="chart-tier-disposition"
        sub="Ranked findings by tier, split by disposition. Tier is how urgent; disposition is whether it can be reported."
        legend={d.ranked ? disp : undefined}
        table={{ cols: ['Tier', ...disp.map(x => x.label), 'Total'], rows: tierRows.map(r => [r.name, ...DISPOSITIONS.map(k => r[k]), sum(r, DISPOSITIONS)]), onRow: i => filter({ tier: tierRows[i].tier }) }}
        foot="Only Ranked findings have a tier · click to filter">
        {d.ranked === null || d.tierDisp === null ? <Unreadable />
          : d.ranked ? <VStack c={c} data={tierRows} cat="name" series={disp} height={196} barSize={30} totals
            onClick={(r, key) => filter({ tier: r.tier as Tier, disp: key as Disposition })} />
            : <div className={cx('empty')}>{NO_RANK}</div>}
      </ChartCard>
      <ChartCard span={4} source="Priority Board" q="What keeps candidates out of the report?" id="chart-blockers"
        sub="The first report gate each candidate failed or could not be told."
        table={{ cols: ['Blocker', 'Candidates'], rows: blockers.map(b => [b.blocker, b.count]), onRow: i => filter({ disp: 'candidate', blocker: blockers[i].blocker }) }}
        foot="A bar filters the worklist">
        {d.blockers === null ? <Unreadable /> : blockers.length ? <HBars c={c} data={blockers} cat="blocker" val="count" color={dispColor(c, 'candidate')} catWidth={196} barSize={11} name="Candidates"
          onClick={r => filter({ disp: 'candidate', blocker: String(r.blocker) })} />
          : <div className={cx('empty')}>No candidate is waiting on a gate.</div>}
      </ChartCard>
      <ChartCard span={4} source="Priority Board" q="Who set the final rank?" id="chart-decided-by"
        sub="Which layer set each scored or person-decided finding's final values."
        table={{ cols: ['Layer / verdict', 'Findings'], rows: [...decParts.map(p => [p.label, p.value]), ...aiParts.map(p => [`Review: ${p.label}`, p.value])], onRow: i => { if (i < 3) filter({ decided: decParts[i].key }) } }}
        foot="A person outranks every review">
        {d.decidedBy === null ? <Unreadable /> : !decParts.some(p => p.value) ? <div className={cx('empty')}>No final values yet: nothing was scored or decided.</div> : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14, paddingTop: 2 }}>
            <div><div className={cx('muted')} style={{ fontSize: 11, marginBottom: 6 }}>Decided by</div><SegBar parts={decParts} tall /><div style={{ marginTop: 8 }}><Legend items={decParts} /></div></div>
            <div><div className={cx('muted')} style={{ fontSize: 11, marginBottom: 6 }}>Review verdicts · {reviewed} reviewed</div><SegBar parts={aiParts} /><div style={{ marginTop: 8 }}><Legend items={aiParts} /></div></div>
            <p className={cx('para')} style={{ fontSize: 11, margin: 0 }}>
              An AI false positive stays a counted candidate.
              {d.aiFlagged !== null && ai.false_positive > d.aiFlagged ? ` ${ai.false_positive - d.aiFlagged} of its ${ai.false_positive} verdicts no longer apply (resolved, proven or decided).` : ''}
            </p>
          </div>
        )}
      </ChartCard>
    </div>
  )
}

/** Below the worklist: how the findings were scored, where they came from, what closes them. */
export function FindingsAnalysis({ projectId, c, filter, open }: { projectId: string; c: ChartColors; filter: Filter; open: (id: string) => void }) {
  const query = useFindingsCharts(projectId)
  const d: FindingsCharts | undefined = query.data
  const { disp, open: openDisp, tiers } = series(c)
  if (!d) return null
  const secKeys: Series[] = SECRET_BUCKETS.map(k => ({ key: k, label: SECRET_NAME[k][0], color: c[SECRET_NAME[k][1]] }))
  const byLabel = (d.byLabel ?? []).map(r => ({ ...r, name: LABEL_SHORT[r.label] ?? r.label }))
  const sources = (d.sources ?? []).map(r => ({ ...r, name: sourceLabel(r.source) }))
  const secretRows = (d.secretRows ?? []).map(r => ({ ...r, name: LABEL_SHORT[r.label] ?? r.label }))
  const fixes = (d.fixes ?? []).map(g => ({ ...g, name: short(g.fix ?? g.key, 40) }))
  const hosts = (d.hosts ?? []).map(h => ({ ...h, name: short(h.host || '(no host)', 30) }))
  const hist = (d.hist ?? []).map(h => ({ ...h, bucket: `${h.lo}–${h.lo + 5}` }))
  const scatter = d.scatter ?? []
  return (
    <>
      <section className={cx('chart-group')} aria-label="How the board scored them">
        <div className={cx('chart-group-h')}><h3>How the board scored them</h3><p>The four factors behind each ranked finding, and where the scores fall</p></div>
        <div className={cx('chart-grid')}>
          <ChartCard span={7} source="Priority Board" q="How likely, how damaging?" id="chart-scatter"
            sub="Each ranked finding (top 400 by score) by exploit likelihood (L) and impact (I); dot size is reach (R), colour its tier."
            legend={d.ranked ? tiers : undefined}
            table={{ cols: ['Finding', 'L', 'I', 'R', 'Tier'], rows: scatter.slice(0, 40).map(p => [p.name, p.L, p.I, p.R, p.tier]), onRow: i => open(scatter[i].id) }}
            foot="Final factors, after a review or a decision (triage_factors) · a dot opens its evidence">
            {d.scatter === null ? <Unreadable /> : !d.ranked ? <div className={cx('empty')}>{NO_RANK}</div>
              : <Dots c={c} data={scatter} x="L" y="I" z="R" xLabel="Exploit likelihood (L)" yLabel="Impact (I)" xDomain={[0, 1]} yDomain={[0, 1.2]} refX={0.5} refY={0.5}
                  groupOf={p => String(p.tier)} groups={tiers} height={270} onClick={p => open(String(p.id))}
                  title={p => (<>
                    <div className={cx('tt-h')}>{String(p.host || '')}</div>
                    <div style={{ fontWeight: 600, marginBottom: 4 }}>{String(p.name)}</div>
                    <div className={cx('tt-row')}><b>{Number(p.score).toFixed(1)}</b><span>score · {String(p.tier)}</span></div>
                    <div className={cx('tt-row')}><b>{Number(p.L).toFixed(2)}</b><span>L</span><b>{Number(p.I).toFixed(2)}</b><span>I</span><b>{Number(p.R).toFixed(2)}</b><span>R</span></div>
                  </>)} />}
          </ChartCard>
          <ChartCard span={5} source="Priority Board" q="How are scores distributed?" id="chart-histogram"
            sub="Final priority score of ranked findings in steps of 5, coloured by tier band (25 × tier + 25 × risk: each band is 25 points wide)."
            legend={d.ranked ? tiers : undefined}
            table={{ cols: ['Score', 'Findings'], rows: hist.map(h => [h.bucket, h.count]), onRow: i => filter({ tier: bucketTier(hist[i].lo) }) }}
            foot="A bar filters the worklist to its tier">
            {d.hist === null ? <Unreadable /> : !d.ranked ? <div className={cx('empty')}>{NO_RANK}</div> : (
              <ResponsiveContainer width="100%" height={270}>
                <BarChart data={hist} margin={{ top: 6, right: 8, bottom: 0, left: -18 }} barCategoryGap={3}>
                  <CartesianGrid vertical={false} stroke={c['border-subtle']} />
                  <XAxis dataKey="bucket" axisLine={false} tickLine={false} interval={4} tickFormatter={v => String(v).split('–')[0]} tick={{ fill: c['text-tertiary'], fontSize: 11 }} />
                  <YAxis axisLine={false} tickLine={false} allowDecimals={false} tick={{ fill: c['text-tertiary'], fontSize: 11 }} />
                  <Tooltip cursor={{ fill: c['bg-tertiary'], opacity: 0.6 }} content={<TT />} />
                  <Bar dataKey="count" name="Findings" radius={[4, 4, 0, 0]} isAnimationActive={false} cursor="pointer"
                    onClick={(h: unknown) => filter({ tier: bucketTier(Number((h as { lo?: number; payload?: { lo: number } }).payload?.lo ?? (h as { lo?: number }).lo ?? 0)) })}>
                    {hist.map(h => <Cell key={h.lo} fill={tierColor(c, bucketTier(h.lo))} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </ChartCard>
        </div>
      </section>

      <section className={cx('chart-group')} aria-label="Where they come from">
        <div className={cx('chart-group-h')}><h3>Where they come from</h3><p>Finding types, the tools behind them, and whether leaked secrets still work · a bar filters the worklist above</p></div>
        <div className={cx('chart-grid')}>
          <ChartCard span={4} source="Priority Board" q="Which finding types make up the board?" sub="The eight finding labels, split by disposition." legend={disp} id="chart-types"
            table={{ cols: ['Type', ...disp.map(x => x.label)], rows: byLabel.map(r => [r.name, ...DISPOSITIONS.map(k => r[k])]), onRow: i => filter({ label: byLabel[i].label }) }}
            foot="A segment filters the worklist">
            {d.byLabel === null ? <Unreadable /> : byLabel.length ? <HStack c={c} data={byLabel} cat="name" series={disp} catWidth={128} onClick={(r, key) => filter({ label: String(r.label), disp: key as Disposition })} />
              : <div className={cx('empty')}>No counted finding.</div>}
          </ChartCard>
          <ChartCard span={4} source="Priority Board" q="Which tools found them?" sub="Top sources (finding.source), split by disposition." legend={disp} id="chart-sources"
            table={{ cols: ['Source', ...disp.map(x => x.label)], rows: sources.map(r => [r.name, ...DISPOSITIONS.map(k => r[k])]), onRow: i => filter({ source: sources[i].source }) }}
            foot="A segment filters the worklist">
            {d.sources === null ? <Unreadable /> : sources.length ? <HStack c={c} data={sources} cat="name" series={disp} catWidth={112} onClick={(r, key) => filter({ source: String(r.source), disp: key as Disposition })} />
              : <div className={cx('empty')}>No counted finding.</div>}
          </ChartCard>
          <ChartCard span={4} source="Graph" q="Are leaked secrets live?" sub="validation_status, read per label: the two value sets differ. Never checked is not “not live”." id="chart-secrets"
            legend={secKeys}
            table={{ cols: ['Type', ...secKeys.map(k => k.label)], rows: secretRows.map(r => [r.name, ...SECRET_BUCKETS.map(k => r[k])]), onRow: i => filter({ label: secretRows[i].label }) }}
            foot="Rejected credentials are resolved (inactive) on the board">
            {d.secretRows === null ? <Unreadable /> : secretRows.some(r => sum(r, SECRET_BUCKETS) > 0)
              ? <HStack c={c} data={secretRows} cat="name" series={secKeys} catWidth={86} barSize={28} height={150} onClick={r => filter({ label: String(r.label) })} />
              : <div className={cx('empty')}>No secret with a validation status.</div>}
          </ChartCard>
        </div>
      </section>

      <section className={cx('chart-group')} aria-label="What to fix first">
        <div className={cx('chart-group-h')}><h3>What to fix first</h3><p>The fixes worth the most, and the hosts carrying the most open work</p></div>
        <div className={cx('chart-grid')}>
          <ChartCard span={7} source="Priority Board" q="Which fixes close the most findings?" id="chart-fixes"
            sub="Open findings grouped by triage_group_key: one problem, one fix. The longest bars are the fixes worth the most."
            legend={openDisp}
            table={{ cols: ['Fix', 'Reportable', 'Candidate', 'Info', 'Hosts'], rows: fixes.map(g => [g.fix ?? g.key, g.reportable, g.candidate, g.info, g.hosts]), onRow: i => open(fixes[i].best) }}
            foot="A bar opens the fix's most urgent finding · Group by fix lists them all">
            {d.fixes === null ? <Unreadable /> : fixes.length ? <HStack c={c} data={fixes} cat="name" series={openDisp} catWidth={268} barSize={12} onClick={r => open(String(r.best))} />
              : <div className={cx('empty')}>No fix groups yet: a triage run writes them.</div>}
          </ChartCard>
          <ChartCard span={5} source="Priority Board" q="Which hosts carry the most open findings?" id="chart-hosts"
            sub="Counted findings that are not excluded, by the host the board row names (triage_host, else the finding's parent)."
            legend={openDisp}
            table={{ cols: ['Host', 'Reportable', 'Candidate', 'Info', 'Total'], rows: hosts.map(h => [h.host || '(no host)', h.reportable, h.candidate, h.info, h.total]), onRow: i => filter({ host: hosts[i].host }) }}
            foot="A bar filters the worklist to the host">
            {d.hosts === null ? <Unreadable /> : hosts.length ? <HStack c={c} data={hosts} cat="name" series={openDisp} catWidth={180} barSize={12} onClick={r => filter({ host: String(r.host) })} />
              : <div className={cx('empty')}>No open finding.</div>}
          </ChartCard>
        </div>
      </section>
    </>
  )
}
