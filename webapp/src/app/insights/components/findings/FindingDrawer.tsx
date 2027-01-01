'use client'

import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { queryClass } from '@/lib/queryKeys'
import { Check, Copy, ExternalLink, HelpCircle, Minus, ShieldCheck, Workflow, X } from 'lucide-react'
import { Drawer } from '@/components/ui'
import { fetchJson } from '@/lib/apiError'
import { copyText } from '@/lib/copyText'
import { chatDeepLinkHref, graphNodeHref, priorityBoardHref } from '@/app/graph/deepLinks'
import { useOwnChatSessions } from '@/hooks/useOwnChatSessions'
import {
  FACTOR_KEYS, FACTOR_NAMES, REVIEW_VERDICT_LABELS, duplicateTargetText, formatFactor, parseFactors, parseJson,
  personDecided, personDuplicate, reviewedVia, type TriageFinding,
} from '@/lib/triage/layers'
import { GATES, GATE_BLOCKERS } from '@/lib/triage/disposition'
import { readAgentEvidence } from '@/lib/triage/agentEvidence'
import { agentProved } from '@/lib/triage/agentProof'
import { AgentEvidenceBody } from '@/app/graph/components/Triage/AgentEvidenceSection'
import { SECTION_NAMES, TIERS, type Tier } from '@/lib/insights/vocab'
import { DispChip, LabelTag, Signals, Sev, TierChip, activate } from '../../ui/primitives'
import { cx } from '../../ui/cx'
import { dispositionLine, toWorkRow } from './rows'

interface GroupMember { id: string; label: string; name: string; state: string; score: number | null; tier: string; host: string }
interface FindingDetail {
  row: TriageFinding & { proven_now?: boolean; proof_types?: string[] }; group: GroupMember[]; detector: { key: string; real: number; fp: number }
  /** Only on the RedAmon agent's own findings: read with readAgentEvidence. */
  agent?: unknown
}
interface EvidenceAnswer { evidence: string; matches_last_run: boolean; reviewable: boolean; not_reviewable_because: string | null }

const GATE_NAME: Record<string, string> = {
  reachable_now: 'Reachable now', attributed: 'Attributed to the target', controlled: 'Passed its control', impactful: 'Impact shown',
}

function gatesOf(f: TriageFinding): Record<string, boolean | null> | null | 'none' {
  const inputs = parseJson<{ gates?: Record<string, unknown> }>(f.triage_tier_inputs)
  if (!inputs) return null
  if (!inputs.gates || typeof inputs.gates !== 'object') return 'none'
  return Object.fromEntries(GATES.map(g => [g, typeof inputs.gates![g] === 'boolean' ? inputs.gates![g] as boolean : null]))
}

export interface ProofInfo { kind: string; text: string; cves: string[] }

/**
 * The evidence drawer: a modal dialog over the page (focus moves in, Tab stays
 * inside, Escape closes, focus returns to the row that opened it). It reads the
 * board's own detail and evidence routes and changes nothing: verdicts stay on
 * the Priority Board.
 */
export function FindingDrawer({ projectId, row, proof, onClose, onOpenFinding, shareUrl }: {
  projectId: string; row: TriageFinding; proof?: ProofInfo | null; onClose: () => void
  onOpenFinding: (id: string, label: string) => void; shareUrl: string
}) {
  const q = `projectId=${encodeURIComponent(projectId)}&findingId=${encodeURIComponent(row.id)}&label=${encodeURIComponent(row.label)}`
  const detail = useQuery({
    queryKey: ['insights-v2', 'finding', projectId, row.label, row.id],
    queryFn: () => fetchJson<FindingDetail>(`/api/triage/finding?${q}`, undefined, 'The finding detail could not be read'),
    ...queryClass.project,
    retry: 1,
  })
  const evidence = useQuery({
    queryKey: ['insights-v2', 'evidence', projectId, row.label, row.id],
    queryFn: () => fetchJson<EvidenceAnswer>(`/api/triage/evidence?${q}`, undefined, 'The evidence could not be read'),
    ...queryClass.project,
    retry: 1,
  })
  const f: TriageFinding = detail.data ? { ...detail.data.row, ...row } : row
  const r = toWorkRow(f)
  const closed = r.section >= 2
  const notTriaged = r.section === 1
  const factors = parseFactors(f.triage_factors)
  const gates = gatesOf(f)
  const verdict = f.triage_ai_verdict || ''
  const reviewVia = reviewedVia(f)
  const same = (detail.data?.group ?? []).filter(m => m.id !== f.id)
  const tier = (TIERS as readonly string[]).includes(f.triage_tier ?? '') ? (f.triage_tier as Tier) : null
  const agentEvidence = readAgentEvidence(detail.data?.agent, f)
  const isOwnChat = useOwnChatSessions(agentEvidence ? projectId : null)
  return (
    <>
      <div className={cx('scrim')} onClick={onClose} aria-hidden="true" />
      <Drawer isOpen onClose={onClose} mode="overlay" position="right" width="min(560px, 92vw)" modal
        ariaLabel={`Evidence: ${f.name || f.id}`} className={cx('drawer-host')}>
        <div className={cx('drawer-h')}>
          <div className={cx('row')}>
            <LabelTag label={f.label} source={f.source} />
            <span style={{ flex: 1 }} />
            {f.node_id && <span className={cx('mono', 'faint')} style={{ fontSize: 11 }}>node {f.node_id}</span>}
            <button type="button" className={cx('icon-btn')} onClick={onClose} aria-label="Close the evidence"><X size={14} /></button>
          </div>
          <h3>{f.name || f.id}</h3>
          <div className={cx('loc')}>{f.location || f.host}</div>
          <div className={cx('row')} style={{ marginTop: 10, flexWrap: 'wrap' }}>
            {!notTriaged && !closed && typeof f.triage_priority_score === 'number' && (
              <><span className={cx('score', 'num')} style={{ fontWeight: 700, fontSize: 15 }}>{f.triage_priority_score.toFixed(1)}</span>{tier && <TierChip tier={tier} />}</>
            )}
            <DispChip d={r.disposition} />
            <span className={cx('chip', 'ghost')}>{dispositionLine(r, proof?.kind)}</span>
            <Sev s={f.severity} /><span className={cx('faint')} style={{ fontSize: 11 }}>scanner severity, a claim</span>
          </div>
        </div>
        <div className={cx('drawer-b')}>
          {(f.triage_tier_rule === 'proven' || agentProved(f)) && !closed && (
            <section className={cx('drawer-sec')}>
              <h4>Proof</h4>
              <div className={cx('callout')} style={{ margin: 0, display: 'flex', gap: 10 }}>
                <ShieldCheck size={16} className={cx('proof-ink')} style={{ flexShrink: 0, marginTop: 1 }} />
                <div>
                  <b>{proof?.kind ?? 'Proven'}</b>
                  {proof?.text && <div style={{ marginTop: 2 }}>{proof.text}</div>}
                  <div className={cx('faint')} style={{ marginTop: 4, fontSize: 11 }}>
                    {f.triage_tier_rule === 'proven'
                      ? 'Stored tier rule “proven”. A scanner’s or validator’s proof that arrives after the run shows here after the next run.'
                      : 'Proven by the RedAmon agent, so it counts at once. The next triage run gives it its score and tier.'}
                  </div>
                </div>
              </div>
            </section>
          )}
          {agentEvidence && (
            <section className={cx('drawer-sec')}>
              <h4>Agent evidence</h4>
              <AgentEvidenceBody evidence={agentEvidence} projectId={projectId}
                onOpenDuplicate={id => onOpenFinding(id, 'Vulnerability')}
                openChat={{ isOwn: isOwnChat, href: sessionId => chatDeepLinkHref(projectId, sessionId) }} />
            </section>
          )}
          {personDecided(f) && (
            <section className={cx('drawer-sec')}>
              <h4>A person&apos;s decision</h4>
              <p className={cx('para')}>
                <b>{personDuplicate(f) ? `Same as ${duplicateTargetText(f)}`
                  : f.triage_status === 'confirmed' ? 'Real' : 'False positive'}</b> · via {f.decided_via === 'mcp' ? 'an MCP token' : 'the app'}
                {f.triage_reason ? <> — “{f.triage_reason}”</> : null}. A person&apos;s decision outranks every review.
              </p>
            </section>
          )}
          {closed && (
            <section className={cx('drawer-sec')}>
              <h4>{r.section === 3 ? 'Resolved' : 'Out of the ranking'}</h4>
              <p className={cx('para')}>
                Stored rule: <b>{f.triage_tier_rule || dispositionLine(r)}</b>. A finding that is not open has score 0 and tier T4 on the board, which is not a rank
                {r.section === 2 && r.disposition === 'candidate' ? '; an AI review alone never removes it from a deliverable, so it stays a candidate' : ''}.
              </p>
            </section>
          )}
          {!notTriaged && !closed && factors && (
            <section className={cx('drawer-sec')}>
              <h4>Why this rank · tier rule “{f.triage_tier_rule}”</h4>
              {FACTOR_KEYS.map(k => {
                const v = factors[k]?.value
                return (
                  <div className={cx('factor')} key={k}>
                    <span className={cx('fk')}>{FACTOR_NAMES[k]} <span className={cx('faint', 'mono')}>{k}</span></span>
                    <span className={cx('bar')}><span style={{ width: `${Math.max(0, Math.min(1, v ?? 0)) * 100}%` }} /></span>
                    <span className={cx('fv')}>{formatFactor(k, v)}</span>
                    {factors[k]?.evidence && <span className={cx('factor-ev')}>{factors[k].evidence}</span>}
                  </div>
                )
              })}
              <p className={cx('para')} style={{ marginTop: 6, fontSize: 11 }}>
                score = 25 × tier level + 25 × risk{typeof f.triage_risk === 'number' ? ` (C × L × I × R = ${f.triage_risk.toFixed(3)})` : ''}
              </p>
            </section>
          )}
          {f.agent_lead === true && (
            <section className={cx('drawer-sec')}>
              <div className={cx('callout')} style={{ margin: 0 }}>
                <b>Lead for the agent.</b> A recon candidate (<span className={cx('mono')}>needs_agent_confirmation</span>) the agent has not confirmed.
                Insights and the report do not count it; a <span className={cx('mono')}>CONFIRMS</span> edge from the agent promotes it.
              </div>
            </section>
          )}
          <section className={cx('drawer-sec')}>
            <h4>Report gates</h4>
            {notTriaged ? <p className={cx('para')}>Not measured: no triage run has scored this finding yet.</p>
              : r.section === 3 ? <p className={cx('para')}>Not read: a resolved finding has no blocker.</p>
                : gates === null ? <p className={cx('para')}>Not recorded on this finding.</p>
                  : gates === 'none' ? <p className={cx('para')}>Scored before the report gates existed (score model v3.10).</p>
                    : (
                      <div className={cx('gates')}>
                        {GATES.map(g => {
                          const v = gates[g]
                          return (
                            <div key={g} className={cx('gate', v === true ? 'pass' : v === false ? 'fail' : 'unk')}
                              title={v === false ? GATE_BLOCKERS[g].failed : v === null ? GATE_BLOCKERS[g].unknown : undefined}>
                              <span className={cx('gi')}>{v === true ? <Check size={11} /> : v === false ? <Minus size={11} /> : <HelpCircle size={11} />}</span>
                              {GATE_NAME[g]}{v === null && <span className={cx('faint')} style={{ marginLeft: 'auto', fontSize: 11 }}>unknown</span>}
                            </div>
                          )
                        })}
                      </div>
                    )}
          </section>
          {REVIEW_VERDICT_LABELS[verdict] && reviewVia !== 'none' && (
            <section className={cx('drawer-sec')}>
              <h4>Review · {reviewVia === 'mcp' ? 'external agent over MCP' : 'built-in AI'}{f.triage_decided_by === 'review' ? ' · it set the final values' : ''}</h4>
              <p className={cx('para')}>
                <span className={cx('chip', verdict === 'real' ? 'T1' : verdict === 'doubtful' ? 'T3' : '')}>{REVIEW_VERDICT_LABELS[verdict]}</span>{' '}
                {f.triage_ai_why}
                {f.review_state === 'stale' && <span className={cx('faint')}> · out of date: the evidence changed since this review</span>}
              </p>
              {f.triage_ai_quote && <div className={cx('quote')}>{f.triage_ai_quote}</div>}
              {verdict === 'false_positive' && r.section !== 2 && (
                <p className={cx('para')} style={{ marginTop: 6, fontSize: 11 }}>
                  {r.section === 3 ? 'The finding is resolved, so the verdict no longer applies.' : 'The verdict does not apply: proof or a person\'s decision outranks it.'}
                </p>
              )}
            </section>
          )}
          <section className={cx('drawer-sec')}>
            <h4>Signals</h4>
            <Signals list={f.triage_signals} max={8} />
            <p className={cx('para')} style={{ marginTop: 6, fontSize: 11 }}>
              {f.triage_detector ? <>Detector <span className={cx('mono')}>{f.triage_detector}</span></> : 'No detector recorded'}
              {proof?.cves?.length ? <> · cites <span className={cx('mono')}>{proof.cves.join(', ')}</span></> : null}
            </p>
            {f.triage_proof && (
              <p className={cx('para')} style={{ marginTop: 6, fontSize: 11 }}>
                Agent proof is recorded on this finding&apos;s <b>host</b>: context for it, not proof of this finding.
              </p>
            )}
          </section>
          {f.triage_group_key && (
            <section className={cx('drawer-sec')}>
              <h4>Same fix · {same.length + 1} finding{same.length ? 's' : ''}</h4>
              {f.triage_fix_lever && <p className={cx('para')}><b>{f.triage_fix_lever}</b></p>}
              {same.slice(0, 5).map(m => (
                <div key={`${m.label}:${m.id}`} className={cx('kv', 'click')} role="button" tabIndex={0} style={{ padding: '6px 0' }}
                  onClick={() => onOpenFinding(m.id, m.label)} onKeyDown={activate(() => onOpenFinding(m.id, m.label))}>
                  <span className={cx('k')}>{m.name || m.id}</span>
                  <span className={cx('v')} style={{ fontWeight: 400 }}>{(TIERS as readonly string[]).includes(m.tier) && m.state === 'open'
                    ? <TierChip tier={m.tier as Tier} sm /> : <span className={cx('faint')}>{m.state}</span>}</span>
                </div>
              ))}
              {detail.isLoading && <p className={cx('para')}>Reading the group…</p>}
            </section>
          )}
          <section className={cx('drawer-sec')}>
            <h4>Evidence {evidence.data && !evidence.data.matches_last_run ? '· changed since the last run' : ''}</h4>
            {evidence.isLoading ? <p className={cx('para')}>Reading the evidence…</p>
              : evidence.isError ? <p className={cx('para')}>The evidence could not be read.</p>
                : evidence.data?.evidence ? <pre className={cx('quote')} style={{ whiteSpace: 'pre-wrap', maxHeight: 240, overflow: 'auto' }}>{evidence.data.evidence}</pre>
                  : <p className={cx('para')}>No evidence text recorded.</p>}
            <p className={cx('para')} style={{ marginTop: 4, fontSize: 11 }}>
              {agentEvidence ? 'The proof the RedAmon agent recorded' : 'Scanner output'}, shown as untrusted text, secrets redacted.
            </p>
          </section>
          {detail.isError && <p className={cx('para')}>The finding detail could not be read; the row above is the board&apos;s own.</p>}
          <p className={cx('faint')} style={{ fontSize: 11 }}>{SECTION_NAMES[r.section] ?? ''} section on the Priority Board.</p>
        </div>
        <div className={cx('drawer-f')}>
          <Link className={cx('btn', 'primary')} href={priorityBoardHref(projectId, { finding: f.id, label: f.label })}><Workflow size={13} />Open in Priority Board</Link>
          <Link className={cx('btn')} href={graphNodeHref(projectId, f.node_id, f.id)}><ExternalLink size={13} />{f.node_id ? `Node ${f.node_id} in Graph Map` : 'Find in Graph Map'}</Link>
          <span className={cx('grow')} />
          <button type="button" className={cx('icon-btn')} title="Copy a link to this finding" aria-label="Copy a link to this finding"
            onClick={() => { void copyText(shareUrl).catch(() => {}) }}><Copy size={13} /></button>
        </div>
      </Drawer>
    </>
  )
}
