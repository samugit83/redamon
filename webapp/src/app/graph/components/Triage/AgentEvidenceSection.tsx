'use client'

/**
 * "Agent evidence": what the RedAmon agent recorded for one of its own
 * findings. Shared by the Priority Board's detail panel, the Node Inspector
 * and the Insights evidence drawer, each of which supplies its own section
 * heading around it.
 *
 * It shows names, counts and places only: the proof text itself is the
 * board's Evidence section, read through the redacting evidence route.
 */

import Link from 'next/link'
import { FileCode2, MessageSquare, ShieldCheck } from 'lucide-react'
import { priorityBoardHref } from '@/app/graph/deepLinks'
import { codePlace, codeRoleText, evidenceBasisText, parseCodeLocation } from '@/lib/codeLocations'
import { anchorText, proofTypeText, type AgentEvidence } from '@/lib/triage/agentEvidence'
import styles from './AgentEvidenceSection.module.css'

/** "2026-11-24 21:31": a stored ISO time, to the minute. */
function when(iso: string | null): string | null {
  if (!iso) return null
  const m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})/.exec(iso)
  return m ? `${m[1]} ${m[2]}` : iso
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/**
 * How a session's chat opens: in place (`onOpen`) or by a link (`href`), and
 * only for a session `isOwn` says is the viewer's, since a chat opens only for
 * its author. Without it the sessions are listed by title only.
 */
export interface OpenChat {
  isOwn: (chainId: string) => boolean
  onOpen?: (chainId: string) => void
  href?: (chainId: string) => string
}

interface AgentEvidenceBodyProps {
  evidence: AgentEvidence
  projectId: string
  openChat?: OpenChat
  /** Opens a possible duplicate in place; without it the chip links to the Priority Board. */
  onOpenDuplicate?: (findingId: string) => void
}

export function AgentEvidenceBody({ evidence, projectId, openChat, onOpenDuplicate }: AgentEvidenceBodyProps) {
  const e = evidence
  const proofType = proofTypeText(e.proofType)
  return (
    <div className={styles.body} data-testid="agent-evidence">
      <p className={styles.line}>
        {e.proven ? (
          <span className={styles.demonstrated} data-testid="agent-demonstrated">
            <ShieldCheck size={12} /> Demonstrated by the RedAmon agent{proofType ? ` (${proofType})` : ''}
          </span>
        ) : (
          <span className={styles.claim}>Not demonstrated: the agent&apos;s claim</span>
        )}
        {e.proven && when(e.provenAt) && <span className={styles.muted}> · {when(e.provenAt)}</span>}
      </p>
      <p className={styles.muted}>
        Seen {plural(e.observations, 'time')}, chats since deleted included · {plural(e.sessionCount, 'live session')}
      </p>
      <p className={styles.muted} data-testid="agent-anchor">{anchorText(e.anchorState, e.anchorLabel, e.triageState)}</p>
      {e.evidenceBasis && (
        <p className={e.evidenceBasis === 'code' ? styles.basisCode : styles.muted} data-testid="agent-evidence-basis">
          {evidenceBasisText(e.evidenceBasis)}
        </p>
      )}

      {e.codeLocations.length > 0 && (
        <div className={styles.code} data-testid="agent-code-locations">
          <span className={styles.muted}><FileCode2 size={12} /> Root cause in code</span>
          <ul className={styles.codeList}>
            {e.codeLocations.map(raw => {
              const loc = parseCodeLocation(raw)
              const meta = [codeRoleText(loc.role), loc.symbol].filter(Boolean).join(' · ')
              return (
                <li key={raw} className={styles.codeItem}>
                  <code className={styles.codePlace} title={raw}>{codePlace(loc)}</code>
                  {meta && <span className={styles.muted}> {meta}</span>}
                </li>
              )
            })}
          </ul>
          <span className={styles.muted}>Checked against the source attached when the agent recorded it.</span>
        </div>
      )}

      {e.sessions.length > 0 ? (
        <ul className={styles.sessions}>
          {e.sessions.map(s => (
            <li key={s.chainId} className={styles.session}>
              <span className={styles.sessionText}>
                <span className={styles.chat} title={s.chatTitle ?? undefined}>{s.chatTitle ?? 'Untitled chat'}</span>
                {(() => {
                  const meta = [s.findingTitle, when(s.seenAt), s.sightings > 1 ? plural(s.sightings, 'sighting') : null]
                    .filter(Boolean).join(' · ')
                  return meta ? <span className={`${styles.muted} ${styles.meta}`} title={meta}>{meta}</span> : null
                })()}
              </span>
              {openChat?.isOwn(s.chainId) && (openChat.onOpen ? (
                <button type="button" className={styles.button} onClick={() => openChat.onOpen!(s.chainId)}
                  aria-label={`Open the chat ${s.chatTitle ?? s.chainId}`}>
                  <MessageSquare size={12} /> Open chat
                </button>
              ) : openChat.href ? (
                <Link className={styles.button} href={openChat.href(s.chainId)} aria-label={`Open the chat ${s.chatTitle ?? s.chainId}`}>
                  <MessageSquare size={12} /> Open chat
                </Link>
              ) : null)}
            </li>
          ))}
        </ul>
      ) : (
        <p className={styles.muted}>No live session: every chat that saw it was deleted. The finding and its proof are kept.</p>
      )}
      {e.sessionCount > e.sessions.length && (
        <p className={styles.muted}>Showing the newest {e.sessions.length} of {e.sessionCount} sessions.</p>
      )}

      {e.possibleDuplicates.length > 0 && (
        <div className={styles.duplicates}>
          <span className={styles.muted}>Possible duplicate of</span>
          <div className={styles.chips}>
            {e.possibleDuplicates.map(id => onOpenDuplicate ? (
              <button key={id} type="button" className={styles.chip} onClick={() => onOpenDuplicate(id)} title="Open this finding">
                {id}
              </button>
            ) : (
              <Link key={id} className={styles.chip} href={priorityBoardHref(projectId, { finding: id, label: 'Vulnerability' })}
                title="Open this finding on the Priority Board">
                {id}
              </Link>
            ))}
          </div>
          <span className={styles.muted}>A scanner finding on the same host and weakness; a hint for a person, never proof.</span>
        </div>
      )}
    </div>
  )
}

export default AgentEvidenceBody
