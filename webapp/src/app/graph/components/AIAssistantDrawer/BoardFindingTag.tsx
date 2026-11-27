'use client'

/**
 * "Added to the Priority Board": a finding of this run became, or was seen
 * again as, one of the agent's own vulnerabilities. A small tag in the
 * timeline that opens the board row; live only, since the board itself holds
 * the finding.
 *
 * The title is the writer's cleaned one (secrets masked), still agent- and
 * target-influenced text: React renders it as text.
 */

import Link from 'next/link'
import { ListChecks, ShieldCheck } from 'lucide-react'
import { priorityBoardHref } from '@/app/graph/deepLinks'
import type { BoardFindingItem } from './AgentTimeline'
import styles from './BoardFindingTag.module.css'

export function BoardFindingTag({ item }: { item: BoardFindingItem }) {
  const href = priorityBoardHref(item.projectId, { finding: item.findingId, label: 'Vulnerability' })
  return (
    <div className={styles.tag} data-testid="board-finding-tag">
      {item.proven ? <ShieldCheck size={12} className={styles.icon} /> : <ListChecks size={12} className={styles.icon} />}
      <span className={styles.text}>
        {item.created ? 'Added to the Priority Board' : 'Seen again on the Priority Board'}
        {item.proven ? ', demonstrated' : ''}: <span className={styles.title}>{item.title || item.findingId}</span>
        {/* A new finding holds this sighting's severity; a re-sighting's may be lower than the finding's. */}
        <span className={styles.severity}>
          {' · '}{item.created ? item.sightingSeverity : `this sighting: ${item.sightingSeverity}`}
        </span>
      </span>
      {item.projectId && item.findingId && (
        <Link className={styles.link} href={href}>Open</Link>
      )}
    </div>
  )
}

export default BoardFindingTag
