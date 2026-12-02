'use client'

import { memo, useMemo, useState } from 'react'
import type { AiFinding } from '@/lib/aiAttackSurface'
import { UpdatedAtCell, UpdatedAtTh, sortByUpdatedAt, useUpdatedAtSortDir } from '@/app/graph/components/RedZoneTables/updatedAt'
import { NodeIdCell, NodeIdTh } from '@/app/graph/components/RedZoneTables/nodeId'
import styles from './page.module.css'

/** Rows added per "Show more": a run can record up to 2,000 findings, each with its evidence. */
export const FINDINGS_PAGE_SIZE = 50

function sevColor(sev: string): string {
  return { critical: '#dc2626', high: '#ef4444', medium: '#f59e0b', low: '#3b82f6', info: '#9ca3af' }[sev] || '#9ca3af'
}

/**
 * The AI Gauntlet findings, newest first, a page at a time (AAS-5).
 *
 * Memoized on its own props: the page re-renders on every line a running tool streams, and the
 * findings change only when a run finishes. The sort covers every finding and the paging its
 * result, so the first page is always the newest (or oldest) of all of them.
 */
export const FindingsTable = memo(function FindingsTable({ findings, projectId }: {
  findings: AiFinding[]
  projectId: string | null | undefined
}) {
  const { sortDir, toggleSort } = useUpdatedAtSortDir()
  const [limit, setLimit] = useState(FINDINGS_PAGE_SIZE)
  const sorted = useMemo(() => sortByUpdatedAt(findings, sortDir), [findings, sortDir])
  const shown = useMemo(() => sorted.slice(0, limit), [sorted, limit])

  if (findings.length === 0) return null
  return (
    <>
      <table className={styles.table}>
        <thead>
          <tr>
            <NodeIdTh />
            <th>Tool</th><th>OWASP</th><th>Attack</th><th>Target</th>
            <th>ASR</th><th>Trials</th><th>Severity</th><th>Evidence</th><th>Report</th>
            <UpdatedAtTh dir={sortDir} onToggle={toggleSort} />
          </tr>
        </thead>
        <tbody>
          {shown.map((f) => (
            <tr key={f.id}>
              <td><NodeIdCell value={f.nodeId} /></td>
              <td>{f.source}</td>
              <td>{f.owaspLlmId}</td>
              <td>{f.payloadClass}</td>
              <td className={styles.tgt}>{f.target}{f.endpointPath || ''}</td>
              <td><strong>{f.asr != null ? `${Math.round(f.asr * 100)}%` : '-'}</strong></td>
              <td>{f.trials ?? '-'}</td>
              <td><span className={styles.sevDot} style={{ background: sevColor(f.severity) }} />{f.severity}</td>
              <td className={styles.ev}>{f.evidence}</td>
              <td>{f.transcriptRef && projectId
                ? <a href={`/api/ai-attack-surface/${projectId}/transcript?ref=${encodeURIComponent(f.transcriptRef)}`}
                     target="_blank" rel="noopener noreferrer">view</a>
                : '-'}</td>
              <td><UpdatedAtCell value={(f as { updatedAt?: unknown }).updatedAt} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {shown.length < sorted.length && (
        <div className={styles.moreBar}>
          <button type="button" className={styles.moreBtn} onClick={() => setLimit(l => l + FINDINGS_PAGE_SIZE)}>
            Showing {shown.length} of {sorted.length} - Show more
          </button>
        </div>
      )}
    </>
  )
})
