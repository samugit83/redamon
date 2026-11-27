'use client'

import { memo, useMemo } from 'react'
import { Check, CircleDashed, History, X } from 'lucide-react'
import { DiffLine } from '../DiffViewer/DiffLine'
import { FileHeader } from '../DiffViewer/FileHeader'
import {
  fileChangesOf,
  type FileChangeBlock,
  type FileChangeBlockStatus,
  type Remediation,
} from '@/lib/cypherfix-types'
import styles from './RemediationDetail.module.css'

interface ReviewHistorySectionProps {
  remediation: Remediation
}

/** `pending` reads "Not reviewed": the run ended before anyone decided, or approval was off. */
const STATUS_LABELS: Record<FileChangeBlockStatus, string> = {
  accepted: 'Accepted',
  rejected: 'Rejected',
  pending: 'Not reviewed',
}

const STATUS_CLASSES: Record<FileChangeBlockStatus, string> = {
  accepted: styles.historyAccepted,
  rejected: styles.historyRejected,
  pending: styles.historyPending,
}

function StatusIcon({ status }: { status: FileChangeBlockStatus }) {
  if (status === 'accepted') return <Check size={12} />
  if (status === 'rejected') return <X size={12} />
  return <CircleDashed size={12} />
}

function codeLines(code: string): string[] {
  return code === '' ? [] : code.split('\n')
}

const HistoryBlock = memo(function HistoryBlock({ block }: { block: FileChangeBlock }) {
  const first = block.startLine ?? 1
  const range = block.startLine !== undefined
    ? `Lines ${block.startLine}-${block.endLine ?? block.startLine}`
    : null
  return (
    <div className={styles.historyBlock}>
      <div className={styles.historyBlockBar}>
        <span className={`${styles.historyStatus} ${STATUS_CLASSES[block.status]}`}>
          <StatusIcon status={block.status} />
          {STATUS_LABELS[block.status]}
        </span>
        {range && <span className={styles.historyLines}>{range}</span>}
        {block.description && <span className={styles.historyDescription}>{block.description}</span>}
      </div>
      <div className={styles.historyDiff}>
        {codeLines(block.oldCode).map((line, i) => (
          <DiffLine key={`old-${i}`} lineNumber={first + i} content={line} type="deletion" />
        ))}
        {codeLines(block.newCode).map((line, i) => (
          <DiffLine key={`new-${i}`} lineNumber={first + i} content={line} type="addition" />
        ))}
      </div>
    </div>
  )
})

/**
 * What the last CodeFix run proposed and what became of each block, read-only.
 * Written on every ending of a run (CypherFix bug 8), so it survives a reload.
 */
export const ReviewHistorySection = memo(function ReviewHistorySection({ remediation }: ReviewHistorySectionProps) {
  const files = useMemo(() => fileChangesOf(remediation.fileChanges), [remediation.fileChanges])
  if (files.length === 0) return null

  const blocks = files.flatMap((file) => file.blocks)
  const omitted = files.reduce((sum, file) => sum + (file.omittedBlocks ?? 0), 0)
  const proposed = blocks.length + omitted
  const count = (status: FileChangeBlockStatus) => blocks.filter((b) => b.status === status).length
  const fileWord = files.length === 1 ? 'file' : 'files'
  const blockWord = proposed === 1 ? 'block' : 'blocks'

  return (
    <div className={styles.section}>
      <h4 className={styles.sectionTitle}>
        <History size={14} />
        Review history
      </h4>
      <p className={styles.historySummary}>
        {`${proposed} ${blockWord} proposed in ${files.length} ${fileWord}: `}
        {`${count('accepted')} accepted, ${count('rejected')} rejected, ${count('pending')} not reviewed`}
        {omitted > 0 && `, ${omitted} not kept (the history keeps accepted and newer blocks first)`}
      </p>
      {files.map((file, i) => (
        <div key={`${file.filePath}-${i}`} className={styles.historyFile}>
          <FileHeader filePath={file.filePath || 'Unnamed file'} language={file.language || 'text'} />
          {file.blocks.map((block, j) => (
            // Two blocks may share an id (an old row, a provider's reuse): the position keeps keys unique.
            <HistoryBlock key={`${block.id}-${j}`} block={block} />
          ))}
          {(file.omittedBlocks ?? 0) > 0 && (
            <p className={styles.historyOmitted}>
              {file.omittedBlocks === 1
                ? '1 more block in this file was not kept.'
                : `${file.omittedBlocks} more blocks in this file were not kept.`}
            </p>
          )}
        </div>
      ))}
    </div>
  )
})
