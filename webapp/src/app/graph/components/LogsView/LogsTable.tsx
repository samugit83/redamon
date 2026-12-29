'use client'

/**
 * The saved logs of a project, newest first, with a selection that feeds the zip download and the
 * delete. The delete buttons say why they are refused up front (`useRefusal('logs:delete')`), and
 * an entry still being written cannot be deleted. Both are cosmetic: the delete route decides.
 */
import { useMemo, useState } from 'react'
import { Download, Eye, Loader2, Trash2 } from 'lucide-react'
import { useRefusal } from '@/hooks/useRefusal'
import { logGroupLabel } from '@/lib/logs/groups'
import { MAX_LOG_IDS, type LogEntry, type LogStatus } from '@/lib/logs/types'
import {
  STATUS_LABELS, compareNewestFirst, entryDuration, formatBytes, formatStarted, runLabel,
} from './logsDisplay'
import styles from './LogsTable.module.css'

export const STILL_RUNNING = 'Still running: it can be deleted once it ends'

const STATUS_CLASS: Readonly<Record<LogStatus, string>> = {
  running: styles.statusRunning,
  completed: styles.statusDone,
  failed: styles.statusFailed,
  stopped: styles.statusStopped,
  interrupted: styles.statusStopped,
  unavailable: styles.statusFailed,
}

interface LogsTableProps {
  projectId: string
  /** The entries the filters let through; the table orders them itself. */
  entries: readonly LogEntry[]
  viewingId: string | null
  /** A zip or a delete is going on: the bulk buttons wait for it to end. */
  busy?: 'zip' | 'delete' | null
  /** Shown in place of rows when `entries` is empty. */
  emptyText?: string
  onView: (entry: LogEntry) => void
  onDownload: (entry: LogEntry) => void
  onZip: (ids: string[]) => void
  onDelete: (entries: LogEntry[]) => void
}

export function LogsTable({
  projectId, entries, viewingId, busy = null, emptyText = 'No saved log matches these filters.',
  onView, onDownload, onZip, onDelete,
}: LogsTableProps) {
  const deleteRefusal = useRefusal('logs:delete', projectId)?.text ?? null
  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set())

  const rows = useMemo(() => [...entries].sort(compareNewestFirst), [entries])
  // A selected entry the filters now hide, or one deleted since, takes part in nothing.
  const chosen = rows.filter((e) => selected.has(e.id))
  const deletable = chosen.filter((e) => !e.inUse)
  const allChosen = rows.length > 0 && chosen.length === rows.length
  const tooMany = chosen.length > MAX_LOG_IDS ? `At most ${MAX_LOG_IDS} logs at a time` : null

  const toggle = (id: string) => setSelected((prev) => {
    const next = new Set(prev)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    return next
  })
  const toggleAll = () => setSelected(allChosen ? new Set() : new Set(rows.map((e) => e.id)))

  const running = chosen.length - deletable.length
  let bulkDeleteTitle = 'Delete the selected logs'
  if (deleteRefusal) bulkDeleteTitle = deleteRefusal
  else if (tooMany) bulkDeleteTitle = tooMany
  else if (chosen.length > 0 && deletable.length === 0) bulkDeleteTitle = 'Every selected log is still running'
  else if (running > 0) bulkDeleteTitle = `Delete the selected logs; ${running} still running ${running === 1 ? 'is' : 'are'} left out`

  return (
    <div className={styles.wrap}>
      <div className={styles.bulkBar} role="toolbar" aria-label="Selected logs">
        <span className={styles.selectionNote}>
          {chosen.length > 0 ? `${chosen.length} selected` : 'Select logs to download or delete them together'}
        </span>
        <button
          type="button"
          className={styles.bulkButton}
          disabled={chosen.length === 0 || !!tooMany || busy !== null}
          title={tooMany ?? 'Download the selected logs as one .zip'}
          onClick={() => onZip(chosen.map((e) => e.id))}
        >
          {busy === 'zip' ? <Loader2 size={12} className={styles.spinner} /> : <Download size={12} />}
          <span>Download selected (.zip)</span>
        </button>
        <button
          type="button"
          className={`${styles.bulkButton} ${styles.bulkDanger}`}
          disabled={!!deleteRefusal || !!tooMany || deletable.length === 0 || busy !== null}
          title={bulkDeleteTitle}
          onClick={() => onDelete(deletable)}
        >
          {busy === 'delete' ? <Loader2 size={12} className={styles.spinner} /> : <Trash2 size={12} />}
          <span>Delete selected</span>
        </button>
      </div>

      <div className={styles.scroll}>
        <table className={styles.table} aria-label="Saved logs">
          <thead>
            <tr>
              <th className={styles.checkCol}>
                <input
                  type="checkbox"
                  aria-label="Select every log shown"
                  checked={allChosen}
                  disabled={rows.length === 0}
                  ref={(el) => { if (el) el.indeterminate = chosen.length > 0 && !allChosen }}
                  onChange={toggleAll}
                />
              </th>
              <th scope="col">Started</th>
              <th scope="col">Group</th>
              <th scope="col">Run / chat</th>
              <th scope="col">By</th>
              <th scope="col">Status</th>
              <th scope="col" className={styles.num}>Duration</th>
              <th scope="col" className={styles.num}>Size</th>
              <th scope="col" className={styles.num}>Lines</th>
              <th scope="col"><span className={styles.srOnly}>Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={10} className={styles.empty}>{emptyText}</td>
              </tr>
            ) : rows.map((entry) => {
              const label = runLabel(entry)
              const deleteTitle = deleteRefusal ?? (entry.inUse ? STILL_RUNNING : 'Delete this log')
              return (
                <tr
                  key={entry.id}
                  data-log-id={entry.id}
                  className={`${selected.has(entry.id) ? styles.rowSelected : ''} ${entry.id === viewingId ? styles.rowViewing : ''}`}
                >
                  <td className={styles.checkCol}>
                    <input
                      type="checkbox"
                      aria-label={`Select ${logGroupLabel(entry.group)} ${label}`}
                      checked={selected.has(entry.id)}
                      onChange={() => toggle(entry.id)}
                    />
                  </td>
                  <td className={styles.muted}>{formatStarted(entry.startedAt)}</td>
                  <td>{logGroupLabel(entry.group)}</td>
                  <td className={styles.runCell} title={entry.stem}>{label}</td>
                  <td>{entry.by ?? <span className={styles.muted}>—</span>}</td>
                  <td>
                    {entry.status
                      ? <span className={`${styles.status} ${STATUS_CLASS[entry.status]}`}>{STATUS_LABELS[entry.status]}</span>
                      : <span className={styles.muted}>—</span>}
                    {entry.truncated && (
                      <span className={styles.capped} title="The writer stopped at its size cap: the rest of the run is not in this log">capped</span>
                    )}
                  </td>
                  <td className={`${styles.num} ${styles.muted}`}>{entryDuration(entry)}</td>
                  <td className={styles.num}>{formatBytes(entry.bytes)}</td>
                  <td className={styles.num}>{entry.lines === null ? <span className={styles.muted}>—</span> : entry.lines.toLocaleString()}</td>
                  <td>
                    <div className={styles.actions}>
                      <button
                        type="button"
                        className={styles.iconBtn}
                        aria-label={`View ${logGroupLabel(entry.group)} ${label}`}
                        aria-pressed={entry.id === viewingId}
                        title="View"
                        onClick={() => onView(entry)}
                      >
                        <Eye size={13} />
                      </button>
                      <button
                        type="button"
                        className={styles.iconBtn}
                        aria-label={`Download ${logGroupLabel(entry.group)} ${label}`}
                        title="Download the log file"
                        onClick={() => onDownload(entry)}
                      >
                        <Download size={13} />
                      </button>
                      <button
                        type="button"
                        className={`${styles.iconBtn} ${styles.dangerBtn}`}
                        aria-label={`Delete ${logGroupLabel(entry.group)} ${label}`}
                        title={deleteTitle}
                        disabled={!!deleteRefusal || entry.inUse || busy !== null}
                        onClick={() => onDelete([entry])}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
