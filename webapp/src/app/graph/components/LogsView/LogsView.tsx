'use client'

/**
 * The Logs tab of /graph (LOGS_MANAGEMENT §7.3, D2): the project's saved scan, agent, triage and
 * CodeFix logs, with filters, the disk they take, a zip of a selection, a delete, and a viewer.
 * The tab shows only to whoever may read them (ViewTabs), but that is cosmetic: every call here is
 * decided by its route, and a refusal is shown as the route words it.
 */
import { useEffect, useMemo, useRef, useState } from 'react'
import { RefreshCw, ScrollText, Settings } from 'lucide-react'
import { CopyButton, useAlertModal, useToast, WikiInfoButton } from '@/components/ui'
import { readApiError, toApiError } from '@/lib/apiError'
import { ALL_LOG_GROUPS, logGroupLabel } from '@/lib/logs/groups'
import {
  LOG_STATUSES, type LogEntry, type LogGroup, type LogRefusal, type LogRefusalReason, type LogStatus,
  type LogsDeleteResult,
} from '@/lib/logs/types'
import { LogsSettingsPanel } from './LogsSettingsPanel'
import { LogsTable } from './LogsTable'
import { LogViewer } from './LogViewer'
import {
  STATUS_LABELS, TIME_WINDOWS, entryUrl, formatBytes, logsUrl, projectDiskPath, runLabel, withinWindow,
  type TimeWindow,
} from './logsDisplay'
import { useProjectLogs } from './useProjectLogs'
import styles from './LogsView.module.css'

type StatusFilter = LogStatus | 'unknown' | 'all'

const REFUSAL_WORDS: Readonly<Record<LogRefusalReason, string>> = {
  log_in_use: 'still running',
  not_found: 'not found (already deleted, or not one you may read)',
  invalid_id: 'not a valid log id',
  io_error: 'the server could not remove its files',
}

export function refusalSummary(refused: readonly LogRefusal[]): string {
  const counts = new Map<LogRefusalReason, number>()
  for (const r of refused) counts.set(r.reason, (counts.get(r.reason) ?? 0) + 1)
  const parts = [...counts].map(([reason, n]) => `${n} ${REFUSAL_WORDS[reason] ?? reason}`)
  return `${refused.length} ${refused.length === 1 ? 'log was' : 'logs were'} not deleted: ${parts.join('; ')}.`
}

/**
 * Fetch an attachment and hand it to the browser: the error text, or null. Aborted with the view,
 * so a download the person left behind never starts later; an aborted one reports nothing, there
 * being nobody left to tell.
 */
async function saveAttachment(
  url: string, init: RequestInit, fallbackName: string, failed: string, signal: AbortSignal,
): Promise<string | null> {
  try {
    const res = await fetch(url, { ...init, signal })
    if (!res.ok) return signal.aborted ? null : (await readApiError(res, failed)).message
    const blob = await res.blob()
    if (signal.aborted) return null
    const named = /filename="([^"]+)"/i.exec(res.headers.get('content-disposition') || '')
    const href = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = href
    a.download = named ? named[1] : fallbackName
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(href), 1000)
    return null
  } catch (err) {
    return signal.aborted ? null : toApiError(err, failed).message
  }
}

const plural = (n: number, one: string, many: string) => `${n.toLocaleString()} ${n === 1 ? one : many}`

interface LogsViewProps {
  projectId: string
  /**
   * The entry a `?view=logs&log=` link named (`id` null when it named none or a malformed one).
   * A new object each time a link is followed, so following the same link again opens it again.
   */
  initialLog?: { id: string | null } | null
}

export function LogsView({ projectId, initialLog = null }: LogsViewProps) {
  const { logs, error, loading, fetchedAt, refresh } = useProjectLogs(projectId)
  const { alertError, alertWarning, dangerConfirm } = useAlertModal()
  const toast = useToast()

  const [group, setGroup] = useState<LogGroup | 'all'>('all')
  const [search, setSearch] = useState('')
  const [timeWindow, setTimeWindow] = useState<TimeWindow>('all')
  const [status, setStatus] = useState<StatusFilter>('all')
  const [viewingId, setViewingId] = useState<string | null>(null)
  const [busy, setBusy] = useState<'zip' | 'delete' | null>(null)
  const [settingsOpen, setSettingsOpen] = useState(false)

  // Aborts the downloads in flight when the view goes (another tab, another page).
  const lifetime = useRef<AbortController | null>(null)
  useEffect(() => {
    const ctrl = new AbortController()
    lifetime.current = ctrl
    return () => ctrl.abort()
  }, [])

  // A followed link opens its entry once the list it names has loaded; an id the list does not
  // hold just leaves the tab open.
  const [linkApplied, setLinkApplied] = useState<LogsViewProps['initialLog']>(null)
  if (logs && initialLog && initialLog !== linkApplied) {
    setLinkApplied(initialLog)
    if (initialLog.id && logs.entries.some((e) => e.id === initialLog.id)) setViewingId(initialLog.id)
  }

  const entries = useMemo(() => logs?.entries ?? [], [logs])
  const groupCounts = useMemo(() => {
    const counts = new Map<LogGroup, number>()
    for (const e of entries) counts.set(e.group, (counts.get(e.group) ?? 0) + 1)
    return counts
  }, [entries])

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase()
    return entries.filter((e) => {
      if (group !== 'all' && e.group !== group) return false
      if (status === 'unknown' ? e.status !== null : status !== 'all' && e.status !== status) return false
      if (!withinWindow(e, timeWindow, fetchedAt)) return false
      if (!query) return true
      return [e.id, logGroupLabel(e.group), runLabel(e), e.title, e.runId, e.kind, e.by]
        .some((v) => typeof v === 'string' && v.toLowerCase().includes(query))
    })
  }, [entries, group, status, timeWindow, search, fetchedAt])

  const viewing = viewingId ? entries.find((e) => e.id === viewingId) ?? null : null

  const download = async (entry: LogEntry, bundle = false) => {
    const signal = lifetime.current?.signal
    if (!signal) return
    const name = bundle ? `${entry.group}_${entry.stem}.zip` : `${entry.stem}.log`
    const failure = await saveAttachment(
      `${entryUrl(projectId, entry)}/download?bundle=${bundle ? 1 : 0}`, {}, name, 'Could not download the log', signal,
    )
    if (failure) void alertError(failure, 'Download failed')
  }

  const zip = async (ids: string[]) => {
    const signal = lifetime.current?.signal
    if (!signal) return
    setBusy('zip')
    try {
      const failure = await saveAttachment(
        `${logsUrl(projectId)}/zip`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ids }) },
        `logs_${projectId}.zip`, 'Could not build the logs archive', signal,
      )
      if (failure) void alertError(failure, 'Download failed')
    } finally {
      setBusy(null)
    }
  }

  const remove = async (targets: LogEntry[]) => {
    if (targets.length === 0) return
    const ok = await dangerConfirm(
      `Delete ${plural(targets.length, 'log', 'logs')}? Their files are removed from the server's logs folder, `
        + 'and the record of who ran what goes with them. This cannot be undone.',
      'Delete logs',
      { confirmLabel: 'Delete' },
    )
    if (!ok) return
    setBusy('delete')
    try {
      const res = await fetch(logsUrl(projectId), {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids: targets.map((e) => e.id) }),
      })
      if (!res.ok) {
        void alertError((await readApiError(res, 'Could not delete the logs')).message, 'Delete failed')
        return
      }
      const result = await res.json() as LogsDeleteResult
      if (result.deleted.length > 0) toast.success(`Deleted ${plural(result.deleted.length, 'log', 'logs')}.`)
      if (result.refused.length > 0) void alertWarning(refusalSummary(result.refused), 'Some logs were not deleted')
      if (viewingId && result.deleted.includes(viewingId)) setViewingId(null)
    } catch (err) {
      void alertError(toApiError(err, 'Could not delete the logs').message, 'Delete failed')
    } finally {
      setBusy(null)
      void refresh()
    }
  }

  const diskPath = projectDiskPath(projectId)

  return (
    <div className={styles.wrap}>
      <div className={styles.header}>
        <div className={styles.chips} role="group" aria-label="Log group">
          <button type="button" aria-pressed={group === 'all'}
            className={`chip chipClickable ${group === 'all' ? 'chipSelected' : ''}`} onClick={() => setGroup('all')}>
            All <span className={styles.chipCount}>{entries.length}</span>
          </button>
          {ALL_LOG_GROUPS.map((g) => (
            <button key={g} type="button" aria-pressed={group === g}
              className={`chip chipClickable ${group === g ? 'chipSelected' : ''}`} onClick={() => setGroup(g)}>
              {logGroupLabel(g)} <span className={styles.chipCount}>{groupCounts.get(g) ?? 0}</span>
            </button>
          ))}
        </div>

        <div className={styles.filters}>
          <div className={`searchInput ${styles.search}`}>
            <input
              type="search"
              className="searchInputField"
              placeholder="Search logs"
              aria-label="Search logs"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select className="select" aria-label="Started" value={timeWindow} onChange={(e) => setTimeWindow(e.target.value as TimeWindow)}>
            {TIME_WINDOWS.map((w) => <option key={w.value} value={w.value}>{w.label}</option>)}
          </select>
          <select className="select" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value as StatusFilter)}>
            <option value="all">Any status</option>
            {LOG_STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABELS[s]}</option>)}
            <option value="unknown">Unknown</option>
          </select>
          {logs && (
            <span className={styles.usage} title="Every byte of this project's logs, entries you cannot read included">
              {formatBytes(logs.usageBytes)} on disk · {plural(entries.length, 'entry', 'entries')}
            </span>
          )}
          <button type="button" className={styles.refresh} onClick={() => { void refresh() }}
            aria-label="Refresh the list" title="Refresh the list">
            <RefreshCw size={13} />
          </button>
          <button type="button" className={styles.refresh} onClick={() => setSettingsOpen((open) => !open)}
            aria-label="Logging settings" title="What this project saves, at which level, for how long" aria-expanded={settingsOpen}>
            <Settings size={13} />
          </button>
          <WikiInfoButton target="Logs" title="Open the Logs wiki page" />
        </div>

        <div className={styles.disk}>
          <span>On disk:</span>
          <code className={styles.diskPath}>{diskPath}</code>
          <CopyButton text={diskPath} title="Copy the folder path" />
        </div>
      </div>

      {logs && !logs.available && (
        <p className={styles.notice} role="status">
          The log archive is not available on this server: new scan logs are not being saved.
        </p>
      )}
      {error && (
        <div className={styles.error} role="alert">
          <span>{error}</span>
          <button type="button" className={styles.retry} onClick={() => { void refresh() }}>Retry</button>
        </div>
      )}

      {loading ? (
        <div className={styles.placeholder}>Loading the logs…</div>
      ) : !logs ? null : entries.length === 0 ? (
        <div className={styles.emptyState}>
          <ScrollText size={28} />
          <p className={styles.emptyTitle}>No saved logs yet</p>
          <p className={styles.emptyText}>
            From now on every scan, agent chat, triage and CodeFix run of this project saves its log here.
            Scans and chats run before log saving was added have no saved log.
          </p>
        </div>
      ) : (
        <div className={styles.split}>
          <div className={styles.tablePane}>
            <LogsTable
              projectId={projectId}
              entries={filtered}
              viewingId={viewing?.id ?? null}
              busy={busy}
              onView={(e) => setViewingId((id) => (id === e.id ? null : e.id))}
              onDownload={(e) => { void download(e) }}
              onZip={(ids) => { void zip(ids) }}
              onDelete={(targets) => { void remove(targets) }}
            />
          </div>
          {viewing && (
            <div className={styles.viewerPane}>
              <LogViewer
                key={`${projectId}/${viewing.id}`}
                projectId={projectId}
                entry={viewing}
                onClose={() => setViewingId(null)}
                onDownload={(e, bundle) => { void download(e, bundle) }}
              />
            </div>
          )}
        </div>
      )}

      {settingsOpen && <LogsSettingsPanel projectId={projectId} onClose={() => setSettingsOpen(false)} />}
    </div>
  )
}
