'use client'

/**
 * One saved log's text. It opens on the log's last lines (`?tail=`); earlier lines load through
 * byte offsets on demand; an entry still being written is followed by polling `?offset=` from
 * where the held text ends (`X-Log-Next-Offset`) every 3 s, until the list says it ended. What it
 * holds is capped, oldest lines first, and it says when it cut.
 *
 * Mounted once per entry (LogsView keys it by id), so nothing here survives a switch of entry.
 */
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Archive, Download, Loader2, X } from 'lucide-react'
import { CopyButton } from '@/components/ui'
import { ApiError, errorMessage, readApiError } from '@/lib/apiError'
import { isScanLogGroup, logGroupLabel } from '@/lib/logs/groups'
import { LOG_NEXT_OFFSET_HEADER, MAX_TAIL_LINES, type LogEntry } from '@/lib/logs/types'
import { PagedLogLines, lineLevel, type LogLineData, type LogLineLevel } from './LogLines'
import { DETAIL_LABELS, STATUS_LABELS, entryDiskPath, entryUrl, isEntryLive, runLabel } from './logsDisplay'
import styles from './LogViewer.module.css'

export const TAIL_POLL_MS = 3_000
export const VIEWER_MAX_LINES = 20_000
const EARLIER_BYTES = 1024 * 1024
const FAILED = 'Could not read the log'
const OFFSET = /^\d{1,16}$/
const NEWLINE = 0x0a
const decoder = new TextDecoder()

// The archiver writes each scan line after its Docker timestamp (nanoseconds, UTC).
const DOCKER_STAMP = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z(?: (.*))?$/

const LEVELS: readonly { value: LogLineLevel | 'all'; label: string }[] = [
  { value: 'all', label: 'All levels' },
  { value: 'error', label: 'Errors' },
  { value: 'warning', label: 'Warnings' },
  { value: 'success', label: 'Success' },
  { value: 'action', label: 'Actions' },
  { value: 'info', label: 'Info' },
]

interface Held {
  status: 'ready'
  lines: LogLineData[]
  /** The byte offset the first held line starts at; null once lines were dropped from the front. */
  start: number | null
  /** The byte offset the held text ends at: where the tail reads on from. */
  next: number
  /** Lines were left out to stay within the cap. */
  cut: boolean
  /** The file was rotated or truncated under the viewer, which then started again from its tail. */
  restarted: boolean
}

type Load = { status: 'loading' } | { status: 'error'; message: string } | Held

function toLines(text: string, scan: boolean): LogLineData[] {
  const parts = text.split('\n')
  if (parts[parts.length - 1] === '') parts.pop()
  return parts.map((raw) => {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw
    const stamped = scan ? DOCKER_STAMP.exec(line) : null
    if (stamped) {
      const message = stamped[3] ?? ''
      // Milliseconds are all a Date takes.
      return { timestamp: `${stamped[1]}${(stamped[2] ?? '').slice(0, 4)}Z`, log: message, level: lineLevel(message) }
    }
    return { timestamp: null, log: line, level: lineLevel(line) }
  })
}

async function readChunk(url: string, signal: AbortSignal): Promise<{ bytes: Uint8Array; next: number }> {
  const res = await fetch(url, { signal, cache: 'no-store' })
  if (!res.ok) throw await readApiError(res, FAILED)
  const bytes = new Uint8Array(await res.arrayBuffer())
  const next = res.headers.get(LOG_NEXT_OFFSET_HEADER)
  if (!next || !OFFSET.test(next)) {
    throw new ApiError({ reason: 'The log answer did not say where its text ends', status: res.status, code: 'missing_offset' })
  }
  return { bytes, next: Number(next) }
}

/** Keep the newest `max` lines; dropping any loses the byte offset of the first one. */
function capped(held: Held, lines: LogLineData[], max: number): Held {
  if (lines.length <= max) return { ...held, lines }
  return { ...held, lines: lines.slice(lines.length - max), start: null, cut: true }
}

interface LogViewerProps {
  projectId: string
  entry: LogEntry
  onClose: () => void
  onDownload: (entry: LogEntry, bundle: boolean) => void
  /** The most lines held at once. */
  maxLines?: number
}

export function LogViewer({ projectId, entry, onClose, onDownload, maxLines = VIEWER_MAX_LINES }: LogViewerProps) {
  const headingId = useId()
  const url = entryUrl(projectId, entry)
  const scan = isScanLogGroup(entry.group)
  const live = isEntryLive(entry)

  const [load, setLoad] = useState<Load>({ status: 'loading' })
  const [followError, setFollowError] = useState<string | null>(null)
  const [earlier, setEarlier] = useState<{ busy: boolean; error: string | null }>({ busy: false, error: null })
  // Once earlier text was loaded from the file every held line is drawn: the loaded lines are the
  // oldest, and a page of the newest would leave them, and everything between, undrawn.
  const [drawAll, setDrawAll] = useState(false)
  const [search, setSearch] = useState('')
  const [level, setLevel] = useState<LogLineLevel | 'all'>('all')

  // The timers and the "load earlier" click read the held text through this, not a stale closure.
  const loadRef = useRef<Load>(load)
  useLayoutEffect(() => { loadRef.current = load })
  // Aborted on unmount: what the "load earlier" click reads with.
  const lifetime = useRef<AbortController | null>(null)

  const box = useRef<HTMLDivElement>(null)
  const atBottom = useRef(true)
  // How far the view's top is from the end of the text: kept while earlier lines are prepended,
  // so the lines being read stay where they were.
  const anchor = useRef<number | null>(null)

  const readTail = useCallback(async (signal: AbortSignal, restarted: boolean) => {
    const { bytes, next } = await readChunk(`${url}?tail=${MAX_TAIL_LINES}`, signal)
    if (signal.aborted) return
    // An offset smaller than the text it ends can only be a broken answer: nothing earlier to read.
    const start = Math.max(0, next - bytes.length)
    const base: Held = { status: 'ready', lines: [], start, next, cut: false, restarted }
    atBottom.current = true
    setLoad(capped(base, toLines(decoder.decode(bytes), scan), maxLines))
  }, [url, scan, maxLines])

  useEffect(() => {
    const ctrl = new AbortController()
    lifetime.current = ctrl
    const open = async () => {
      try {
        await readTail(ctrl.signal, false)
      } catch (err) {
        if (!ctrl.signal.aborted) setLoad({ status: 'error', message: errorMessage(err, FAILED) })
      }
    }
    void open()
    return () => ctrl.abort()
  }, [readTail])

  // A running entry whose first read failed (the orchestrator restarting, say) is tried again on the
  // poll's own cadence while it runs, so following it never silently stops before it began.
  const failed = load.status === 'error'
  useEffect(() => {
    if (!failed || !live) return undefined
    const ctrl = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    const retry = async () => {
      try {
        await readTail(ctrl.signal, false)
      } catch (err) {
        if (ctrl.signal.aborted) return
        setLoad({ status: 'error', message: errorMessage(err, FAILED) })
        timer = setTimeout(retry, TAIL_POLL_MS)
      }
    }
    timer = setTimeout(retry, TAIL_POLL_MS)
    return () => {
      ctrl.abort()
      clearTimeout(timer)
    }
  }, [failed, live, readTail])

  /** Read on from where the held text ends; an empty answer checks whether the file was rotated. */
  const readOn = useCallback(async (signal: AbortSignal) => {
    const current = loadRef.current
    if (current.status !== 'ready') return
    const { bytes, next } = await readChunk(`${url}?offset=${current.next}`, signal)
    if (signal.aborted) return
    if (bytes.length === 0) {
      // A rotated or truncated file now ends before where this one did; an unchanged one where it did.
      const probe = await readChunk(`${url}?tail=1`, signal)
      if (!signal.aborted && probe.next < current.next) await readTail(signal, true)
      return
    }
    const more = toLines(decoder.decode(bytes), scan)
    setLoad((prev) => (prev.status === 'ready' && prev.next === current.next
      ? capped({ ...prev, next }, prev.lines.concat(more), maxLines)
      : prev))
  }, [url, scan, maxLines, readTail])

  const ready = load.status === 'ready'
  useEffect(() => {
    if (!live || !ready) return undefined
    const ctrl = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    const tick = async () => {
      try {
        await readOn(ctrl.signal)
        if (!ctrl.signal.aborted) setFollowError(null)
      } catch (err) {
        if (!ctrl.signal.aborted) setFollowError(errorMessage(err, FAILED))
      }
      if (!ctrl.signal.aborted) timer = setTimeout(tick, TAIL_POLL_MS)
    }
    timer = setTimeout(tick, TAIL_POLL_MS)
    return () => {
      ctrl.abort()
      clearTimeout(timer)
    }
  }, [live, ready, readOn])

  // The lines written between the last poll and the end: read once when the list says it ended.
  const followed = useRef(false)
  useEffect(() => {
    if (!ready) return undefined
    if (live) {
      followed.current = true
      return undefined
    }
    if (!followed.current) return undefined
    followed.current = false
    const ctrl = new AbortController()
    const finish = async () => {
      try {
        await readOn(ctrl.signal)
      } catch (err) {
        if (!ctrl.signal.aborted) setFollowError(errorMessage(err, FAILED))
      }
    }
    void finish()
    return () => ctrl.abort()
  }, [live, ready, readOn])

  const loadEarlier = useCallback(async () => {
    const current = loadRef.current
    const signal = lifetime.current?.signal
    if (current.status !== 'ready' || !current.start || !signal || current.lines.length >= maxLines) return
    const from = Math.max(0, current.start - EARLIER_BYTES)
    setEarlier({ busy: true, error: null })
    try {
      const { bytes } = await readChunk(`${url}?offset=${from}&limit=${current.start - from}`, signal)
      if (signal.aborted) return
      // A range that starts inside a line: its first, partial line is left for the next click.
      let body = bytes
      let start = from
      const newline = from > 0 ? bytes.indexOf(NEWLINE) : -1
      if (newline >= 0) {
        body = bytes.subarray(newline + 1)
        start = from + newline + 1
      }
      const more = toLines(decoder.decode(body), scan)
      const el = box.current
      anchor.current = el ? el.scrollHeight - el.scrollTop : null
      setLoad((prev) => {
        if (prev.status !== 'ready' || prev.start !== current.start) return prev
        const room = maxLines - prev.lines.length
        if (more.length <= room) return { ...prev, lines: more.concat(prev.lines), start }
        return { ...prev, lines: more.slice(more.length - room).concat(prev.lines), start: null, cut: true }
      })
      setDrawAll(true)
      setEarlier({ busy: false, error: null })
    } catch (err) {
      if (!signal.aborted) setEarlier({ busy: false, error: errorMessage(err, FAILED) })
    }
  }, [url, scan, maxLines])

  const lines = load.status === 'ready' ? load.lines : null
  useLayoutEffect(() => {
    const el = box.current
    if (!el || !lines) return
    if (anchor.current !== null) {
      el.scrollTop = el.scrollHeight - anchor.current
      anchor.current = null
    } else if (atBottom.current) {
      el.scrollTop = el.scrollHeight
    }
  }, [lines])

  const onScroll = () => {
    const el = box.current
    if (el) atBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < 50
  }

  const visible = useMemo(() => {
    if (!lines) return []
    const query = search.trim().toLowerCase()
    if (!query && level === 'all') return lines
    return lines.filter((l) => (level === 'all' || l.level === level) && (!query || l.log.toLowerCase().includes(query)))
  }, [lines, search, level])


  const diskPath = entryDiskPath(projectId, entry)
  const title = `${logGroupLabel(entry.group)} · ${runLabel(entry)}`
  const state = live ? 'Following' : entry.status ? STATUS_LABELS[entry.status] : null

  return (
    <section className={styles.viewer} aria-labelledby={headingId}>
      <header className={styles.head}>
        <h3 id={headingId} className={styles.title} title={entry.stem}>{title}</h3>
        {state && <span className={`${styles.state} ${live ? styles.stateLive : ''}`}>{state}</span>}
        <div className={styles.headActions}>
          <button type="button" className={styles.iconBtn} onClick={() => onDownload(entry, false)}
            aria-label="Download this log" title="Download the log file">
            <Download size={14} />
          </button>
          <button type="button" className={styles.iconBtn} onClick={() => onDownload(entry, true)}
            aria-label="Download this log with its detail (.zip)"
            title="Download a .zip of the entry: its files, its redacted detail and its artifacts">
            <Archive size={14} />
          </button>
          <button type="button" className={styles.iconBtn} onClick={onClose} aria-label="Close the log viewer" title="Close">
            <X size={14} />
          </button>
        </div>
      </header>

      <div className={styles.disk}>
        <span className={styles.diskLabel}>On disk:</span>
        <code className={styles.diskPath}>{diskPath}</code>
        <CopyButton text={diskPath} title="Copy the path" />
      </div>

      <div className={styles.tools}>
        <div className={`searchInput ${styles.search}`}>
          <input
            type="search"
            className="searchInputField"
            placeholder="Search this log"
            aria-label="Search this log"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select className="select" aria-label="Level" value={level} onChange={(e) => setLevel(e.target.value as LogLineLevel | 'all')}>
          {LEVELS.map((l) => <option key={l.value} value={l.value}>{l.label}</option>)}
        </select>
        {lines && (
          <span className={styles.count}>
            {visible.length === lines.length
              ? `${lines.length.toLocaleString()} lines`
              : `${visible.length.toLocaleString()} of ${lines.length.toLocaleString()} lines`}
          </span>
        )}
      </div>

      {load.status === 'ready' && load.cut && (
        <p className={styles.notice} role="status">
          Showing at most {maxLines.toLocaleString()} lines: older ones are left out. Download the log for all of it.
        </p>
      )}
      {load.status === 'ready' && load.restarted && (
        <p className={styles.notice} role="status">The log file was rotated while it was followed: showing its newest part.</p>
      )}
      {entry.truncated && (
        <p className={styles.notice}>The writer stopped at its size cap: the rest of the run is not in this log.</p>
      )}
      {DETAIL_LABELS[entry.detail] && <p className={styles.notice}>{DETAIL_LABELS[entry.detail]}</p>}
      {followError && <p className={styles.error} role="alert">Following stopped working: {followError}</p>}
      {earlier.error && <p className={styles.error} role="alert">{earlier.error}</p>}

      {load.status === 'ready' && !!load.start && load.lines.length < maxLines && (
        <button type="button" className={styles.earlier} onClick={() => { void loadEarlier() }} disabled={earlier.busy}>
          {earlier.busy ? <Loader2 size={12} className={styles.spinner} /> : null}
          Load earlier lines
        </button>
      )}

      <div
        ref={box}
        className={styles.lines}
        onScroll={onScroll}
        role="log"
        aria-live="off"
        aria-label="Log lines"
        tabIndex={0}
      >
        {load.status === 'loading' && (
          <div className={styles.placeholder}><Loader2 size={16} className={styles.spinner} /> Loading the log…</div>
        )}
        {load.status === 'error' && (
          <div className={styles.error} role="alert">
            {load.message}{live ? ` Trying again every ${TAIL_POLL_MS / 1000} s while it runs.` : ''}
          </div>
        )}
        {load.status === 'ready' && (load.lines.length === 0
          ? <div className={styles.placeholder}>{live ? 'Nothing written yet.' : 'This log is empty.'}</div>
          : visible.length === 0
            ? <div className={styles.placeholder}>No line matches.</div>
            : <PagedLogLines lines={visible} all={drawAll} />)}
      </div>
    </section>
  )
}
