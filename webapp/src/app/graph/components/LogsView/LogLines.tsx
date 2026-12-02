'use client'

/**
 * One renderer for log lines, shared by the live scan drawers (ReconLogsDrawer) and the saved-log
 * viewer (LogViewer), so a line looks the same live and saved: its level colour and the kinds of
 * line the pipeline wants noticed (target lists, resource caps, degraded runs, node-filter sweeps).
 */
import { memo, useMemo, useState, type ReactNode } from 'react'
import type { ReconLogEvent } from '@/lib/recon-types'
import { nodeFilterLineKind } from '../ReconLogsDrawer/nodeFilterLog'
import styles from './LogLines.module.css'

export type LogLineLevel = ReconLogEvent['level']

export interface LogLineData {
  log: string
  level: LogLineLevel
  /** Shown as a local time; `null` shows no time (a saved line whose stamp is part of its text). */
  timestamp?: string | null
}

// A line of the agent's own log file: "<date> <time> | LEVEL | ..." (agentic/logging_config.py).
const AGENT_LEVEL = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| (CRITICAL|ERROR|WARNING|INFO|DEBUG)\s*\|/

/**
 * The level of a saved line, which carries none apart from its text. An agent line names its
 * logging level; a scan line follows the orchestrator's prefix rule (`_log_event` in
 * container_manager.py), so a saved scan colours exactly as it did in the live drawer.
 */
export function lineLevel(text: string): LogLineLevel {
  const agent = AGENT_LEVEL.exec(text)?.[1]
  if (agent) return agent === 'ERROR' || agent === 'CRITICAL' ? 'error' : agent === 'WARNING' ? 'warning' : 'info'
  if (text.includes('[!]')) return 'error'
  if (text.includes('[+]') || text.includes('[✓]')) return 'success'
  if (text.includes('[*]')) return 'action'
  return 'info'
}

const getLogClassName = (level: string) => {
  switch (level) {
    case 'error':
      return styles.logError
    case 'warning':
      return styles.logWarning
    case 'success':
      return styles.logSuccess
    case 'action':
      return styles.logAction
    default:
      return styles.logInfo
  }
}

// Highlight the union target-list breakdown emitted by build_target_urls
// (e.g. "[*][Targets] Merged 50 URLs: 2 additional httpx URLs + 48 unprobed
// subdomains"). Easy to spot when scrolling through verbose scan logs.
const isTargetsLine = (logText: string) =>
  logText.includes('[Targets]') &&
  (logText.includes('Merged ') || logText.includes('No targets'))

// Memory governor (Part 5): the pipeline emits "[RESOURCE-CAP] <tool> <PARAM>
// <env> -> <eff> ..." whenever it throttles a parameter to fit available RAM.
// Render those red so the user plainly sees when/what was capped.
const isResourceCapLine = (logText: string) => logText.includes('[RESOURCE-CAP]')

// Circuit breakers: the pipeline emits "[!][DEGRADED]..." when it could not
// fully re-check a source or host (a breaker opened, a host went unreachable).
// Render those amber so a partial run is plain in the log.
const isDegradedLine = (logText: string) => logText.includes('[!][DEGRADED]')

const nodeFilterClass = (logText: string) => {
  const kind = nodeFilterLineKind(logText)
  if (kind === 'summary') return ` ${styles.logNodeFilter}`
  if (kind === 'problem') return ` ${styles.logNodeFilter} ${styles.logNodeFilterProblem}`
  return ''
}

export function logLineClassName(line: Pick<LogLineData, 'log' | 'level'>): string {
  return `${styles.logLine} ${getLogClassName(line.level)}${
    isTargetsLine(line.log) ? ` ${styles.logTargets}` : ''
  }${isResourceCapLine(line.log) ? ` ${styles.logResourceCap}` : ''}${
    isDegradedLine(line.log) ? ` ${styles.logDegraded}` : ''
  }${nodeFilterClass(line.log)}`
}

/**
 * What a line renders as, worked out once per line object. A line is never changed after it is
 * built (the stream buffers and the viewer replace, never mutate), so the object is the cache key,
 * and its key stays the same while lines are added or trimmed around it: an index key moved every
 * row each time the front of a capped list was cut.
 */
interface RenderedLine {
  key: number
  className: string
  time: string | null
}

const rendered = new WeakMap<object, RenderedLine>()
let nextLineKey = 0

function renderedLine(line: LogLineData): RenderedLine {
  let out = rendered.get(line)
  if (!out) {
    out = {
      key: nextLineKey++,
      className: logLineClassName(line),
      time: line.timestamp === null ? null : new Date(line.timestamp as string).toLocaleTimeString(),
    }
    rendered.set(line, out)
  }
  return out
}

export const LogLines = memo(function LogLines({ lines }: { lines: readonly LogLineData[] }) {
  return (
    <>
      {lines.map((log) => {
        const line = renderedLine(log)
        return (
          <div key={line.key} className={line.className}>
            {line.time !== null && <span className={styles.logTimestamp}>{line.time}</span>}
            <span className={styles.logMessage}>{log.log}</span>
          </div>
        )
      })}
    </>
  )
})

/** Lines drawn at once; each "Show earlier lines" adds as many again. */
export const LOG_PAGE_SIZE = 500

/** Lines older than the ones a list holds: a stream buffer's earlier store (`loadEarlier`). */
export interface EarlierLines {
  count: number
  /** Up to `n` lines just before the held ones, oldest first. */
  load: (n: number) => readonly LogLineData[]
  /** Lines gone for good, before the earlier ones. */
  dropped?: number
}

interface PagedLogLinesProps {
  /** Oldest first; the newest page is drawn. */
  lines: readonly LogLineData[]
  earlier?: EarlierLines
  pageSize?: number
  /** Drawn above the lines once every held and earlier line is shown: where still older lines come from. */
  beyond?: ReactNode
}

/**
 * The newest `pageSize` lines, and a button that draws one page more each time, first from `lines`,
 * then from `earlier`. A capped stream keeps up to 20,000 lines; drawing them all made every new
 * line re-render 20,000 rows.
 */
export function PagedLogLines({ lines, earlier, pageSize = LOG_PAGE_SIZE, beyond = null }: PagedLogLinesProps) {
  const [pages, setPages] = useState(1)
  // A cleared list starts again from one page.
  if (lines.length === 0 && pages !== 1) setPages(1)

  const wanted = pages * pageSize
  const fromHeld = Math.min(wanted, lines.length)
  const earlierCount = earlier?.count ?? 0
  const fromEarlier = Math.min(Math.max(0, wanted - lines.length), earlierCount)
  // The same arrays until the lines or the page change, so the memoized LogLines skip the
  // renders their drawer makes for anything else.
  const shownLines = useMemo(
    () => (fromHeld === lines.length ? lines : lines.slice(lines.length - fromHeld)),
    [lines, fromHeld],
  )
  const earlierLines = useMemo(
    () => (fromEarlier > 0 && earlier ? earlier.load(fromEarlier) : null),
    [earlier, fromEarlier],
  )
  const hidden = lines.length - fromHeld + earlierCount - fromEarlier
  const dropped = earlier?.dropped ?? 0

  return (
    <>
      {hidden > 0 ? (
        <button type="button" className={styles.earlier} onClick={() => setPages(p => p + 1)}>
          Show {Math.min(pageSize, hidden).toLocaleString()} earlier lines ({hidden.toLocaleString()} not shown)
        </button>
      ) : (
        <>
          {dropped > 0 && (
            <div className={styles.dropped} role="status">
              {dropped.toLocaleString()} earlier lines are no longer held here.
            </div>
          )}
          {beyond}
        </>
      )}
      {earlierLines && <LogLines lines={earlierLines} />}
      <LogLines lines={shownLines} />
    </>
  )
}
