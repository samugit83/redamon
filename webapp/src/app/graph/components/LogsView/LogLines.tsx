'use client'

/**
 * One renderer for log lines, shared by the live scan drawers (ReconLogsDrawer) and the saved-log
 * viewer (LogViewer), so a line looks the same live and saved: its level colour and the kinds of
 * line the pipeline wants noticed (target lists, resource caps, degraded runs, node-filter sweeps).
 */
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

export function LogLines({ lines }: { lines: readonly LogLineData[] }) {
  return (
    <>
      {lines.map((log, index) => (
        <div key={index} className={logLineClassName(log)}>
          {log.timestamp !== null && (
            <span className={styles.logTimestamp}>
              {new Date(log.timestamp as string).toLocaleTimeString()}
            </span>
          )}
          <span className={styles.logMessage}>{log.log}</span>
        </div>
      ))}
    </>
  )
}
