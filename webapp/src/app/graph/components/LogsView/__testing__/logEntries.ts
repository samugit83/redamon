/** Placeholder log entries for the Logs tab's tests: no real target, host or run data. */
import type { LogEntry, ProjectLogs } from '@/lib/logs/types'

export const STEM_A = '20261126T190112Z_run-aaaa1111'
export const STEM_B = '20261125T080000Z_run-bbbb2222'

export function entry(overrides: Partial<LogEntry> & Pick<LogEntry, 'group' | 'stem'>): LogEntry {
  return {
    id: `${overrides.group}/${overrides.stem}`,
    bytes: 2048,
    inUse: false,
    compressed: false,
    detail: 'none',
    status: 'completed',
    level: 'normal',
    startedAt: '2026-11-26T19:01:12Z',
    finishedAt: '2026-11-26T19:43:12Z',
    lines: 120,
    truncated: false,
    exitCode: 0,
    kind: overrides.group,
    runId: null,
    by: 'Alice',
    title: null,
    conversationId: null,
    triageRunId: null,
    remediationId: null,
    ...overrides,
  }
}

export function projectLogs(entries: LogEntry[], overrides: Partial<ProjectLogs> = {}): ProjectLogs {
  return { projectId: 'p1', available: true, usageBytes: entries.reduce((n, e) => n + e.bytes, 0), entries, ...overrides }
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

/** A content answer: the text, and where it ends as the route's header says. */
export function textResponse(text: string, nextOffset: number): Response {
  return new Response(text, {
    status: 200,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'X-Log-Next-Offset': String(nextOffset) },
  })
}
