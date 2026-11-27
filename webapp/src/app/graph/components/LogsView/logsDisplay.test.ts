/**
 * @vitest-environment node
 *
 * What the Logs tab reads from a link and shows of an entry (LOGS_MANAGEMENT §7.3, §4.5).
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LogsView/logsDisplay.test.ts
 */
import { describe, test, expect } from 'vitest'
import {
  DETAIL_LABELS, compareNewestFirst, entryDiskPath, entryDuration, formatBytes, isEntryLive, parseLogParam, runLabel, withinWindow,
} from './logsDisplay'
import { STEM_A, entry } from './__testing__/logEntries'

describe('parseLogParam (the deep link\'s log=)', () => {
  test('a group and a stem of the contract pattern', () => {
    expect(parseLogParam(`recon/${STEM_A}`)).toBe(`recon/${STEM_A}`)
    expect(parseLogParam('agent/h--0123456789abcdef')).toBe('agent/h--0123456789abcdef')
  })

  test('anything else is no id: the tab opens without an entry', () => {
    for (const raw of [null, '', 'recon', `unknown/${STEM_A}`, `recon/${STEM_A}/extra`, 'recon/../etc',
      'recon/a b', `recon/${'x'.repeat(161)}`, '/recon', 'recon/']) {
      expect(parseLogParam(raw), String(raw)).toBeNull()
    }
  })
})

describe('the entry columns', () => {
  test('run / chat: a chat title, a partial scan\'s tool and run, a TruffleHog source', () => {
    expect(runLabel(entry({ group: 'agent', stem: 'sess-1', title: 'Header review' }))).toBe('"Header review"')
    expect(runLabel(entry({ group: 'agent', stem: 'sess-1' }))).toBe('Untitled chat')
    expect(runLabel(entry({ group: 'partial_recon', stem: '20261126T190500Z_port_scan_9f8e7d6c-1111', runId: '9f8e7d6c-1111' })))
      .toBe('port_scan · 9f8e7d6c')
    expect(runLabel(entry({ group: 'trufflehog', stem: '20261126T190500Z_repo-src_0123456789abcdef', runId: 'repo-src' })))
      .toBe('repo-src · 01234567')
    expect(runLabel(entry({ group: 'recon', stem: STEM_A, runId: 'run-aaaa1111' }))).toBe('Full · run-aaaa')
    expect(runLabel(entry({ group: 'gvm', stem: '20261126T190500Z_0123456789abcdef' }))).toBe('Run · 01234567')
  })

  test('the on-disk path: a scan file, a compressed one, a chat\'s session log', () => {
    expect(entryDiskPath('p1', entry({ group: 'recon', stem: STEM_A }))).toBe(`logs/projects/p1/recon/${STEM_A}.log`)
    expect(entryDiskPath('p1', entry({ group: 'recon', stem: STEM_A, compressed: true }))).toBe(`logs/projects/p1/recon/${STEM_A}.log.gz`)
    expect(entryDiskPath('p1', entry({ group: 'agent', stem: 'sess-1' }))).toBe('logs/projects/p1/agent/sess-1/session.log')
  })

  test('duration only once the run ended; sizes in binary units', () => {
    expect(entryDuration(entry({ group: 'recon', stem: STEM_A }))).toBe('42m')
    expect(entryDuration(entry({ group: 'recon', stem: STEM_A, status: 'running', finishedAt: null }))).toBe('—')
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(3.1 * 1024 * 1024)).toBe('3.1 MB')
    expect(formatBytes(412 * 1024 * 1024)).toBe('412 MB')
  })

  test('live: a container or agent run still going, or a meta that says running', () => {
    expect(isEntryLive({ inUse: true, status: null })).toBe(true)
    expect(isEntryLive({ inUse: false, status: 'running' })).toBe(true)
    expect(isEntryLive({ inUse: false, status: 'completed' })).toBe(false)
  })
})

describe('the detail state (CONTRACTS §2)', () => {
  test('every state but none has a label; oversize says it is over the cap and not served', () => {
    expect(DETAIL_LABELS.none).toBeNull()
    for (const d of ['raw', 'redacted', 'oversize'] as const) expect([d, typeof DETAIL_LABELS[d]]).toEqual([d, 'string'])
    expect(DETAIL_LABELS.oversize).toMatch(/over the size cap, not served/)
    expect(new Set(Object.values(DETAIL_LABELS)).size).toBe(4)
  })
})

describe('order and time window', () => {
  test('newest first, an unknown start last, ties by id descending', () => {
    const a = entry({ group: 'recon', stem: 'a', startedAt: '2026-11-20T10:00:00Z' })
    const b = entry({ group: 'recon', stem: 'b', startedAt: '2026-11-26T10:00:00.000Z' })
    const c = entry({ group: 'recon', stem: 'c', startedAt: null })
    const d = entry({ group: 'recon', stem: 'd', startedAt: '2026-11-20T10:00:00Z' })
    expect([a, b, c, d].sort(compareNewestFirst).map((e) => e.stem)).toEqual(['b', 'd', 'a', 'c'])
  })

  test('a window counts back from the list\'s answer; an unknown start is only in "any time"', () => {
    const now = Date.parse('2026-11-27T12:00:00Z')
    const day = entry({ group: 'recon', stem: 'a', startedAt: '2026-11-27T01:00:00Z' })
    const old = entry({ group: 'recon', stem: 'b', startedAt: '2026-11-10T01:00:00Z' })
    const unknown = entry({ group: 'recon', stem: 'c', startedAt: null })
    expect([day, old, unknown].filter((e) => withinWindow(e, '24h', now)).map((e) => e.stem)).toEqual(['a'])
    expect([day, old, unknown].filter((e) => withinWindow(e, '30d', now)).map((e) => e.stem)).toEqual(['a', 'b'])
    expect([day, old, unknown].filter((e) => withinWindow(e, 'all', now))).toHaveLength(3)
  })
})
