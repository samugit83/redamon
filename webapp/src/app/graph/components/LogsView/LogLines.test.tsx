/**
 * The one line renderer of the live drawers and the saved-log viewer (LOGS_MANAGEMENT §7.3): a saved
 * line gets the level the live drawer would have shown (the orchestrator's prefix rule, or the agent
 * log's own level), and the drawer, now rendering through it, keeps its classes and timestamps.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LogsView/LogLines.test.tsx
 */
import { describe, test, expect, afterEach, beforeAll, vi } from 'vitest'
import { render, cleanup } from '@testing-library/react'
import { ReconLogsDrawer } from '../ReconLogsDrawer'
import { LogLines, lineLevel } from './LogLines'

afterEach(cleanup)
// The drawer scrolls its end into view on every new line; jsdom lays nothing out.
beforeAll(() => { Element.prototype.scrollIntoView = vi.fn() })

describe('lineLevel', () => {
  test('a scan line: the orchestrator\'s prefix rule', () => {
    expect(lineLevel('[!] nuclei failed')).toBe('error')
    expect(lineLevel('[!][DEGRADED] source skipped')).toBe('error')
    expect(lineLevel('[+] 12 hosts alive')).toBe('success')
    expect(lineLevel('[✓] done')).toBe('success')
    expect(lineLevel('[*][Targets] Merged 5 URLs')).toBe('action')
    expect(lineLevel('plain output')).toBe('info')
  })

  test('an agent line: its logging level wins over any prefix in the message', () => {
    expect(lineLevel('2026-11-26 19:01:12 | ERROR    | orchestrator | run | boom')).toBe('error')
    expect(lineLevel('2026-11-26 19:01:12 | CRITICAL | orchestrator | run | boom')).toBe('error')
    expect(lineLevel('2026-11-26 19:01:12 | WARNING  | tools        | call | slow')).toBe('warning')
    expect(lineLevel('2026-11-26 19:01:12 | INFO     | tools        | call | [!] quoted')).toBe('info')
    expect(lineLevel('2026-11-26 19:01:12 | DEBUG    | tools        | call | detail')).toBe('info')
  })
})

describe('LogLines', () => {
  test('level class, highlight class, and a time only when the line has one', () => {
    const { container } = render(
      <LogLines lines={[
        { log: '[RESOURCE-CAP] nuclei RATE 100 -> 20', level: 'info', timestamp: '2026-11-26T19:01:12.000Z' },
        { log: '2026-11-26 19:01:12 | ERROR | x | y | boom', level: 'error', timestamp: null },
      ]} />,
    )
    const rows = container.querySelectorAll('.logLine')
    expect(rows).toHaveLength(2)
    expect(rows[0].className).toContain('logInfo')
    expect(rows[0].className).toContain('logResourceCap')
    expect(rows[0].querySelector('.logTimestamp')).not.toBeNull()
    expect(rows[1].className).toContain('logError')
    expect(rows[1].querySelector('.logTimestamp')).toBeNull()
    expect(rows[1].querySelector('.logMessage')!.textContent).toBe('2026-11-26 19:01:12 | ERROR | x | y | boom')
  })

  test('the drawer renders its events through it, each with its time', () => {
    const ts = '2026-11-26T19:01:12.000Z'
    const { container } = render(
      <ReconLogsDrawer isOpen onClose={() => {}} currentPhase={null} currentPhaseNumber={null} status="running"
        onClearLogs={() => {}} logs={[
          { log: '[+] found', level: 'success', timestamp: ts },
          { log: '[NODE-FILTER] vuln mode=denylist muted=3', level: 'info', timestamp: ts },
          { log: '[!][NODE-FILTER] sweep failed', level: 'error', timestamp: ts },
        ]} />,
    )
    const rows = [...container.querySelectorAll('.logLine')]
    expect(rows.map((r) => r.className.split(' ').filter((c) => c !== 'logLine').join(' '))).toEqual([
      'logSuccess', 'logInfo logNodeFilter', 'logError logNodeFilter logNodeFilterProblem',
    ])
    expect(rows.every((r) => r.querySelector('.logTimestamp')?.textContent === new Date(ts).toLocaleTimeString())).toBe(true)
  })
})
