/**
 * GRAPH-6, the drawer half: a closed drawer draws no line and does not scroll, and a drawer fed by a
 * stream buffer sees no line while closed, then the current ones as it opens. The download carries
 * the lines the cap moved to "earlier" too.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/ReconLogsDrawer/ReconLogsDrawer.stream.test.tsx
 */
import { describe, test, expect, afterEach, beforeEach, vi } from 'vitest'
import { render, cleanup, act, fireEvent, screen } from '@testing-library/react'
import { ReconLogsDrawer, StreamedLogsDrawer } from './ReconLogsDrawer'
import { StreamBuffer } from '@/lib/streamBuffer'
import type { ReconLogEvent } from '@/lib/recon-types'

const ts = '2026-11-26T19:01:12.000Z'
const ev = (log: string): ReconLogEvent => ({ log, level: 'info', timestamp: ts })
const rows = () => [...document.querySelectorAll('.logMessage')].map(m => m.textContent)

let frames: FrameRequestCallback[] = []
function runFrame() {
  const pending = frames
  frames = []
  act(() => { for (const cb of pending) cb(performance.now()) })
}

const scroll = vi.fn()
beforeEach(() => {
  frames = []
  scroll.mockClear()
  Element.prototype.scrollIntoView = scroll
  vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => frames.push(cb))
  vi.stubGlobal('cancelAnimationFrame', () => {})
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const base = {
  onClose: () => {}, currentPhase: null, currentPhaseNumber: null, status: 'running' as const, onClearLogs: () => {},
}

describe('a closed drawer', () => {
  test('draws no line and does not scroll; opened, it draws them and jumps to the end', () => {
    const logs = [ev('a'), ev('b')]
    const { rerender } = render(<ReconLogsDrawer {...base} isOpen={false} logs={logs} />)
    expect(rows()).toEqual([])
    rerender(<ReconLogsDrawer {...base} isOpen={false} logs={[...logs, ev('c')]} />)
    expect(scroll).not.toHaveBeenCalled()
    rerender(<ReconLogsDrawer {...base} isOpen logs={[...logs, ev('c')]} />)
    expect(rows()).toEqual(['a', 'b', 'c'])
    expect(scroll).toHaveBeenLastCalledWith({ behavior: 'auto' })
  })
})

describe('a drawer fed by a stream buffer', () => {
  test('lines pushed while closed render nothing; opening shows the current ones', () => {
    const buffer = new StreamBuffer<ReconLogEvent>()
    let renders = 0
    const Probe = (props: { isOpen: boolean }) => {
      renders++
      return <StreamedLogsDrawer {...base} {...props} logBuffer={buffer} />
    }
    const { rerender } = render(<Probe isOpen={false} />)
    act(() => { buffer.pushMany([ev('a'), ev('b')]) })
    runFrame()
    expect(rows()).toEqual([])
    rerender(<Probe isOpen />)
    expect(rows()).toEqual(['a', 'b'])
    act(() => { buffer.push(ev('c')) })
    runFrame()
    expect(rows()).toEqual(['a', 'b', 'c'])
    // The component that holds the buffer rendered only for the open, never for a line.
    expect(renders).toBe(2)
  })

  test('the download carries the lines moved to "earlier" too', () => {
    const buffer = new StreamBuffer<ReconLogEvent>({ cap: 2, earlierCap: 10 })
    act(() => { buffer.pushMany([ev('a'), ev('b'), ev('c')]) })
    let saved: Blob | null = null
    vi.stubGlobal('URL', { createObjectURL: (b: Blob) => { saved = b; return 'blob:x' }, revokeObjectURL: () => {} })
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    render(<StreamedLogsDrawer {...base} isOpen logBuffer={buffer} />)
    runFrame()
    // A page holds more than the live window here, so the earlier line is drawn with it.
    expect(rows()).toEqual(['a', 'b', 'c'])
    fireEvent.click(screen.getByTitle('Download logs'))
    return (saved as unknown as Blob).text().then(text => {
      expect(text).toContain('# Total lines: 3')
      expect(text).not.toContain('# Dropped')
      expect(text.split('\n').filter(l => l.endsWith('  a') || l.endsWith('  b') || l.endsWith('  c'))).toHaveLength(3)
    })
  })

  test('the download says how many of the earliest lines the browser no longer holds', () => {
    const buffer = new StreamBuffer<ReconLogEvent>({ cap: 2, earlierCap: 2 })
    act(() => { buffer.pushMany(['a', 'b', 'c', 'd', 'e', 'f', 'g'].map(ev)) })
    let saved: Blob | null = null
    vi.stubGlobal('URL', { createObjectURL: (b: Blob) => { saved = b; return 'blob:x' }, revokeObjectURL: () => {} })
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    render(<StreamedLogsDrawer {...base} isOpen logBuffer={buffer} />)
    runFrame()
    fireEvent.click(screen.getByTitle('Download logs'))
    return (saved as unknown as Blob).text().then(text => {
      const lines = text.split('\n')
      expect(lines).toContain('# Total lines: 4')
      expect(lines).toContain('# Dropped: 3 earliest lines')
      expect(lines.filter(l => /  [a-g]$/.test(l)).map(l => l.slice(-1))).toEqual(['d', 'e', 'f', 'g'])
    })
  })

  test("a partial run's drawer downloads its earlier lines too", () => {
    let saved: Blob | null = null
    vi.stubGlobal('URL', { createObjectURL: (b: Blob) => { saved = b; return 'blob:x' }, revokeObjectURL: () => {} })
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    const older = [ev('a'), ev('b')]
    render(
      <ReconLogsDrawer {...base} isOpen logs={[ev('c')]}
        earlier={{ count: 2, dropped: 1, load: n => older.slice(older.length - n) }} />,
    )
    fireEvent.click(screen.getByTitle('Download logs'))
    return (saved as unknown as Blob).text().then(text => {
      const lines = text.split('\n')
      expect(lines).toContain('# Dropped: 1 earliest lines')
      expect(lines.filter(l => /  [a-c]$/.test(l)).map(l => l.slice(-1))).toEqual(['a', 'b', 'c'])
    })
  })
})
