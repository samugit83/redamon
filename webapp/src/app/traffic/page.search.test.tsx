/**
 * TrafficMind's two search boxes (TRF-1): each list read is an ILIKE list + count, on bodies a scan
 * of every stored body, so a burst of typing reads the list once, after the pause, not once per
 * keystroke. The real list hook runs here, so the count is the requests the browser would send.
 *
 * Run: npx vitest run --no-file-parallelism src/app/traffic/page.search.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ projectId: 'p1', userId: 'u1', currentProject: { name: 'P' }, isLoading: false }),
}))
vi.mock('@/components/traffic/TrafficCaptureStatus', () => ({ TrafficCaptureStatus: () => null }))
vi.mock('@/components/traffic/TrafficMindSettingsModal', () => ({ TrafficMindSettingsModal: () => null }))
vi.mock('@/hooks/useCan', () => ({ useCan: () => false }))
vi.mock('@/hooks/useRefusal', () => ({ useRefusal: () => null }))
vi.mock('@/components/ui', () => ({
  Drawer: ({ isOpen, children }: { isOpen: boolean; children: ReactNode }) => (isOpen ? <div>{children}</div> : null),
  useToast: () => ({ success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() }),
  useAlertModal: () => ({ dangerConfirm: async () => true }),
  WikiInfoButton: () => null,
}))

import TrafficPage from './page'

let fetchMock: ReturnType<typeof vi.fn>

/** The list reads sent so far, as their query strings (the facets read is left out). */
const listReads = () => fetchMock.mock.calls
  .map(([u]) => new URL(String(u), 'http://redamon.test'))
  .filter(u => u.pathname === '/api/traffic/p1')
  .map(u => u.searchParams)

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={client}><TrafficPage /></QueryClientProvider>)
}

async function typeInto(label: string, text: string) {
  const box = screen.getByPlaceholderText(label)
  for (let i = 1; i <= text.length; i++) {
    fireEvent.change(box, { target: { value: text.slice(0, i) } })
    await act(async () => { await vi.advanceTimersByTimeAsync(50) })
  }
}

async function pause(ms = 400) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
}

beforeEach(() => {
  vi.useFakeTimers()
  fetchMock = vi.fn(async (input: string) => {
    const url = new URL(String(input), 'http://redamon.test')
    if (url.pathname.endsWith('/facets')) return new Response(JSON.stringify({ tools: [], hosts: [], runs: [], sessions: [] }))
    return new Response(JSON.stringify({ rows: [], total: 0, page: 0, pageSize: 50 }))
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('TrafficMind search boxes', () => {
  test('typing a URL search reads the list once, after the pause, with the whole term', async () => {
    renderPage()
    await pause()
    expect(listReads()).toHaveLength(1)

    await typeInto('host / path', 'admin')
    expect(listReads()).toHaveLength(1)
    expect(screen.getByPlaceholderText('host / path')).toHaveValue('admin')

    await pause()
    expect(listReads()).toHaveLength(2)
    expect(listReads()[1].get('q')).toBe('admin')
  })

  test('typing a body search reads the list once per pause, never a prefix of the term', async () => {
    renderPage()
    await pause()
    await typeInto('stack trace, AKIA…', 'AKIA')
    await pause()
    await typeInto('stack trace, AKIA…', 'AKIA-EXAMPLE')
    await pause()
    expect(listReads().map(p => p.get('bodyq'))).toEqual([null, 'AKIA', 'AKIA-EXAMPLE'])
  })

  test('Clear empties a search still waiting for its pause, and nothing reads the old term', async () => {
    renderPage()
    await pause()
    fireEvent.click(screen.getByRole('checkbox', { name: /Set-Cookie/ }))
    await pause()
    await typeInto('host / path', 'adm')
    fireEvent.click(screen.getByRole('button', { name: /Clear/ }))
    await pause()
    expect(screen.getByPlaceholderText('host / path')).toHaveValue('')
    expect(listReads().every(p => p.get('q') === null)).toBe(true)
  })
})
