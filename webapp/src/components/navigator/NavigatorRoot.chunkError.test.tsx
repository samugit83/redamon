/**
 * The Navigator panel's chunk fails to load (a tab left open across an update): the launcher opens a
 * panel frame with Retry and Close where the panel would be, and nothing reaches the root error
 * boundary, which would replace the whole document. In its own file: next/dynamic keeps the result
 * of the first load for the module's life.
 *
 * Run: npx vitest run --no-file-parallelism src/components/navigator/NavigatorRoot.chunkError.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthContext } from '@/providers/authContext'
import type { AuthContextValue } from '@/providers/AuthProvider'

vi.mock('next/navigation', () => ({
  usePathname: () => '/graph',
  useRouter: () => ({ push: vi.fn(), prefetch: vi.fn() }),
}))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ projectId: 'p1', currentProject: { name: 'Lab' }, userId: 'u1' }),
}))
vi.mock('./NavigatorPanel', () => {
  throw Object.assign(new Error('Loading chunk 7 failed'), { name: 'ChunkLoadError' })
})

import { NavigatorRoot } from './NavigatorRoot'

const AUTH: AuthContextValue = {
  user: { id: 'u1', name: 'Member', email: 'member@example.com', role: 'standard' },
  isLoading: false, capabilities: new Set(['navigator:use']), flags: null, sessionError: null,
  login: vi.fn(), logout: vi.fn(), refresh: vi.fn(),
}

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ enabled: true }), { status: 200 })))
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('the Navigator panel chunk fails to load', () => {
  test('the panel frame shows Retry and still closes', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client}>
        <AuthContext.Provider value={AUTH}><NavigatorRoot /></AuthContext.Provider>
      </QueryClientProvider>,
    )
    const launcher = await screen.findByTestId('navigator-launcher')
    fireEvent.keyDown(launcher, { key: 'Enter' })
    // The loader tries twice more (1 s, then 2 s) before it gives up.
    await act(async () => { await vi.advanceTimersByTimeAsync(4_000) })

    const panel = await screen.findByTestId('navigator-panel')
    expect(panel).toHaveTextContent('Couldn’t load the AI Navigator.')
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Close AI Navigator' }))
    expect(screen.getByTestId('navigator-panel')).toHaveStyle({ display: 'none' })
    expect(launcher).toHaveAttribute('aria-expanded', 'false')
  })
})
