/**
 * The Navigator panel is a chunk of its own (SHELL-10): every page carries the launcher, and the
 * panel's code (markdown included) is fetched when the launcher is pointed at or focused, or on the
 * first open. The panel module is a double whose evaluation is recorded.
 *
 * Run: npx vitest run --no-file-parallelism src/components/navigator/NavigatorRoot.lazy.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { render, screen, cleanup, fireEvent, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthContext } from '@/providers/authContext'
import type { AuthContextValue } from '@/providers/AuthProvider'

const h = vi.hoisted(() => ({ loaded: 0 }))

vi.mock('next/navigation', () => ({
  usePathname: () => '/graph',
  useRouter: () => ({ push: vi.fn(), prefetch: vi.fn() }),
}))
vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ projectId: 'p1', currentProject: { name: 'Lab' }, userId: 'u1' }),
}))
vi.mock('./NavigatorPanel', () => {
  h.loaded += 1
  return {
    NavigatorPanel: ({ open, projectName }: { open: boolean; projectName: string | null }) => (
      <div data-testid="navigator-panel">{open ? `open on ${projectName}` : 'closed'}</div>
    ),
  }
})

import { NavigatorRoot } from './NavigatorRoot'

const AUTH: AuthContextValue = {
  user: { id: 'u1', name: 'Member', email: 'member@example.com', role: 'standard' },
  isLoading: false, capabilities: new Set(['navigator:use']), flags: null, sessionError: null,
  login: vi.fn(), logout: vi.fn(), refresh: vi.fn(),
}

function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <AuthContext.Provider value={AUTH}><NavigatorRoot /></AuthContext.Provider>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ enabled: true }), { status: 200 })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('the lazy Navigator panel', () => {
  test('the launcher shows without the panel\'s code; pointing at it fetches the code; opening draws the panel', async () => {
    mount()
    const launcher = await screen.findByTestId('navigator-launcher')
    await new Promise((r) => setTimeout(r, 20))
    expect(h.loaded).toBe(0)
    expect(screen.queryByTestId('navigator-panel')).toBeNull()

    fireEvent.pointerEnter(launcher)
    await waitFor(() => expect(h.loaded).toBe(1))
    expect(screen.queryByTestId('navigator-panel')).toBeNull()

    fireEvent.keyDown(launcher, { key: 'Enter' })
    expect(await screen.findByTestId('navigator-panel')).toHaveTextContent('open on Lab')
    fireEvent.keyDown(launcher, { key: 'Enter' })
    expect(screen.getByTestId('navigator-panel')).toHaveTextContent('closed')
    expect(h.loaded).toBe(1)
  })

  test('the root imports the panel for its type only', () => {
    const root = readFileSync(join(__dirname, 'NavigatorRoot.tsx'), 'utf8')
    expect(root).not.toMatch(/^import \{[^}]*\bNavigatorPanel\b[^}]*\} from '\.\/NavigatorPanel'/m)
    expect(root).toMatch(/^import type \{ NavigatorPanel as \w+ \} from '\.\/NavigatorPanel'/m)
  })
})
