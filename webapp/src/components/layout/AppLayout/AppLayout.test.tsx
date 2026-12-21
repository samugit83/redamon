/**
 * The app shell signed out (SHELL-7, ACC-1, R#25). /login and /invite get a bare shell: no header,
 * footer, update notice or Navigator, so a signed-out browser reads nothing but its own page. On
 * any other page the shell's own polls wait for a signed-in person.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import React from 'react'
import { AuthContext } from '@/providers/authContext'
import type { AuthContextValue } from '@/providers/AuthProvider'
import { ToastProvider, AlertProvider } from '@/components/ui'
import { NavigationGuardProvider } from '@/context/NavigationGuardContext'
import { DISCLAIMER_STORAGE_KEY, DISCLAIMER_VERSION } from '@/lib/disclaimerVersion'
import { retryRead } from '@/providers/QueryProvider'

let mockPathname = '/login'
vi.mock('next/navigation', () => ({
  usePathname: () => mockPathname,
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn(), back: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('next/image', () => ({
  __esModule: true,
  // eslint-disable-next-line @next/next/no-img-element, jsx-a11y/alt-text
  default: (props: React.ImgHTMLAttributes<HTMLImageElement>) => <img {...props} />,
}))
vi.mock('@/providers/ProjectProvider', () => {
  const signedOut = () => ({
    currentProject: null, projectId: null, userId: null, isLoading: false,
    setCurrentProject: vi.fn(), setUserId: vi.fn(), checkAccessNow: vi.fn(),
    projectLoadError: null, userSwitchError: null, accessNotice: null, dismissAccessNotice: vi.fn(),
  })
  return { useProject: signedOut, useOptionalProject: signedOut }
})

import { AppLayout } from './AppLayout'

const SIGNED_OUT: AuthContextValue = {
  user: null, isLoading: false, capabilities: new Set(), flags: null, sessionError: null,
  login: vi.fn(), logout: vi.fn(), refresh: vi.fn(),
}

let fetchSpy: ReturnType<typeof vi.fn>
let client: QueryClient

function mount() {
  return render(
    <QueryClientProvider client={client}>
      <AuthContext.Provider value={SIGNED_OUT}>
        <ToastProvider>
          <AlertProvider>
            <NavigationGuardProvider>
              <AppLayout><p>the page</p></AppLayout>
            </NavigationGuardProvider>
          </AlertProvider>
        </ToastProvider>
      </AuthContext.Provider>
    </QueryClientProvider>,
  )
}

const requested = () => fetchSpy.mock.calls.map(([url]) => String(url).split('?')[0])

beforeEach(() => {
  vi.useFakeTimers()
  localStorage.setItem(DISCLAIMER_STORAGE_KEY, JSON.stringify({ version: DISCLAIMER_VERSION, acceptedAt: '2026-01-01T00:00:00Z' }))
  client = new QueryClient({ defaultOptions: { queries: { retry: retryRead } } })
  fetchSpy = vi.fn(async () => new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 }))
  vi.stubGlobal('fetch', fetchSpy)
  // jsdom has none; the header's theme toggle asks for the system theme.
  vi.stubGlobal('matchMedia', (media: string) => ({
    matches: false, media, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {},
  }))
})

afterEach(() => {
  cleanup()
  client.clear()
  localStorage.clear()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('AppLayout signed out', () => {
  test.each(['/login', '/invite', '/invite/token-1'])('%s: the bare shell, and the shell reads nothing', async (pathname) => {
    mockPathname = pathname
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000) })
    expect(screen.getByText('the page')).toBeInTheDocument()
    expect(document.querySelector('header')).toBeNull()
    expect(document.querySelector('footer')).toBeNull()
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  test('the disclaimer still comes before the sign-in form', async () => {
    localStorage.clear()
    mockPathname = '/login'
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(screen.queryByText('the page')).toBeNull()
  })

  test('a look-alike path is not a sign-in page', async () => {
    mockPathname = '/invites'
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(document.querySelector('header')).not.toBeNull()
  })

  test('elsewhere the full shell is drawn, and its polls wait for a signed-in person', async () => {
    mockPathname = '/graph'
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000) })
    expect(document.querySelector('header')).not.toBeNull()
    expect(document.querySelector('footer')).not.toBeNull()
    expect(requested()).not.toContain('/api/system/stats')
    expect(requested()).not.toContain('/api/navigator/status')
  })

  test('a read the server refused (401) is asked once, not four times', async () => {
    mockPathname = '/graph'
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000) })
    for (const url of ['/api/projects', '/api/users']) {
      expect(requested().filter((u) => u === url).length).toBeLessThanOrEqual(1)
    }
  })

  test('signed out, the header reads neither the project list nor the user directory', async () => {
    mockPathname = '/graph'
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000) })
    expect(requested()).not.toContain('/api/projects')
    expect(requested()).not.toContain('/api/users')
  })
})

describe('AppLayout on the agent\'s full-screen tab', () => {
  test('/graph/agent has neither header nor footer, and still needs the disclaimer', async () => {
    mockPathname = '/graph/agent'
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(screen.getByText('the page')).toBeInTheDocument()
    expect(document.querySelector('header')).toBeNull()
    expect(document.querySelector('footer')).toBeNull()

    cleanup()
    localStorage.clear()
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(screen.queryByText('the page')).toBeNull()
  })

  test('a look-alike path keeps the full shell', async () => {
    mockPathname = '/graph/agents'
    mount()
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(document.querySelector('header')).not.toBeNull()
  })
})
