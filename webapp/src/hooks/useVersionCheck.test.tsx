/**
 * useVersionCheck is mounted by the footer and the update modal on every page, and again by the
 * login and settings pages: all of them share one request, remembered for the hour.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, waitFor, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useVersionCheck } from './useVersionCheck'

const fetchMock = vi.fn()

function Probe({ name }: { name: string }) {
  const v = useVersionCheck()
  return (
    <div data-testid={name}>
      {v.currentVersion}|{v.latestVersion ?? 'none'}|{v.updateAvailable ? 'update' : 'current'}|{v.isDismissed ? 'dismissed' : 'shown'}|{v.changelog.length}
      <button type="button" onClick={v.dismissUpdate}>dismiss {name}</button>
    </div>
  )
}

function newClient() {
  // The app's defaults (QueryProvider): the hook must not depend on a test-only retry setting.
  return new QueryClient({ defaultOptions: { queries: { staleTime: 60_000, gcTime: 5 * 60_000, refetchOnWindowFocus: false } } })
}

function answer(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const NEWER = {
  current_version: '8.0.3',
  latest_version: '8.1.0',
  changelog: [{ version: '8.1.0', date: '2026-12-10', sections: [{ title: 'Added', items: ['x'] }] }],
}

beforeEach(() => {
  fetchMock.mockReset()
  fetchMock.mockImplementation(async () => answer(NEWER))
  vi.stubGlobal('fetch', fetchMock)
  localStorage.clear()
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('useVersionCheck', () => {
  test('two mounts make one request and read the same answer', async () => {
    const client = newClient()
    render(
      <QueryClientProvider client={client}>
        <Probe name="footer" />
        <Probe name="modal" />
      </QueryClientProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('footer').textContent).toContain('8.0.3|8.1.0|update|shown|1'))
    expect(screen.getByTestId('modal').textContent).toContain('8.0.3|8.1.0|update|shown|1')
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock).toHaveBeenCalledWith('/api/version/check')
  })

  test('a page mounted later within the hour asks nothing', async () => {
    const client = newClient()
    const { rerender } = render(
      <QueryClientProvider client={client}><Probe name="footer" /></QueryClientProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('footer').textContent).toContain('8.1.0'))
    rerender(
      <QueryClientProvider client={client}>
        <Probe name="footer" />
        <Probe name="settings" />
      </QueryClientProvider>,
    )
    expect(screen.getByTestId('settings').textContent).toContain('8.0.3|8.1.0|update')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  test('a failed request leaves the defaults and is not retried', async () => {
    fetchMock.mockImplementation(async () => answer({ error: 'x' }, 500))
    const client = newClient()
    render(<QueryClientProvider client={client}><Probe name="footer" /></QueryClientProvider>)
    await waitFor(() => expect(client.getQueryState(['version-check'])?.status).toBe('error'))
    expect(screen.getByTestId('footer').textContent).toContain('0.0.0|none|current|shown|0')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  test('a dismissed release stays dismissed on the next mount, which asks nothing', async () => {
    const client = newClient()
    render(
      <QueryClientProvider client={client}>
        <Probe name="footer" />
      </QueryClientProvider>,
    )
    await waitFor(() => expect(screen.getByTestId('footer').textContent).toContain('update|shown'))
    act(() => screen.getByText('dismiss footer').click())
    expect(screen.getByTestId('footer').textContent).toContain('update|dismissed')
    expect(localStorage.getItem('redamon-dismissed-version')).toBe('8.1.0')
    cleanup()

    render(<QueryClientProvider client={client}><Probe name="again" /></QueryClientProvider>)
    expect(screen.getByTestId('again').textContent).toContain('8.1.0|update|dismissed')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})
