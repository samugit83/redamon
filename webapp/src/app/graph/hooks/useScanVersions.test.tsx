/**
 * The version list's error carries what the route said and the HTTP status, so
 * the page can show why the switch is empty instead of a bare "Failed to load".
 *
 * Freshness audit: the list was served from the cache on a return to /graph, so a recon run
 * elsewhere (another tab, MCP, the scheduler) never showed its new version. It is asked again on
 * every mount, behind the list on screen, and when a scan ends while the page watches.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { renderHook, waitFor, cleanup } from '@testing-library/react'
import type { ReactNode } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import { useScanVersions } from './useScanVersions'

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('useScanVersions', () => {
  test('a failed list exposes the route reason, its code and the status', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(
      JSON.stringify({ error: 'Failed to list versions', code: 'P2024' }), { status: 500 })))
    const { result } = renderHook(() => useScanVersions('p1'), { wrapper })
    await waitFor(() => expect(result.current.error).toBeTruthy())
    expect(result.current.error?.message).toBe('Failed to list versions (P2024 · HTTP 500)')
    expect(result.current.versions).toEqual([])
  })

  test('a list that got no answer is a network error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch') }))
    const { result } = renderHook(() => useScanVersions('p1'), { wrapper })
    await waitFor(() => expect(result.current.error?.message).toBe('Failed to load scan versions (network_error)'))
  })

  test('a good list is returned as before', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      versions: [{ id: 'v1', seq: 1, label: 'Scan 1', isCurrent: true }], activating: false,
    }), { status: 200 })))
    const { result } = renderHook(() => useScanVersions('p1'), { wrapper })
    await waitFor(() => expect(result.current.versions).toHaveLength(1))
    expect(result.current.currentVersion?.id).toBe('v1')
  })
})

describe('a version made elsewhere', () => {
  const list = (...ids: string[]) => new Response(JSON.stringify({
    versions: ids.map((id, i) => ({ id, seq: i + 1, label: `Scan ${i + 1}`, isCurrent: i === ids.length - 1 })),
    activating: false,
  }), { status: 200 })

  test('shows on the next mount: the cached list at once, the new one behind it', async () => {
    let release: (r: Response) => void = () => {}
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(list('v1'))
      .mockImplementationOnce(() => new Promise<Response>(r => { release = r }))
    vi.stubGlobal('fetch', fetchMock)
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const shared = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>

    const first = renderHook(() => useScanVersions('p1'), { wrapper: shared })
    await waitFor(() => expect(first.result.current.versions).toHaveLength(1))
    first.unmount()

    const back = renderHook(() => useScanVersions('p1'), { wrapper: shared })
    expect(back.result.current.versions).toHaveLength(1)
    expect(back.result.current.isLoading).toBe(false)
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))
    release(list('v1', 'v2'))
    await waitFor(() => expect(back.result.current.currentVersion?.id).toBe('v2'))
  })

  test('the page asks the list again when a scan it watched ends', () => {
    const pageSrc = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')
    const at = pageSrc.indexOf('useLiveCompletion(projectId, scanStatuses, ended => {')
    expect(at).toBeGreaterThan(-1)
    expect(pageSrc.slice(at, pageSrc.indexOf('\n  })', at))).toContain('refreshScanVersions()')
  })
})
