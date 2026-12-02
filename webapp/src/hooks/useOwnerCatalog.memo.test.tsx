/**
 * PAGE-1: the owner catalog is a context value around the graph page's Other Scans modal and AI
 * drawer. A new object per render re-rendered every memoized consumer under the provider with each
 * render of the page; it is now the same object until something in it changes.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useOwnerCatalog.memo.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { renderHook, waitFor, cleanup } from '@testing-library/react'
import { useOwnerCatalog } from './useOwnerCatalog'

const CATALOG = { providers: [], jevProviders: [], attackSkills: [], tradecraftResources: [], mcpServers: [], keys: { githubAccessToken: true } }

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('useOwnerCatalog keeps its value across renders', () => {
  test('the same object until the answer changes it', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify(CATALOG), { status: 200 })))
    const { result, rerender } = renderHook(
      ({ n }: { n: number }) => { void n; return useOwnerCatalog('p1', { enabled: true, models: false, pickRefusal: null }) },
      { initialProps: { n: 0 } },
    )
    const loading = result.current
    rerender({ n: 1 })
    expect(result.current).toBe(loading)
    await waitFor(() => expect(result.current?.status).toBe('ready'))
    const ready = result.current
    expect(ready).not.toBe(loading)
    rerender({ n: 2 })
    rerender({ n: 3 })
    expect(result.current).toBe(ready)
    expect(result.current?.catalog?.keys.githubAccessToken).toBe(true)
  })

  test('null while not enabled', () => {
    const { result } = renderHook(() => useOwnerCatalog('p1', { enabled: false, models: false, pickRefusal: null }))
    expect(result.current).toBeNull()
  })
})
