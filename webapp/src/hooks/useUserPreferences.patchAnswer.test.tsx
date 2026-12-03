/**
 * The preferences PATCH answers 204 with no body (R-missing#4): the hook keeps the value it sent
 * and never needs the server's blob. A write answered after a newer value was queued for the same
 * key leaves the newer value on screen; a failed write is still reported and rolled back.
 *
 * Run: npx vitest run src/hooks/useUserPreferences.patchAnswer.test.tsx
 */
import { describe, test, expect, beforeEach, afterEach, vi } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { createElement } from 'react'

import { useUserPreferences, useTableFilterPrefs, useNodeDetailsPrefs, usePreferencePersistError } from './useUserPreferences'

function makeWrapper() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0, staleTime: 0 } } })
  const wrapper = ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client }, children)
  return { wrapper, client }
}

/** A server that stores each key as sent and answers every PATCH 204, as the route does. */
function installServer(initial: Record<string, unknown> = {}) {
  const state: Record<string, unknown> = { ...initial }
  const patches: { featureKey: string; value: unknown }[] = []
  let hold: Promise<void> | null = null
  const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
    if (init?.method === 'PATCH') {
      const body = JSON.parse(init.body as string)
      patches.push(body)
      if (hold) await hold
      state[body.featureKey] = body.value
      return new Response(null, { status: 204 })
    }
    return new Response(JSON.stringify(state), { status: 200, headers: { 'Content-Type': 'application/json' } })
  })
  globalThis.fetch = fetchMock as unknown as typeof fetch
  return {
    state, patches, fetchMock,
    holdPatches: () => { let release!: () => void; hold = new Promise<void>((r) => { release = r }); return () => { hold = null; release() } },
  }
}

async function tick(ms: number) {
  await act(async () => {
    vi.advanceTimersByTime(ms)
    await vi.advanceTimersByTimeAsync(0)
  })
}

const cached = (client: QueryClient) => client.getQueryData(['user-preferences']) as Record<string, unknown>

beforeEach(() => vi.useFakeTimers())
afterEach(() => vi.useRealTimers())

describe('a 204 answer', () => {
  test('keeps the value sent, stores it, and clears a previous failure', async () => {
    const { state } = installServer()
    const { wrapper, client } = makeWrapper()
    client.setQueryData(['user-preferences-persist-error'], new Error('earlier'))
    const { result } = renderHook(() => ({ prefs: useUserPreferences(), error: usePreferencePersistError() }), { wrapper })
    await vi.waitFor(() => expect(result.current.prefs.isLoading).toBe(false))

    act(() => { result.current.prefs.updatePref('theme', 'dark') })
    await tick(500)

    expect(state.theme).toBe('dark')
    expect(cached(client).theme).toBe('dark')
    expect(result.current.error).toBeNull()
  })

  test('for an older write does not replace a newer value queued for the same key', async () => {
    const server = installServer()
    const { wrapper, client } = makeWrapper()
    const { result } = renderHook(() => useUserPreferences(), { wrapper })
    await vi.waitFor(() => expect(result.current.isLoading).toBe(false))

    const release = server.holdPatches()
    act(() => { result.current.updatePref('theme', 'dark') })
    await tick(450)
    expect(server.patches).toHaveLength(1)
    act(() => { result.current.updatePref('theme', 'light') })
    release()
    await tick(0)
    expect(cached(client).theme).toBe('light')

    await tick(450)
    expect(server.patches.map((p) => p.value)).toEqual(['dark', 'light'])
    expect(cached(client).theme).toBe('light')
    expect(server.state.theme).toBe('light')
  })

  test("two writers' keys both survive, with no blob coming back", async () => {
    const { state } = installServer({ tableFilters: { p0: { keep: { x: 1 } } } })
    const { wrapper, client } = makeWrapper()
    const columns = renderHook(() => useNodeDetailsPrefs('Domain'), { wrapper })
    const filters = renderHook(() => useTableFilterPrefs('p1', 'nodeInspector:Domain'), { wrapper })
    await vi.waitFor(() => expect(filters.result.current.isLoading).toBe(false))

    act(() => { columns.result.current.setHiddenColumns(['port']) })
    await tick(100)
    act(() => { filters.result.current.setStoredFilters({ 'prop:status': { selected: ['live'] } }) })
    await tick(900)

    const filtersStored = state.tableFilters as Record<string, Record<string, unknown>>
    expect(Object.keys(filtersStored).sort()).toEqual(['p0', 'p1'])
    expect((cached(client).nodeDetailsTable as Record<string, unknown>).Domain).toEqual({ hiddenColumns: ['port'] })
    expect((cached(client).tableFilters as Record<string, unknown>).p1).toBeTruthy()
  })
})

test('a failed write is still reported and rolled back', async () => {
  const { wrapper, client } = makeWrapper()
  globalThis.fetch = vi.fn(async (_url: string | URL | Request, init?: RequestInit) =>
    init?.method === 'PATCH'
      ? new Response(JSON.stringify({ error: 'Failed to update preferences', code: 'P1001' }), { status: 500 })
      : new Response(JSON.stringify({ theme: 'light' }), { status: 200 }),
  ) as unknown as typeof fetch
  vi.spyOn(console, 'error').mockImplementation(() => {})
  const { result } = renderHook(() => ({ prefs: useUserPreferences(), error: usePreferencePersistError() }), { wrapper })
  await vi.waitFor(() => expect(result.current.prefs.isLoading).toBe(false))

  act(() => { result.current.prefs.updatePref('theme', 'dark') })
  await tick(500)

  expect(cached(client).theme).toBe('light')
  expect(result.current.error?.message).toMatch(/P1001/)
})
