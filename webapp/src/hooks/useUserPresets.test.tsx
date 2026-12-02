/**
 * The person's preset list is one query for the preset drawer and the Recon Presets window
 * (PROJ-6): one request for both, a delete takes the row out of both, a save reads it again.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useUserPresets.test.tsx
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { act, cleanup, waitFor } from '@testing-library/react'
import { renderHook } from '@/hooks/__testing__/queryRender'
import { presetRemoved, presetsChanged, useUserPresets } from './useUserPresets'

const row = (id: string) => ({ id, name: `Preset ${id}`, description: '', createdAt: '2026-01-01T00:00:00Z' })
let rows: ReturnType<typeof row>[]
let fetchMock: ReturnType<typeof vi.fn>

beforeEach(() => {
  rows = [row('p1'), row('p2')]
  fetchMock = vi.fn(async () => new Response(JSON.stringify(rows), { status: 200 }))
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('useUserPresets', () => {
  test('two readers make one request, for this person only', async () => {
    const { result } = renderHook(() => [useUserPresets('user-1'), useUserPresets('user-1')])
    await waitFor(() => expect(result.current[0].data).toHaveLength(2))
    expect(result.current[1].data).toEqual(result.current[0].data)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock.mock.calls[0][0]).toBe('/api/presets?userId=user-1')
  })

  test('not read while closed', async () => {
    renderHook(() => useUserPresets('user-1', { enabled: false }))
    await act(async () => {})
    expect(fetchMock).not.toHaveBeenCalled()
  })

  test('a delete takes the row out of every reader without a read; a save reads the list again', async () => {
    const { result, queryClient } = renderHook(() => [useUserPresets('user-1'), useUserPresets('user-1')])
    await waitFor(() => expect(result.current[0].data).toHaveLength(2))
    act(() => presetRemoved(queryClient, 'user-1', 'p1'))
    await waitFor(() => expect(result.current[0].data?.map(p => p.id)).toEqual(['p2']))
    expect(result.current[1].data?.map(p => p.id)).toEqual(['p2'])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    rows = [row('p2'), row('p3')]
    await act(() => presetsChanged(queryClient, 'user-1'))
    await waitFor(() => expect(result.current[0].data?.map(p => p.id)).toEqual(['p2', 'p3']))
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })
})
