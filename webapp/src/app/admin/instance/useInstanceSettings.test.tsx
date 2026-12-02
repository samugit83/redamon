/**
 * The instance settings are one query for the admin console (X-2): the Instance page and the audit
 * viewer's retention line share one request, and a save on the page replaces the cached answer and
 * the password policy read.
 *
 * Run: npx vitest run --no-file-parallelism src/app/admin/instance/useInstanceSettings.test.tsx
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { act, cleanup, waitFor } from '@testing-library/react'
import { renderHook } from '@/hooks/__testing__/queryRender'
import { staticKeys } from '@/lib/queryKeys'
import { instanceSettingsSaved, useInstanceSettings } from './useInstanceSettings'
import type { InstanceSettingsView } from './instanceView'

const SETTINGS: InstanceSettingsView = { canManageSecurityPolicy: true, sharingPolicy: { adminsSeeAllShares: true }, auditRetentionDays: 90 }
let fetchMock: ReturnType<typeof vi.fn>

beforeEach(() => {
  fetchMock = vi.fn(async () => new Response(JSON.stringify(SETTINGS), { status: 200 }))
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const seesAllShares = (s: InstanceSettingsView) => (s.sharingPolicy as { adminsSeeAllShares?: boolean }).adminsSeeAllShares === true

describe('useInstanceSettings', () => {
  test('three readers, one request', async () => {
    const { result } = renderHook(() => [
      useInstanceSettings(),
      useInstanceSettings({ select: seesAllShares }),
      useInstanceSettings({ select: (s) => s.auditRetentionDays }),
    ] as const)
    await waitFor(() => expect(result.current[0].data).toEqual(SETTINGS))
    expect(result.current[1].data).toBe(true)
    expect(result.current[2].data).toBe(90)
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  test('a save replaces the cached answer without a read, and the password policy is read again', async () => {
    const { result, queryClient } = renderHook(() => useInstanceSettings())
    await waitFor(() => expect(result.current.data).toEqual(SETTINGS))
    queryClient.setQueryData(staticKeys.passwordPolicy(), { minLength: 12 })
    const next = { ...SETTINGS, auditRetentionDays: 30 }
    act(() => instanceSettingsSaved(queryClient, next))
    await waitFor(() => expect(result.current.data).toEqual(next))
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(queryClient.getQueryState(staticKeys.passwordPolicy())?.isInvalidated).toBe(true)
  })

  test('a refusal stays an error with its status, for the reader to decide', async () => {
    fetchMock.mockImplementation(async () => new Response(JSON.stringify({ error: 'Forbidden', code: 'forbidden' }), { status: 403 }))
    const { result } = renderHook(() => useInstanceSettings())
    await waitFor(() => expect(result.current.isError).toBe(true))
    expect((result.current.error as { status?: number }).status).toBe(403)
  })
})
