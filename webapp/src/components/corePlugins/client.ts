'use client'

import { useCallback } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { fetchJson, fetchOk } from '@/lib/apiError'
import type { AddedPlugins } from '@/lib/corePlugins/addPlugin'
import type { CoreState } from '@/lib/corePlugins/coreState'
import type { Mark } from '@/lib/corePlugins/noticeMarks'
import type { OperationNow } from '@/lib/corePlugins/operation'
import type { RemovalPlan } from '@/lib/corePlugins/removal'
import type { UpdateFollow } from '@/lib/corePlugins/updateFollow'

/** The browser's side of /api/core-plugins: what each call sends, and which answers are kept. */
const STATE_KEY = ['core-plugins', 'state'] as const
const FOLLOW_KEY = ['core-plugins', 'update-follow'] as const
const STATE_TTL_MS = 5 * 60_000
const FOLLOW_TTL_MS = 30 * 60_000

const base = (pluginId: string) => `/api/core-plugins/${encodeURIComponent(pluginId)}`
const post = (body: object): RequestInit => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })

export type Operation = 'install' | 'update' | 'remove' | 'give-up'

/** An operation of Root, with Root's password. The proof is good for this one request. */
export const runOperation = (pluginId: string, operation: Operation, body: object, stepUpPassword: string) =>
  fetchJson<unknown>(`${base(pluginId)}/${operation}`, post({ ...body, stepUpPassword }), 'The plugin operation could not be started')

export const addPlugin = (what: { accessKey: string } | { repository: string }, stepUpPassword: string) =>
  fetchJson<AddedPlugins>('/api/core-plugins/add', post({ ...what, stepUpPassword }), 'The plugin could not be added')

export const renewCoreAccess = (pluginId: string, accessKey: string, stepUpPassword: string) =>
  fetchJson<AddedPlugins>(`${base(pluginId)}/access-key`, post({ accessKey, stepUpPassword }), 'The access key could not be stored')

/** The key of a Sandboxed plugin: for whoever holds platform:plugins, without a password. `pluginId` only when it renews one. */
export const storeSandboxedKey = (accessKey: string, pluginId?: string) =>
  fetchJson<unknown>('/api/plugins/access-keys', post({ accessKey, ...(pluginId ? { pluginId } : {}) }), 'The access key could not be stored')

export const readRemovalPlan = (pluginId: string) =>
  fetchJson<RemovalPlan>(`${base(pluginId)}/removal-plan`, { cache: 'no-store' }, 'What removing it does could not be read')

export const readOperationNow = (pluginId: string) =>
  fetchJson<OperationNow>(`${base(pluginId)}/operation`, { cache: 'no-store' }, 'The state of the operation could not be read')

/** What this person is told, and which Core plugins are installed. Nothing is shown when it can't be read: a notice never blocks a page. */
export function useCoreState(): CoreState | undefined {
  return useQuery<CoreState>({
    queryKey: STATE_KEY,
    queryFn: () => fetchJson<CoreState>('/api/core-plugins/state', { cache: 'no-store' }, 'The state of the plugins could not be read'),
    staleTime: STATE_TTL_MS,
    refetchInterval: STATE_TTL_MS,
    retry: false,
  }).data
}

export function useUpdateFollow(enabled: boolean) {
  return useQuery<UpdateFollow>({
    queryKey: FOLLOW_KEY,
    queryFn: () => fetchJson<UpdateFollow>('/api/core-plugins/update-follow', { cache: 'no-store' }, 'The plugins could not be checked'),
    staleTime: FOLLOW_TTL_MS,
    retry: false,
    enabled,
  })
}

/** Reads again everything that an operation or a new key changes. */
export function useReloadPlugins(): () => Promise<void> {
  const queries = useQueryClient()
  return useCallback(async () => {
    await Promise.all([queries.invalidateQueries({ queryKey: ['plugins'] }), queries.invalidateQueries({ queryKey: ['core-plugins'] })])
  }, [queries])
}

/** Keeps what this person closed or put off, then reads the notices again. A failure keeps the notice on screen. */
export function useNoticeMark(): (pluginId: string, mark: Mark) => Promise<void> {
  const queries = useQueryClient()
  return useCallback(async (pluginId, mark) => {
    try {
      await fetchOk(`${base(pluginId)}/notice`, post({ mark }), 'Your choice could not be kept')
    } catch (e) {
      console.error('[core-plugins]', e)
    }
    await queries.invalidateQueries({ queryKey: STATE_KEY })
  }, [queries])
}
