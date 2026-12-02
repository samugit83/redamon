'use client'

import type { QueryClient } from '@tanstack/react-query'
import { fetchJson, toApiError } from '@/lib/apiError'
import type { DirectoryRow, UserDetail } from '@/lib/authz/userDirectory'
import { adminKeys, editRows } from '../consoleList'

export function readAccount(id: string, signal?: AbortSignal): Promise<UserDetail> {
  return fetchJson<UserDetail>(`/api/admin/users/${encodeURIComponent(id)}`, { cache: 'no-store', signal }, 'Could not read the account')
}

/** Writes an account's row into every cached directory list, where it is listed. */
export function patchAccountRow(client: QueryClient, row: DirectoryRow): void {
  editRows<DirectoryRow>(client, adminKeys.users(), 'users', (rows) => rows.map((r) => (r.id === row.id ? row : r)))
}

/** Takes an account that is gone out of every cached directory list. */
export function dropAccountRow(client: QueryClient, id: string): void {
  editRows<DirectoryRow>(client, adminKeys.users(), 'users', (rows) => rows.filter((r) => r.id !== id))
}

/** After a delete: out of the lists, and its cached detail and tokens with it. */
export function forgetAccount(client: QueryClient, id: string): void {
  dropAccountRow(client, id)
  client.removeQueries({ queryKey: adminKeys.user(id) })
  client.removeQueries({ queryKey: adminKeys.userTokens(id) })
}

/**
 * After a row action: reads the one account again (its detail, whose `user` is the directory row
 * with the actions now open on it) and writes it in place. Re-reading the list instead dropped the
 * rows "Load more" reached, and with the row any dialog still showing its result (ADM-3). An
 * account that is gone (404) leaves the lists.
 */
export async function rereadAccount(client: QueryClient, id: string): Promise<void> {
  try {
    const detail = await client.fetchQuery({
      queryKey: adminKeys.user(id),
      queryFn: ({ signal }) => readAccount(id, signal),
      staleTime: 0,
    })
    patchAccountRow(client, detail.user)
  } catch (err) {
    if (toApiError(err, 'Could not read the account').status === 404) dropAccountRow(client, id)
    else throw err
  }
}
