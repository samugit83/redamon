/**
 * useRemediations Hook
 *
 * A project's remediations, read once per project (`projectKeys.remediations`). The severity and
 * status filters apply to the cached list, so a filter click neither asks the server nor blanks the
 * table. A mutation writes its answer into that list (the PUT answers the row, a DELETE drops it);
 * only a triage run, which creates rows, reads the list again.
 */

import { useCallback, useMemo } from 'react'
import { useQuery, useMutation, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { ApiError, fetchJson, fetchOk } from '@/lib/apiError'
import { projectKeys, queryClass } from '@/lib/queryKeys'
import type { Remediation, RemediationSeverity, RemediationStatus } from '@/lib/cypherfix-types'

const NONE: Remediation[] = []

async function fetchRemediations(projectId: string, signal: AbortSignal): Promise<Remediation[]> {
  const params = new URLSearchParams({ projectId })
  return fetchJson<Remediation[]>(`/api/remediations?${params}`, { signal }, 'Failed to fetch remediations')
}

async function fetchRemediation(id: string): Promise<Remediation> {
  return fetchJson<Remediation>(`/api/remediations/${id}`, { cache: 'no-store' }, 'Failed to fetch remediation')
}

async function updateRemediation(
  id: string,
  data: Partial<Remediation>
): Promise<Remediation> {
  return fetchJson<Remediation>(`/api/remediations/${id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  }, 'Failed to update remediation')
}

async function deleteRemediation(id: string): Promise<void> {
  await fetchOk(`/api/remediations/${id}`, { method: 'DELETE' }, 'Failed to delete remediation')
}

async function updateBlockStatuses(
  id: string,
  fileChanges: Remediation['fileChanges']
): Promise<Remediation> {
  return fetchJson<Remediation>(`/api/remediations/${id}/blocks`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fileChanges }),
  }, 'Failed to update block statuses')
}

function patchRow(client: QueryClient, projectId: string, row: Remediation): void {
  client.setQueryData<Remediation[]>(projectKeys.remediations(projectId), (rows) =>
    rows?.map((r) => (r.id === row.id ? row : r)))
}

function dropRow(client: QueryClient, projectId: string, id: string): void {
  client.setQueryData<Remediation[]>(projectKeys.remediations(projectId), (rows) =>
    rows?.filter((r) => r.id !== id))
}

export interface UseRemediationsOptions {
  projectId: string
  status?: RemediationStatus
  severity?: RemediationSeverity
  enabled?: boolean
}

// Each mutation carries the project it was started in: an answer that lands after a project
// switch patches that project's list, never the one now on screen.
type Scoped<T> = T & { projectId: string }

export function useRemediations({
  projectId,
  status,
  severity,
  enabled = true,
}: UseRemediationsOptions) {
  const queryClient = useQueryClient()

  const query = useQuery({
    queryKey: projectKeys.remediations(projectId),
    queryFn: ({ signal }) => fetchRemediations(projectId, signal),
    enabled: enabled && !!projectId,
    ...queryClass.project,
  })

  const all = query.data ?? NONE
  const remediations = useMemo(
    () => (status || severity
      ? all.filter((r) => (!status || r.status === status) && (!severity || r.severity === severity))
      : all),
    [all, status, severity],
  )

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: Scoped<{ id: string; data: Partial<Remediation> }>) =>
      updateRemediation(id, data),
    onSuccess: (row, { projectId: scope }) => patchRow(queryClient, scope, row),
  })

  const deleteMutation = useMutation({
    mutationFn: ({ id }: Scoped<{ id: string }>) => deleteRemediation(id),
    onSuccess: (_, { projectId: scope, id }) => dropRow(queryClient, scope, id),
  })

  const updateBlocksMutation = useMutation({
    mutationFn: ({ id, fileChanges }: Scoped<{ id: string; fileChanges: Remediation['fileChanges'] }>) =>
      updateBlockStatuses(id, fileChanges),
    onSuccess: (row, { projectId: scope }) => patchRow(queryClient, scope, row),
  })

  const { mutate: update, mutateAsync: updateAsync } = updateMutation
  const { mutate: remove, mutateAsync: removeAsync } = deleteMutation
  const { mutate: updateBlocksOf } = updateBlocksMutation

  const refetch = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: projectKeys.remediations(projectId) })
  }, [queryClient, projectId])

  /** Read one row again (a CodeFix run changed it) and write it into the list. */
  const refreshRemediation = useCallback(async (id: string) => {
    const scope = projectId
    try {
      patchRow(queryClient, scope, await fetchRemediation(id))
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) dropRow(queryClient, scope, id)
      else refetch()
    }
  }, [queryClient, projectId, refetch])

  return {
    /** The rows the filters keep. */
    remediations,
    /** Every row of the project, filtered or not. */
    allRemediations: all,
    isLoading: query.isLoading,
    error: query.error,
    refetch,
    refreshRemediation,
    updateRemediation: useCallback(
      (v: { id: string; data: Partial<Remediation> }) => update({ ...v, projectId }), [update, projectId]),
    deleteRemediation: useCallback((id: string) => remove({ id, projectId }), [remove, projectId]),
    /** Resolve on success and reject with the ApiError, for a caller that must say when it failed. */
    updateRemediationAsync: useCallback(
      (v: { id: string; data: Partial<Remediation> }) => updateAsync({ ...v, projectId }), [updateAsync, projectId]),
    deleteRemediationAsync: useCallback((id: string) => removeAsync({ id, projectId }), [removeAsync, projectId]),
    updateBlocks: useCallback(
      (v: { id: string; fileChanges: Remediation['fileChanges'] }) => updateBlocksOf({ ...v, projectId }),
      [updateBlocksOf, projectId]),
    isUpdating: updateMutation.isPending,
    isDeleting: deleteMutation.isPending,
  }
}
