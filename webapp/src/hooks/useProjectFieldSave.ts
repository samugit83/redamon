'use client'

import { useCallback } from 'react'
import { useToast } from '@/components/ui'
import { toApiError } from '@/lib/apiError'
import { STALE_FIELD_NOTICE, reloadProjectRow, saveProjectFields } from '@/lib/projectFieldSave'
import { toProjectSummary, type ProjectRead, type ProjectSummary } from '@/lib/projectSummary'
import { markProjectsStale } from '@/lib/projectStale'
import { announceProjectWrite } from '@/lib/projectVersion'

/**
 * The project fields the graph page saves one at a time. Not the agent model: the drawer's picker
 * changes the open chat's own model (useChatModel), never the project's.
 */
export type HeaderProjectField = 'stealthMode'

/**
 * One field of the open project saved from the graph page (stealth mode), with the
 * row's version as the header last read it (step 5.2, SH-40): a value someone else changed since is
 * refused, and the header then takes the row as it is now instead of overwriting it. A saved field
 * moves the header's version forward, so the next save is not refused for this one.
 *
 * The whole row (the save's answer, the read after a refusal) is announced before the summary is
 * handed over: the cached row takes every column at that version, and the summary is then no newer.
 */
export function useProjectFieldSave(
  projectId: string | null | undefined,
  currentProject: ProjectSummary | null,
  setCurrentProject: (project: ProjectSummary | null) => void,
): (field: HeaderProjectField, value: boolean, failure: string) => Promise<void> {
  const toast = useToast()
  return useCallback(async (field, value, failure) => {
    if (!projectId) return
    try {
      const saved = await saveProjectFields(projectId, { [field]: value }, currentProject?.updatedAt, failure)
      if (!saved.ok) {
        toast.warning(STALE_FIELD_NOTICE)
        const row = await reloadProjectRow(projectId)
        // The row read now is the version the next click saves with. Without an answer the provider
        // reads it again itself (with its retries), so the next click is not refused once more.
        if (row) {
          announceProjectWrite(projectId, row.updatedAt, row)
          setCurrentProject(toProjectSummary(row as unknown as ProjectRead))
        } else {
          markProjectsStale(projectId)
        }
        return
      }
      if (saved.version) announceProjectWrite(projectId, saved.version, saved.row)
      else markProjectsStale(projectId)
      if (currentProject) {
        setCurrentProject({ ...currentProject, [field]: value, ...(saved.version ? { updatedAt: saved.version } : {}) })
      }
    } catch (error) {
      console.error(`Failed to save ${field}:`, error)
      toast.error(toApiError(error, failure).message)
    }
  }, [projectId, currentProject, setCurrentProject, toast])
}
