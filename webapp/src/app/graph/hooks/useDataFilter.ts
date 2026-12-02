'use client'

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { GraphData, GraphLink, GraphNode } from '../types'

/**
 * The selected Data filter, which belongs to one project's saved views.
 *
 * A switch drops it in the same render: a filter id kept from project A made B's
 * tables, counts and bottom bar read the empty result of A's filter while the
 * map drew B's whole graph.
 */
export function useFilterSelection(projectId: string | null) {
  const [selection, setSelection] = useState<{ projectId: string | null; id: string | null }>({ projectId, id: null })
  if (selection.projectId !== projectId) setSelection({ projectId, id: null })
  const selectedFilterId = selection.projectId === projectId ? selection.id : null
  const setSelectedFilterId = useCallback((id: string | null) => setSelection({ projectId, id }), [projectId])
  return [selectedFilterId, setSelectedFilterId] as const
}

type ExecuteResult = { nodes: GraphNode[]; links: GraphLink[] } | { error: string }

interface FilterToast {
  error: (message: string, title?: string) => void
}

export interface DataFilterGraphInput {
  projectId: string | null
  /** The selected filter's Cypher, or null with no filter selected. */
  selectedFilterCypherQuery: string | null
  executeCypher: (cypher: string) => Promise<ExecuteResult>
  /** Re-runs the filter when it changes, so the filtered view follows live scan data. */
  refreshKey: number
  toast: FilterToast
}

/**
 * The selected Data filter's result.
 *
 * Loading is derived, never stored: it is true exactly while a filter is
 * selected and no answer for that (project, query) has arrived. A flag set
 * before the query and cleared in its callback stayed set forever when the
 * filter was cleared, deleted or the project switched while the query ran (the
 * cancelled callback never cleared it). A refresh keeps the previous answer on
 * screen instead of blanking the map to a spinner.
 */
export function useDataFilterGraph({
  projectId, selectedFilterCypherQuery, executeCypher, refreshKey, toast,
}: DataFilterGraphInput) {
  const queryKey = projectId && selectedFilterCypherQuery ? `${projectId}\u0000${selectedFilterCypherQuery}` : null
  const [answer, setAnswer] = useState<{ key: string; data: GraphData | null } | null>(null)
  const filterErrorShownRef = useRef<string | null>(null)
  // The toast context changes with every toast; re-running the filter for that would loop.
  const toastRef = useRef(toast)
  useLayoutEffect(() => { toastRef.current = toast })

  useEffect(() => {
    if (!projectId || !selectedFilterCypherQuery || !queryKey) return
    let cancelled = false
    executeCypher(selectedFilterCypherQuery).then(result => {
      if (cancelled) return
      const toast = toastRef.current
      if ('error' in result) {
        setAnswer({ key: queryKey, data: null })
        // The unfiltered graph is drawn while the filter stays selected, so say
        // why; once per filter and reason, since live scans re-run it often.
        const key = `${selectedFilterCypherQuery}\u0000${result.error}`
        if (filterErrorShownRef.current !== key) {
          filterErrorShownRef.current = key
          toast.error(result.error, 'Data filter failed: showing the unfiltered graph')
        }
      } else {
        filterErrorShownRef.current = null
        setAnswer({ key: queryKey, data: { nodes: result.nodes, links: result.links, projectId } })
      }
    })
    return () => { cancelled = true }
  }, [projectId, selectedFilterCypherQuery, queryKey, executeCypher, refreshKey])

  const current = queryKey !== null && answer?.key === queryKey
  return {
    filterGraphData: current ? answer.data : null,
    filterLoading: queryKey !== null && !current,
  }
}
