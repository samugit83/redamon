import { createContext, useContext, useMemo } from 'react'
import { useGraphData } from '@/app/graph/hooks'
import { useGraphViewPrefs } from '@/hooks/useUserPreferences'

interface NodeSlice {
  id: string
  name: string
  type: string
}

interface TypeCounts {
  count: number
  nodes: NodeSlice[]
}

/**
 * True under a form whose project is not saved yet (/projects/new): its id is generated in the
 * browser, so there is no graph to count, and asking /api/graph for it only answers 404.
 */
export const UnsavedProjectContext = createContext(false)

/**
 * The workflow badges count the project's graph by node type. That is the whole /api/graph payload,
 * so it follows the graph page's "Render off" switch for the project: off, the badges stay empty
 * rather than download the graph the person turned off for being too large. Until the switch's
 * saved value is read, nothing is fetched (taking "not read yet" as on would fetch exactly that).
 */
export function useDataNodeCounts(projectId: string | undefined) {
  const unsaved = useContext(UnsavedProjectContext)
  const countedId = unsaved ? null : projectId ?? null
  const { renderEnabled, isLoading: prefsLoading } = useGraphViewPrefs(countedId)
  const { data, isLoading } = useGraphData(countedId, undefined, !prefsLoading && renderEnabled)

  const dataNodeCounts = useMemo(() => {
    const map = new Map<string, TypeCounts>()
    if (!data?.nodes?.length) return map

    for (const node of data.nodes) {
      let entry = map.get(node.type)
      if (!entry) {
        entry = { count: 0, nodes: [] }
        map.set(node.type, entry)
      }
      entry.count++
      entry.nodes.push({ id: node.id, name: node.name, type: node.type })
    }

    return map
  }, [data])

  return { dataNodeCounts, isLoading }
}
