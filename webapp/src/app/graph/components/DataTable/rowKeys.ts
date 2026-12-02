import type { TableRow } from '../../hooks/useTableData'
import { toDateMs } from '../../utils/columnFilters'
import { nodeUpdatedAt } from '../RedZoneTables/updatedAt'

/*
 * The sort and search keys of an All Nodes row, each computed once per row object.
 *
 * useTableData builds new row objects only when the graph data changes, so a WeakMap keyed by
 * the row caches per row set: every comparison of a sort, every search keystroke and every
 * render reads the cached key, a node-type toggle (a new array of the same rows) keeps it, and
 * the entries go when the rows do. Parsing inside the comparator cost up to eight date parses
 * per comparison (TABLE-4).
 */

const updatedMsByRow = new WeakMap<TableRow, number | null>()

/** The row's write time in epoch ms, or null when the node has none. */
export function updatedMsOf(row: TableRow): number | null {
  let ms = updatedMsByRow.get(row)
  if (ms === undefined) {
    ms = toDateMs(nodeUpdatedAt(row.node.properties))
    updatedMsByRow.set(row, ms)
  }
  return ms
}

interface SearchKey {
  name: string
  type: string
}

const searchKeyByRow = new WeakMap<TableRow, SearchKey>()

function searchKeyOf(row: TableRow): SearchKey {
  let key = searchKeyByRow.get(row)
  if (!key) {
    key = { name: row.node.name?.toLowerCase() || '', type: row.node.type?.toLowerCase() || '' }
    searchKeyByRow.set(row, key)
  }
  return key
}

/** Whether the row's name or type contains `needle`, which the caller has already lowercased. */
export function matchesSearch(row: TableRow, needle: string): boolean {
  const key = searchKeyOf(row)
  return key.name.includes(needle) || key.type.includes(needle)
}
