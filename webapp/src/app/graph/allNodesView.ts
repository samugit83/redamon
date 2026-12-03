'use client'

/**
 * The All Nodes view's search and what its table shows, held outside GraphPage. The search box sits
 * in the view tabs and the table renders the rows; both read this store, so a keystroke re-renders
 * those two leaves, never the page (TABLE-16). The page reads it only when an export is asked for.
 *
 * The table reports what it shows after its search, column filters and sort, every page: the tabs'
 * counter and the export follow it, as Node Inspector's do (NEW-TABLE-3). Before the table's code
 * has loaded, both fall back to the rows the search alone matches.
 */
import { useState, useSyncExternalStore } from 'react'
import type { TableRow } from './hooks/useTableData'
import { matchesSearch } from './components/DataTable/rowKeys'

export interface ShownRows {
  count: number
  /** The rows the table shows, in its sort, every page; read when an export runs. */
  read: () => TableRow[]
}

export interface AllNodesViewState {
  search: string
  /** Null while no table is mounted. */
  shown: ShownRows | null
}

export class AllNodesView {
  private state: AllNodesViewState = { search: '', shown: null }
  private readonly listeners = new Set<() => void>()

  getSnapshot = (): AllNodesViewState => this.state

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => { this.listeners.delete(listener) }
  }

  /** Also takes an updater: the table hands it to TanStack as its global filter setter. */
  setSearch = (next: string | ((prev: string) => string)): void => {
    const search = typeof next === 'function' ? next(this.state.search) : next
    if (search === this.state.search) return
    this.update({ ...this.state, search })
  }

  setShown = (shown: ShownRows | null): void => {
    if (shown === this.state.shown) return
    this.update({ ...this.state, shown })
  }

  /** What an export of `rows` writes: what the table shows, else the rows the search matches. */
  exportRows = (rows: readonly TableRow[]): TableRow[] => this.state.shown?.read() ?? searched(rows, this.state.search)

  private update(next: AllNodesViewState): void {
    this.state = next
    for (const listener of [...this.listeners]) listener()
  }
}

export function searched(rows: readonly TableRow[], search: string): TableRow[] {
  if (!search) return rows.slice()
  const needle = search.toLowerCase()
  return rows.filter(row => matchesSearch(row, needle))
}

/** One store per page instance. */
export function useAllNodesViewStore(): AllNodesView {
  const [view] = useState(() => new AllNodesView())
  return view
}

export function useAllNodesView(view: AllNodesView): AllNodesViewState {
  return useSyncExternalStore(view.subscribe, view.getSnapshot, view.getSnapshot)
}

/** The search alone: a change of what the table shows does not re-render the reader. */
export function useAllNodesSearch(view: AllNodesView): string {
  const read = () => view.getSnapshot().search
  return useSyncExternalStore(view.subscribe, read, read)
}
