'use client'

/**
 * All Nodes as the graph page shows it: the table, reading its search from the page's
 * AllNodesView store and reporting what it shows back to it, so a keystroke in the tabs' search
 * box re-renders this table and the tabs, not GraphPage.
 */
import { memo, type ComponentProps } from 'react'
import { DataTable } from '../DataTable/DataTable'
import { useAllNodesSearch, type AllNodesView } from '../../allNodesView'

type DataTableProps = ComponentProps<typeof DataTable>

export const AllNodesTable = memo(function AllNodesTable({
  view,
  ...table
}: Omit<DataTableProps, 'globalFilter' | 'onGlobalFilterChange' | 'onShownRows'> & { view: AllNodesView }) {
  const search = useAllNodesSearch(view)
  return <DataTable {...table} globalFilter={search} onGlobalFilterChange={view.setSearch} onShownRows={view.setShown} />
})
