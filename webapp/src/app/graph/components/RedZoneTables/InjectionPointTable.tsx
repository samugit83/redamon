'use client'

import { memo, useMemo, useState } from 'react'
import { RedZoneTableShell } from './RedZoneTableShell'
import { useRedZoneTable } from './useRedZoneTable'
import { normalizeSeverity } from './types'
import type { RedZoneExportConfig } from './exportCsv'
import { useRedZoneFilters, type RedZoneFilterColumn } from './useRedZoneFilters'
import {
  UPDATED_AT_COLUMN,
  UpdatedAtCell,
  UpdatedAtTh,
  useUpdatedAtSort,
} from './updatedAt'
import { NODE_ID_COLUMN, NodeIdCell, NodeIdTh } from './nodeId'
import { MuteNodeButton } from '../MuteNode'
import { SeverityBadge, Mono, Truncated, NumCell, filterRowsByText } from './formatters'
import { maskSnippet } from './redact'
import { INJECTION_CLASS, INJECTION_PROOF } from '@/lib/injectionPointDisplay'
import rowStyles from './RedZoneTableRow.module.css'

export interface InjectionPointRow {
  nodeId: string | null
  host: string
  path: string
  url: string | null
  injectionClass: string | null
  engine: string | null
  proof: string | null
  field: string | null
  position: string | null
  /** `name` when the field's name reacted, not its value. */
  place: string | null
  subtype: string | null
  payload: string | null
  method: string | null
  severity: string | null
  confidence: number | null
  /** pending: a lead awaiting the agent; confirmed: the agent proved it; finding: recon proved it. */
  status: 'pending' | 'confirmed' | 'finding'
  evidenceSnippet: string | null
  /** Nuclei's templates that reported the same field, comma-joined. */
  nuclei: string
  /** Graph `updated_at` of the node this row is built from. */
  updatedAt: unknown
}

const PAGE_SIZE = 100

/** Module-level: the filter profiles are keyed off these. */
const COLUMNS: RedZoneFilterColumn[] = [
  NODE_ID_COLUMN,
  { key: 'status', header: 'Status' },
  { key: 'injectionClass', header: 'Class' },
  { key: 'engine', header: 'Engine' },
  { key: 'proof', header: 'Proof' },
  { key: 'field', header: 'Field' },
  { key: 'position', header: 'Position' },
  { key: 'place', header: 'Reacted in' },
  { key: 'method', header: 'Method' },
  { key: 'host', header: 'Host' },
  { key: 'path', header: 'Path' },
  { key: 'severity', header: 'Severity' },
  { key: 'confidence', header: 'Confidence' },
  { key: 'subtype', header: 'SSRF sub-type' },
  { key: 'payload', header: 'Test value' },
  { key: 'evidenceSnippet', header: 'Evidence' },
  { key: 'nuclei', header: 'Also found by Nuclei' },
  UPDATED_AT_COLUMN,
]

const STATUS_LABEL: Record<InjectionPointRow['status'], string> = {
  pending: 'Pending',
  confirmed: 'Confirmed',
  finding: 'Finding',
}

interface Props { projectId: string | null }

export const InjectionPointTable = memo(function InjectionPointTable({ projectId }: Props) {
  const { data, isLoading, error, refetch } = useRedZoneTable<InjectionPointRow>('injectionPoints', projectId)
  const [search, setSearch] = useState('')
  const [limit, setLimit] = useState(PAGE_SIZE)

  // The snippet is target text: masked again and only ever rendered as text.
  const rows = useMemo(
    () => (data?.rows ?? []).map(r => ({ ...r, evidenceSnippet: maskSnippet(r.evidenceSnippet) })),
    [data],
  )
  const searched = useMemo(() => filterRowsByText(rows, search), [rows, search])
  const { filteredRows: filtered, filterUi } = useRedZoneFilters({
    rows: searched, columns: COLUMNS, projectId, slug: 'injectionPoints',
  })
  const { sortedRows, sortDir, toggleSort } = useUpdatedAtSort(filtered)
  const sliced = useMemo(() => sortedRows.slice(0, limit), [sortedRows, limit])

  const exportConfig = useMemo<RedZoneExportConfig | undefined>(() =>
    rows.length > 0
      ? { rows: sortedRows, sheetName: 'InjectionPoints', fileSlug: 'redzone-injection-points', columns: COLUMNS }
      : undefined,
    [sortedRows, rows.length],
  )

  const pending = rows.filter(r => r.status === 'pending').length
  const confirmed = rows.filter(r => r.status === 'confirmed').length
  const meta = rows.length
    ? `${pending} pending lead(s) · ${confirmed} confirmed · ${rows.length} total`
    : undefined

  return (
    <RedZoneTableShell
      title="Injection Points"
      meta={meta}
      search={search}
      onSearchChange={setSearch}
      searchPlaceholder="Search field, path, class..."
      exportConfig={exportConfig}
      filterUi={filterUi}
      onRefresh={refetch}
      isLoading={isLoading}
      error={error}
      rowCount={rows.length}
      filteredRowCount={filtered.length}
      emptyLabel="No injection point leads yet. Enable Injection Point Scan in Vulnerability Scanning and run a recon."
    >
      <table className={rowStyles.table}>
        <thead>
          <tr>
            <NodeIdTh />
            <th>Status</th>
            <th>Class</th>
            <th>Engine</th>
            <th>Rests on</th>
            <th>Field</th>
            <th>Method</th>
            <th>Host</th>
            <th>Path</th>
            <th>Sev</th>
            <th>Confidence</th>
            <th>Evidence</th>
            <th>Also found by Nuclei</th>
            <UpdatedAtTh dir={sortDir} onToggle={toggleSort} />
            <th />
          </tr>
        </thead>
        <tbody>
          {sliced.map((r, i) => (
            <tr key={`${r.nodeId ?? r.path}-${r.field}-${i}`}>
              <td><NodeIdCell value={r.nodeId} /></td>
              <td><Mono>{STATUS_LABEL[r.status] ?? r.status}</Mono></td>
              <td><Mono>{INJECTION_CLASS[r.injectionClass ?? ''] ?? r.injectionClass ?? '-'}</Mono></td>
              <td><Mono>{r.engine || '-'}</Mono></td>
              <td><Truncated text={INJECTION_PROOF[r.proof ?? ''] ?? r.proof} max={240} /></td>
              <td><Mono>{r.field ? `${r.field} (${r.place === 'name' ? 'name, ' : ''}${r.position ?? '?'})` : '-'}</Mono></td>
              <td><Mono>{r.method || '-'}</Mono></td>
              <td><Mono>{r.host || '-'}</Mono></td>
              <td><Truncated text={r.path} max={200} /></td>
              <td><SeverityBadge severity={normalizeSeverity(r.severity)} /></td>
              <td><NumCell value={r.confidence} /></td>
              <td><Truncated text={r.evidenceSnippet} max={160} /></td>
              <td><Truncated text={r.nuclei || '-'} max={160} /></td>
              <td><UpdatedAtCell value={r.updatedAt} /></td>
              <td><MuteNodeButton name={r.url || r.path || 'injection point lead'} graphId={r.nodeId} label="Vulnerability" /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {limit < filtered.length && (
        <div className={rowStyles.loadMoreBar}>
          <button className={rowStyles.loadMoreBtn} onClick={() => setLimit(l => l + PAGE_SIZE)}>
            Showing {sliced.length} of {filtered.length} - Load more
          </button>
        </div>
      )}
    </RedZoneTableShell>
  )
})
