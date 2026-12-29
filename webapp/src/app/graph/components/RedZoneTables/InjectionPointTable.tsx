'use client'

import { memo, useCallback, useMemo, useState } from 'react'
import { RedZoneTableShell } from './RedZoneTableShell'
import { useRedZoneRoute } from './useRedZoneTable'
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
  /** SSRF leads only: Jev's 0-100 for "the server opens the address itself", null when not asked. */
  jevFetch: number | null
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

/** One page that received POST requests from the scan. No value, no field name. */
export interface FormTestRow {
  nodeId: string | null
  baseUrl: string
  path: string | null
  postsSent: number | null
  firstAt: string | null
  /** The last POST, not the graph's `updated_at`. */
  updatedAt: unknown
}

type SheetKey = 'leads' | 'formTests'

interface InjectionPointsResponse {
  sheets: { leads: InjectionPointRow[]; formTests: FormTestRow[] }
}

const PAGE_SIZE = 100

/** Module-level: the filter profiles are keyed off these. */
const COLUMNS: Record<SheetKey, RedZoneFilterColumn[]> = {
  leads: [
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
    { key: 'jevFetch', header: 'Server fetch (Jev)' },
    UPDATED_AT_COLUMN,
  ],
  formTests: [
    NODE_ID_COLUMN,
    { key: 'baseUrl', header: 'Site' },
    { key: 'path', header: 'Path' },
    { key: 'postsSent', header: 'POST requests' },
    { key: 'firstAt', header: 'First' },
    { ...UPDATED_AT_COLUMN, header: 'Last' },
  ],
}

const SHEET: Record<SheetKey, { label: string; sheetName: string; fileSlug: string; search: string; empty: string }> = {
  leads: {
    label: 'Leads', sheetName: 'InjectionPoints', fileSlug: 'redzone-injection-points',
    search: 'Search field, path, class...',
    empty: 'No injection point leads yet. Enable Injection Point Scan in Vulnerability Scanning and run a recon.',
  },
  formTests: {
    label: 'Form tests', sheetName: 'FormTests', fileSlug: 'redzone-injection-points-form-tests',
    search: 'Search site, path...',
    empty: 'No page received a POST from the Injection Point Scan. It sends them only with "Test form and JSON fields" on.',
  },
}

const STATUS_LABEL: Record<InjectionPointRow['status'], string> = {
  pending: 'Pending',
  confirmed: 'Confirmed',
  finding: 'Finding',
}

interface Props { projectId: string | null }

export const InjectionPointTable = memo(function InjectionPointTable({ projectId }: Props) {
  const { data, isLoading, error, refetch } = useRedZoneRoute<InjectionPointsResponse>('injectionPoints', projectId)
  const [active, setActive] = useState<SheetKey>('leads')
  const [search, setSearch] = useState('')
  const [limit, setLimit] = useState(PAGE_SIZE)

  // The snippet is target text: masked again and only ever rendered as text.
  const leads = useMemo(
    () => (data?.sheets?.leads ?? []).map(r => ({ ...r, evidenceSnippet: maskSnippet(r.evidenceSnippet) })),
    [data],
  )
  const formTests = useMemo(() => data?.sheets?.formTests ?? [], [data])
  // The shell and the filters work on plain records; each body narrows back to its row type.
  const rows = (active === 'leads' ? leads : formTests) as unknown as Record<string, unknown>[]
  const searched = useMemo(() => filterRowsByText(rows, search), [rows, search])
  const { filteredRows: filtered, filterUi } = useRedZoneFilters({
    rows: searched, columns: COLUMNS[active], projectId, slug: 'injectionPoints', sheet: active,
  })
  const { sortedRows, sortDir, toggleSort } = useUpdatedAtSort(filtered)
  const sliced = useMemo(() => sortedRows.slice(0, limit), [sortedRows, limit])

  const exportConfig = useMemo<RedZoneExportConfig | undefined>(() =>
    rows.length > 0
      ? { rows: sortedRows, sheetName: SHEET[active].sheetName, fileSlug: SHEET[active].fileSlug, columns: COLUMNS[active] }
      : undefined,
    [sortedRows, rows.length, active],
  )
  const selectSheet = useCallback((key: SheetKey) => {
    setActive(key); setSearch(''); setLimit(PAGE_SIZE)
  }, [])

  const counts: Record<SheetKey, number> = { leads: leads.length, formTests: formTests.length }
  const pending = leads.filter(r => r.status === 'pending').length
  const confirmed = leads.filter(r => r.status === 'confirmed').length
  const meta = !rows.length ? undefined
    : active === 'leads' ? `${pending} pending lead(s) · ${confirmed} confirmed · ${leads.length} total`
      : `${formTests.reduce((sum, r) => sum + (r.postsSent ?? 0), 0)} POST request(s) on ${formTests.length} page(s)`

  return (
    <RedZoneTableShell
      title="Injection Points"
      meta={meta}
      search={search}
      onSearchChange={setSearch}
      searchPlaceholder={SHEET[active].search}
      exportConfig={exportConfig}
      filterUi={filterUi}
      onRefresh={refetch}
      isLoading={isLoading}
      error={error}
      rowCount={rows.length}
      filteredRowCount={filtered.length}
      emptyLabel={SHEET[active].empty}
      toolbar={(
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center', padding: '8px 4px' }}>
          {(Object.keys(SHEET) as SheetKey[]).map(key => {
            const isActive = key === active
            return (
              <button
                key={key}
                onClick={() => selectSheet(key)}
                aria-pressed={isActive}
                style={{
                  fontSize: 12, padding: '4px 10px', borderRadius: 6, cursor: 'pointer',
                  border: '1px solid ' + (isActive ? '#f59e0b' : 'rgba(255,255,255,0.15)'),
                  background: isActive ? 'rgba(245,158,11,0.15)' : 'transparent',
                  color: isActive ? '#f59e0b' : 'inherit', fontWeight: isActive ? 600 : 400,
                }}
              >
                {SHEET[key].label} <span style={{ opacity: 0.6 }}>({counts[key]})</span>
              </button>
            )
          })}
          {active === 'formTests' && (
            <span style={{ fontSize: 12, marginLeft: 8 }}>
              These requests may have created records or sent emails. Give this list to the target&apos;s owner.
              A new scan started with overwrite removes it.
            </span>
          )}
        </div>
      )}
    >
      {active === 'formTests' ? (
        <table className={rowStyles.table}>
          <thead>
            <tr>
              <NodeIdTh />
              <th>Site</th>
              <th>Path</th>
              <th>POST requests</th>
              <th>First</th>
              <UpdatedAtTh dir={sortDir} onToggle={toggleSort} header="Last" />
            </tr>
          </thead>
          <tbody>
            {(sliced as unknown as FormTestRow[]).map((r, i) => (
              <tr key={r.nodeId ?? `${r.baseUrl}${r.path}-${i}`}>
                <td><NodeIdCell value={r.nodeId} /></td>
                <td><Mono>{r.baseUrl || '-'}</Mono></td>
                <td><Truncated text={r.path} max={200} /></td>
                <td><NumCell value={r.postsSent} /></td>
                <td><UpdatedAtCell value={r.firstAt} /></td>
                <td><UpdatedAtCell value={r.updatedAt} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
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
              <th title="SSRF leads: how likely Jev thinks the server opens the address itself, 0 to 100. Empty when Jev was not asked.">Server fetch (Jev)</th>
              <UpdatedAtTh dir={sortDir} onToggle={toggleSort} />
              <th />
            </tr>
          </thead>
          <tbody>
            {(sliced as unknown as InjectionPointRow[]).map((r, i) => (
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
                <td><NumCell value={r.jevFetch} /></td>
                <td><UpdatedAtCell value={r.updatedAt} /></td>
                <td><MuteNodeButton name={r.url || r.path || 'injection point lead'} graphId={r.nodeId} label="Vulnerability" /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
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
