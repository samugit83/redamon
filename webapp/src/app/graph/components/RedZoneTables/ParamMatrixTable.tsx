'use client'

import { memo, useMemo, useState } from 'react'
import { RedZoneTableShell } from './RedZoneTableShell'
import { useRedZoneTable } from './useRedZoneTable'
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
import { ExternalLink } from '@/components/ui'
import {
  SeverityBadge,
  Mono,
  Truncated,
  UrlCell,
  CvssCell,
  BoolChip,
  HostCell,
  filterRowsByText,
} from './formatters'
import { normalizeSeverity } from './types'
import { sourceLabel } from '@/lib/insights/vocab'
import rowStyles from './RedZoneTableRow.module.css'

interface ParamRow {
  /** The linked Vulnerability when the row has one, else the Parameter. */
  nodeId: string | null
  paramName: string
  position: string
  endpointPath: string | null
  paramBaseUrl: string | null
  sampleValue: string | null
  isInjectable: boolean
  paramType: string | null
  paramCategory: string | null
  endpointMethod: string | null
  endpointFullUrl: string | null
  endpointCategory: string | null
  baseUrl: string | null
  subdomain: string | null
  vulnId: string | null
  templateId: string | null
  vulnName: string | null
  vulnSeverity: string | null
  vulnSource: string | null
  matcherName: string | null
  extractorName: string | null
  fuzzingMethod: string | null
  fuzzingPosition: string | null
  matchedAt: string | null
  cvssScore: number | null
  /** Graph `updated_at` of the node this row is built from. */
  updatedAt: unknown
}

const PAGE_SIZE = 100

const POSITION_CLASS: Record<string, string> = {
  query: rowStyles.listChip,
  body: rowStyles.listChip,
  header: rowStyles.listChip,
  cookie: rowStyles.listChip,
  path: rowStyles.listChip,
  form: rowStyles.listChip,
}

function PositionChip({ position }: { position: string }) {
  const cls = POSITION_CLASS[position] || rowStyles.listChip
  return <span className={cls}>{position}</span>
}

/** Module-level: the filter profiles are keyed off these, and a fresh array
 *  literal per render would re-profile every row. */
const COLUMNS: RedZoneFilterColumn[] = [
  NODE_ID_COLUMN,
  { key: 'paramName', header: 'Parameter' },
  { key: 'position', header: 'Position' },
  { key: 'endpointMethod', header: 'Method' },
  { key: 'endpointPath', header: 'Endpoint Path' },
  { key: 'endpointFullUrl', header: 'Full URL' },
  { key: 'baseUrl', header: 'BaseURL' },
  { key: 'subdomain', header: 'Subdomain' },
  { key: 'paramType', header: 'Param Type' },
  { key: 'paramCategory', header: 'Param Category' },
  { key: 'isInjectable', header: 'Injectable' },
  { key: 'sampleValue', header: 'Sample Value' },
  { key: 'vulnId', header: 'Vuln ID' },
  { key: 'vulnName', header: 'Vuln Name' },
  { key: 'vulnSeverity', header: 'Severity' },
  { key: 'vulnSource', header: 'Source' },
  { key: 'templateId', header: 'Template ID' },
  { key: 'matcherName', header: 'Matcher' },
  { key: 'extractorName', header: 'Extractor' },
  { key: 'fuzzingMethod', header: 'Fuzz Method' },
  { key: 'fuzzingPosition', header: 'Fuzz Position' },
  { key: 'matchedAt', header: 'Matched At' },
  { key: 'cvssScore', header: 'CVSS' },
  UPDATED_AT_COLUMN,
]

interface Props { projectId: string | null }

export function withSourceLabels<R extends { vulnSource: string | null }>(rows: R[]): R[] {
  return rows.map(r => (r.vulnSource && sourceLabel(r.vulnSource) !== r.vulnSource ? { ...r, vulnSource: sourceLabel(r.vulnSource) } : r))
}

export const ParamMatrixTable = memo(function ParamMatrixTable({ projectId }: Props) {
  const { data, isLoading, error, refetch } = useRedZoneTable<ParamRow>('paramMatrix', projectId)
  const [search, setSearch] = useState('')
  const [limit, setLimit] = useState(PAGE_SIZE)

  // The source in words (the filter, the search and the export read it): `agent` alone reads like a lead.
  const rows = useMemo(() => withSourceLabels(data?.rows ?? []), [data])
  const searched = useMemo(() => filterRowsByText(rows, search), [rows, search])
  const { filteredRows: filtered, filterUi } = useRedZoneFilters({
    rows: searched, columns: COLUMNS, projectId, slug: 'paramMatrix',
  })
  const { sortedRows, sortDir, toggleSort } = useUpdatedAtSort(filtered)
  const sliced = useMemo(() => sortedRows.slice(0, limit), [sortedRows, limit])

  const exportConfig = useMemo<RedZoneExportConfig | undefined>(() =>
    rows.length > 0
      ? {
          rows: sortedRows,
          sheetName: 'Param-Matrix',
          fileSlug: 'redzone-param-matrix',
          columns: COLUMNS,
        }
      : undefined,
    [sortedRows, rows.length],
  )

  const injectableCount = (data?.meta?.injectableCount as number | undefined) ?? 0
  const withVulnCount = (data?.meta?.withVulnCount as number | undefined) ?? 0
  const meta = rows.length ? `${injectableCount} injectable · ${withVulnCount} with a linked finding` : undefined

  return (
    <RedZoneTableShell
      title="Injectable & Reflected Parameter Matrix"
      meta={meta}
      search={search}
      onSearchChange={setSearch}
      searchPlaceholder="Search parameter, endpoint, vuln type..."
      exportConfig={exportConfig}
      filterUi={filterUi}
      onRefresh={refetch}
      isLoading={isLoading}
      error={error}
      rowCount={rows.length}
      filteredRowCount={filtered.length}
      emptyLabel="No injectable parameters yet. Nuclei fills this table when its DAST fuzzing is on, and so does a lead of the Injection Point Scan once the agent has proven it."
    >
      <table className={rowStyles.table}>
        <thead>
          <tr>
            <NodeIdTh />
            <th>Parameter</th>
            <th>Position</th>
            <th>Method</th>
            <th>Endpoint</th>
            <th>Injectable</th>
            <th>Vuln</th>
            <th>Sev</th>
            <th>CVSS</th>
            <th>Matched At</th>
            <th>Subdomain</th>
            <UpdatedAtTh dir={sortDir} onToggle={toggleSort} />
            <th />
          </tr>
        </thead>
        <tbody>
          {sliced.map((r, i) => (
            <tr key={`${r.paramName}-${r.endpointPath}-${r.vulnId || ''}-${i}`}>
              <td><NodeIdCell value={r.nodeId} /></td>
              <td><Mono>{r.paramName}</Mono></td>
              <td><PositionChip position={r.position} /></td>
              <td>{r.endpointMethod ? <Mono>{r.endpointMethod}</Mono> : <span className={rowStyles.nullCell}>-</span>}</td>
              <td>
                {r.endpointFullUrl ? (
                  <span className={rowStyles.truncate} style={{ maxWidth: 220 }} title={r.endpointFullUrl}>
                    <ExternalLink href={r.endpointFullUrl}>{r.endpointPath || r.endpointFullUrl}</ExternalLink>
                  </span>
                ) : (
                  <Truncated text={r.endpointPath} max={220} />
                )}
              </td>
              <td><BoolChip value={r.isInjectable} /></td>
              <td><Truncated text={r.vulnName || r.templateId} max={220} /></td>
              <td>{r.vulnSeverity ? <SeverityBadge severity={normalizeSeverity(r.vulnSeverity)} /> : <span className={rowStyles.nullCell}>-</span>}</td>
              <td><CvssCell score={r.cvssScore} /></td>
              <td><UrlCell url={r.matchedAt} max={240} /></td>
              <td>{r.subdomain ? <HostCell host={r.subdomain} /> : <Truncated text={r.subdomain} max={160} />}</td>
              <td><UpdatedAtCell value={r.updatedAt} /></td>
              <td><MuteNodeButton name={r.vulnName || r.paramName} graphId={r.nodeId} nodeId={r.vulnId} label={r.vulnId ? 'Vulnerability' : 'Parameter'} /></td>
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
