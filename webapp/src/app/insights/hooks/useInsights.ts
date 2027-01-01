'use client'

/**
 * Insights' reads (plan §5): one query per route, keyed by project, all
 * read-only. The worklist and the drawer read the Priority Board's own routes,
 * unchanged, so Insights shows the board's rows the board's way.
 */
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useCallback } from 'react'
import { ApiError, fetchJson } from '@/lib/apiError'
import { queryClass } from '@/lib/queryKeys'
import type { TriageFinding } from '@/lib/triage/layers'
import type { ChainsAnswer, CvesAnswer, FindingsCharts, InsightsSummary, SurfaceAnswer } from '@/lib/insights/types'
import { withRowsPastCap } from '../components/findings/rows'

const enc = encodeURIComponent

/** A pipeline's state, or why it is unknown (pipeline-status answers `reachable: false`, never idle). */
export type PipelineState = { reachable: false; code: string } | { status?: string; completedAt?: string | null; [k: string]: unknown }
export interface PipelineStatus { recon: PipelineState; gvm: PipelineState; githubHunt: PipelineState }

export interface TriageFindingsAnswer {
  findings: TriageFinding[]
  total: number
  latestRunId: string | null
  facets?: Record<string, unknown>
}

export function useSummary(projectId: string | null) {
  return useQuery({
    queryKey: ['insights-v2', 'summary', projectId],
    queryFn: () => fetchJson<InsightsSummary>(`/api/insights/summary?projectId=${enc(projectId!)}`, undefined, 'Insights could not read this project'),
    enabled: !!projectId,
    ...queryClass.project,
  })
}

export function usePipelineStatus(projectId: string | null) {
  return useQuery({
    queryKey: ['insights-v2', 'pipeline-status', projectId],
    queryFn: () => fetchJson<PipelineStatus>(`/api/analytics/pipeline-status?projectId=${enc(projectId!)}`, undefined, 'Collection status could not be read'),
    enabled: !!projectId,
    ...queryClass.project,
  })
}

const BOARD_READ_FAILED = 'The Priority Board rows could not be read'

/**
 * The Priority Board's rows: its first 2,000 in board order (exact `total`), and, when that is not
 * all of them, every row a person decided or the agent proved (`withRowsPastCap`), so each
 * reportable finding is in the lists whatever its rank. Those reads run only on a project past the cap. Without the
 * facets (`facets=0`): Insights never reads them, and they cost the agent a scan of every finding.
 */
export async function readBoardRows(projectId: string): Promise<TriageFindingsAnswer> {
  const url = `/api/triage/findings?projectId=${enc(projectId)}&facets=0`
  const first = await fetchJson<TriageFindingsAnswer>(url, undefined, BOARD_READ_FAILED)
  if (!(first.total > first.findings.length)) return first
  const [person, proven] = await Promise.all(['decidedBy=person', 'proof=agent'].map(filter =>
    fetchJson<TriageFindingsAnswer>(`${url}&${filter}`, undefined, BOARD_READ_FAILED)))
  return { ...first, findings: withRowsPastCap(first.findings, person.findings, proven.findings) }
}

/** The board's rows as `readBoardRows` reads them. A 403 means no triage:read. */
export function useTriageFindings(projectId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['insights-v2', 'triage-findings', projectId],
    queryFn: () => readBoardRows(projectId!),
    enabled: !!projectId && enabled,
    ...queryClass.project,
    retry: (count, err) => !(err instanceof ApiError && err.status === 403) && count < 2,
  })
}

export function useFindingsCharts(projectId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['insights-v2', 'findings', projectId],
    queryFn: () => fetchJson<FindingsCharts>(`/api/insights/findings?projectId=${enc(projectId!)}`, undefined, 'The finding charts could not be read'),
    enabled: !!projectId && enabled,
    ...queryClass.project,
    retry: (count, err) => !(err instanceof ApiError && err.status === 403) && count < 2,
  })
}

export function useCves(projectId: string | null, filter: string, q: string, cursor: number) {
  return useQuery({
    queryKey: ['insights-v2', 'cves', projectId, filter, q, cursor],
    queryFn: () => fetchJson<CvesAnswer>(
      `/api/insights/cves?projectId=${enc(projectId!)}&filter=${enc(filter)}&q=${enc(q)}&cursor=${cursor}`,
      undefined, 'The CVE exposure could not be read'),
    enabled: !!projectId,
    ...queryClass.project,
    placeholderData: prev => prev,
  })
}

export function useSurface(projectId: string | null) {
  return useQuery({
    queryKey: ['insights-v2', 'surface', projectId],
    queryFn: () => fetchJson<SurfaceAnswer>(`/api/insights/surface?projectId=${enc(projectId!)}`, undefined, 'The attack surface could not be read'),
    enabled: !!projectId,
    ...queryClass.project,
  })
}

export function useChains(projectId: string | null, chain: string | null = null) {
  return useQuery({
    queryKey: ['insights-v2', 'chains', projectId, chain],
    queryFn: () => fetchJson<ChainsAnswer>(
      `/api/insights/chains?projectId=${enc(projectId!)}${chain ? `&chain=${enc(chain)}` : ''}`,
      undefined, 'The agent chains could not be read'),
    enabled: !!projectId,
    ...queryClass.project,
  })
}

/** Every Insights read of one project again (the header's refresh). */
export function useRefreshInsights() {
  const qc = useQueryClient()
  return useCallback((projectId: string | null) => {
    void qc.invalidateQueries({ predicate: q => q.queryKey[0] === 'insights-v2' && (projectId === null || q.queryKey[2] === projectId) })
  }, [qc])
}
