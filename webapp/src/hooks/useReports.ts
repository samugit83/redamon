/**
 * useReports Hook
 *
 * TanStack Query hooks for fetching, generating, and deleting reports.
 * Supports both project-specific and all-projects modes.
 */

import { useCallback } from 'react'
import {
  useQuery, useInfiniteQuery, useMutation, useQueryClient, type InfiniteData, type QueryClient,
} from '@tanstack/react-query'
import { useFeatureModelGate, type FeatureModelGateApi } from '@/components/shared/FeatureModelGate'
import { useProject } from '@/providers/ProjectProvider'
import { featureModelMessage, GATE_CODES, providerFailureDetail, readFeatureModelCode } from '@/lib/llmFeatures'
import { fetchJson, fetchOk, readApiError } from '@/lib/apiError'
import { projectKeys, queryClass, userKeys } from '@/lib/queryKeys'
import type { ProjectListItem } from './useProjects'

export interface ReportMeta {
  id: string
  projectId: string
  title: string
  filename: string
  fileSize: number
  format: string
  metrics: {
    riskScore?: number
    riskLabel?: string
    totalVulnerabilities?: number
    totalCves?: number
    criticalCount?: number
    highCount?: number
    mediumCount?: number
    lowCount?: number
    cveCriticalCount?: number
    cveHighCount?: number
    cveMediumCount?: number
    cveLowCount?: number
    totalRemediations?: number
    exploitableCount?: number
    /** The RedAmon agent's own findings in the report, and how many it demonstrated; absent on older reports. */
    agentVulnerabilities?: number
    agentProven?: number
  }
  hasNarratives: boolean
  createdAt: string
  /** Set on a report just generated without narratives, saying why (`agent_unreachable`). */
  narrativesSkipped?: string
  project?: {
    id: string
    name: string
    /** GET /api/reports names the target here instead of sending the scope lists. */
    targetLabel?: string
    targetDomain?: string
    subdomainList?: string[]
    ipMode?: boolean
    targetIps?: string[]
    domainBatchMode?: boolean
    domainBatchHosts?: string[]
  }
}

interface ReportsPage {
  reports: ReportMeta[]
  nextCursor: string | null
}

async function fetchReports(projectId: string, signal: AbortSignal): Promise<ReportMeta[]> {
  return fetchJson<ReportMeta[]>(`/api/projects/${projectId}/reports`, { signal }, 'Failed to fetch reports')
}

async function fetchAllReports(cursor: string | null, signal: AbortSignal): Promise<ReportsPage> {
  const url = cursor ? `/api/reports?${new URLSearchParams({ cursor })}` : '/api/reports'
  const response = await fetch(url, { signal })
  if (!response.ok) throw await readApiError(response, 'Failed to fetch reports')
  return { reports: await response.json(), nextCursor: response.headers.get('X-Next-Cursor') }
}

/*
 * A generate or a delete writes its result into the cached lists instead of invalidating them: an
 * infinite list re-reads every page "Load more" reached, one after the other, so a delete after N
 * pages cost N requests (REP-2).
 */

/** The `project` a list row carries, which the generate answer lacks: from a listed row, else the project list. */
function listedProject(client: QueryClient, userId: string | null, projectId: string): ReportMeta['project'] {
  if (!userId) return undefined
  const listed = client.getQueryData<InfiniteData<ReportsPage>>(userKeys.reports(userId))?.pages
    .flatMap((page) => page.reports)
    .find((r) => r.projectId === projectId && r.project)?.project
  if (listed) return listed
  const p = client.getQueryData<ProjectListItem[]>(projectKeys.list(userId))?.find((x) => x.id === projectId)
  return p && {
    id: p.id, name: p.name, targetDomain: p.targetDomain, subdomainList: p.subdomainList, ipMode: p.ipMode,
    targetIps: p.targetIps, domainBatchMode: p.domainBatchMode, domainBatchHosts: p.domainBatchHosts,
  }
}

function addReport(client: QueryClient, userId: string | null, answer: ReportMeta): void {
  // The list's own fields: the answer also carries the server's file path and the skip reason.
  const row: ReportMeta = {
    id: answer.id, projectId: answer.projectId, title: answer.title, filename: answer.filename,
    fileSize: answer.fileSize, format: answer.format, metrics: answer.metrics, hasNarratives: answer.hasNarratives,
    createdAt: answer.createdAt, project: listedProject(client, userId, answer.projectId),
  }
  client.setQueryData<ReportMeta[]>(projectKeys.reports(answer.projectId), (rows) =>
    rows && [row, ...rows.filter((r) => r.id !== row.id)])
  if (!userId) return
  client.setQueryData<InfiniteData<ReportsPage>>(userKeys.reports(userId), (data) => {
    if (!data || data.pages.length === 0) return data
    const [first, ...rest] = data.pages
    return { ...data, pages: [{ ...first, reports: [row, ...first.reports.filter((r) => r.id !== row.id)] }, ...rest] }
  })
}

function dropReport(client: QueryClient, userId: string | null, projectId: string, reportId: string): void {
  client.setQueryData<ReportMeta[]>(projectKeys.reports(projectId), (rows) => rows?.filter((r) => r.id !== reportId))
  if (!userId) return
  const key = userKeys.reports(userId)
  let cursorLost = false
  client.setQueryData<InfiniteData<ReportsPage>>(key, (data) => {
    if (!data) return data
    // A page's cursor is the id of its last row. When that row is the one deleted, the next page
    // starts after the row kept before it, or the list is read again.
    let kept: string | null = null
    const pages = data.pages.map((page) => {
      const reports = page.reports.filter((r) => r.id !== reportId)
      let { nextCursor } = page
      if (nextCursor === reportId) {
        nextCursor = reports.at(-1)?.id ?? kept
        if (!nextCursor) cursorLost = true
      }
      if (reports.length) kept = reports[reports.length - 1].id
      return { reports, nextCursor }
    })
    return { ...data, pages }
  })
  if (cursorLost) void client.invalidateQueries({ queryKey: key })
}

type ReportGate = Pick<FeatureModelGateApi, 'ensureFeatureModel' | 'fetchWithFeatureModel'>

export interface GenerateReportOptions {
  /**
   * The project is not the person's own (`readsOwnerCatalog`): the route runs the narratives on
   * the OWNER's "Report narratives" model, or skips them, so the person's own model is neither
   * asked for nor offered.
   */
  ownerModel?: boolean
}

const OWNER_MODEL_FAILED = "The project owner's Report narratives model could not be used"

/**
 * Generate one report. Resolves null when the user cancels the first model
 * prompt: nothing was sent, so there is no failure to show.
 */
async function generateReport(
  projectId: string,
  gate: ReportGate,
  { ownerModel = false }: GenerateReportOptions = {},
): Promise<ReportMeta | null> {
  const post = () => fetch(`/api/projects/${projectId}/reports`, { method: 'POST' })
  let res: Response
  if (ownerModel) {
    res = await post()
  } else {
    // The owner's narratives run on their own "Report narratives" model, which
    // the route reads itself; this only makes sure one is saved.
    if (!(await gate.ensureFeatureModel('report_narratives'))) return null
    res = await gate.fetchWithFeatureModel('report_narratives', post)
  }
  if (!res.ok) {
    const err = await readApiError(res, 'Report generation failed')
    const body = err.body ?? {}
    const code = readFeatureModelCode(body)
    // The provider's class and status tell a refused key from a rate limit or a
    // context overflow; the agent sends them instead of the provider's text.
    const provider = providerFailureDetail(body)
    if (code) {
      // "Your model" would point a collaborator at a model only the owner can change.
      const message = ownerModel && GATE_CODES.includes(code)
        ? OWNER_MODEL_FAILED
        : featureModelMessage(code, typeof body.model === 'string' ? body.model : undefined)
      throw new Error(provider ? `${message} (${provider})` : message)
    }
    if (provider) throw new Error(`${err.message} [${provider}]`)
    throw err
  }
  return res.json()
}

async function deleteReport(projectId: string, reportId: string): Promise<void> {
  await fetchOk(`/api/projects/${projectId}/reports/${reportId}`, { method: 'DELETE' }, 'Failed to delete report')
}

/** Hook for project-specific reports */
export function useReports(projectId: string, enabled = true) {
  const queryClient = useQueryClient()
  const gate = useFeatureModelGate()
  const { userId } = useProject()

  const query = useQuery({
    queryKey: projectKeys.reports(projectId),
    queryFn: ({ signal }) => fetchReports(projectId, signal),
    enabled: enabled && !!projectId,
    ...queryClass.project,
  })

  const generateMutation = useMutation({
    mutationFn: () => generateReport(projectId, gate),
    onSuccess: (report) => {
      if (report) addReport(queryClient, userId, report)
    },
  })

  const deleteMutation = useMutation({
    // The project is the one asked for when the delete was sent, not the one on screen when it answers.
    mutationFn: ({ projectId: scope, reportId }: { projectId: string; reportId: string }) => deleteReport(scope, reportId),
    onSuccess: (_, { projectId: scope, reportId }) => dropReport(queryClient, userId, scope, reportId),
  })
  const { mutate: remove, mutateAsync: removeAsync } = deleteMutation

  return {
    reports: query.data ?? [],
    isLoading: query.isLoading,
    error: query.error,
    generate: generateMutation.mutateAsync,
    isGenerating: generateMutation.isPending,
    generateError: generateMutation.error,
    deleteReport: useCallback((reportId: string) => remove({ projectId, reportId }), [remove, projectId]),
    /** Rejects with the cause; `deleteReport` never throws, so a failed delete looked like success. */
    deleteReportAsync: useCallback((reportId: string) => removeAsync({ projectId, reportId }), [removeAsync, projectId]),
    isDeleting: deleteMutation.isPending,
  }
}

/**
 * Reports across the projects the effective user sees, a page at a time. Keyed by that user (REP-4):
 * the list is theirs, not the browser's.
 */
export function useAllReports() {
  const queryClient = useQueryClient()
  const gate = useFeatureModelGate()
  const { userId } = useProject()

  const query = useInfiniteQuery({
    queryKey: userKeys.reports(userId ?? ''),
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => fetchAllReports(pageParam, signal),
    getNextPageParam: (page) => page.nextCursor,
    enabled: !!userId,
    ...queryClass.project,
  })

  const deleteMutation = useMutation({
    mutationFn: ({ projectId, reportId }: { projectId: string; reportId: string }) =>
      deleteReport(projectId, reportId),
    onSuccess: (_, { projectId, reportId }) => dropReport(queryClient, userId, projectId, reportId),
  })

  const generateMutation = useMutation({
    mutationFn: ({ projectId, ...opts }: { projectId: string } & GenerateReportOptions) =>
      generateReport(projectId, gate, opts),
    onSuccess: (report) => {
      if (report) addReport(queryClient, userId, report)
    },
  })
  const { mutateAsync: generateAsync } = generateMutation
  const generate = useCallback(
    (projectId: string, opts: GenerateReportOptions = {}) => generateAsync({ projectId, ...opts }),
    [generateAsync],
  )

  return {
    reports: query.data?.pages.flatMap((page) => page.reports) ?? [],
    hasNextPage: query.hasNextPage,
    loadMore: query.fetchNextPage,
    isLoadingMore: query.isFetchingNextPage,
    // The read waits for the session's user, which is not "no reports" either.
    isLoading: !userId || query.isLoading,
    error: query.error,
    generate,
    isGenerating: generateMutation.isPending,
    generateError: generateMutation.error,
    deleteReport: deleteMutation.mutate,
    /** Rejects with the cause; `deleteReport` never throws, so a failed delete looked like success. */
    deleteReportAsync: deleteMutation.mutateAsync,
    isDeleting: deleteMutation.isPending,
  }
}
