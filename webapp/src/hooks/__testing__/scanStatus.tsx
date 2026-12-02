/**
 * Test support for the scan-status hooks: a QueryClient per test (no retry, so a failed read shows
 * at once) and the answers of GET /api/projects/[id]/scan-status.
 *
 * React Query hands a read's result to its components on a timer; in these tests it hands it at
 * once, so the result of an `await act(...)` is on screen when the act returns, as the hooks' own
 * state updates are.
 */
import { QueryClient, QueryClientProvider, notifyManager } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import type { ScanPartFailure, ScanStatusAnswer, ScanStatusKind } from '@/lib/scanStatus'

notifyManager.setScheduler(callback => callback())

export function testQueryClient(): QueryClient {
  return new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } })
}

/** A renderHook / render wrapper over `client`. */
export function withClient(client: QueryClient) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return <QueryClientProvider client={client}>{children}</QueryClientProvider>
  }
}

export const idleState = (status = 'idle') => ({
  project_id: 'p1', status, current_phase: null, phase_number: null,
  total_phases: 4, started_at: null, completed_at: null, error: null,
})

type PartInput = unknown | { failed: ScanPartFailure }

/** A failed part, as the route marks a scanner it could not read. */
export const failedPart = (error: string, code: string, status: number, upstreamStatus?: number): { failed: ScanPartFailure } => ({
  failed: { error, code, status, ...(upstreamStatus ? { upstreamStatus } : {}) },
})

/** The route's answer: the given state for the named scanners, every other one idle with no runs. */
export function scanStatusAnswer(parts: Partial<Record<ScanStatusKind, PartInput>> = {}): ScanStatusAnswer {
  const defaults: Record<ScanStatusKind, unknown> = {
    recon: idleState(), partialRecon: { project_id: 'p1', runs: [] }, gvm: idleState(),
    githubHunt: idleState(), trufflehog: { project_id: 'p1', runs: [] }, supplyChain: idleState(),
  }
  const out: Record<string, unknown> = {}
  for (const kind of Object.keys(defaults) as ScanStatusKind[]) {
    const input = kind in parts ? parts[kind] : defaults[kind]
    out[kind] = input && typeof input === 'object' && 'failed' in input
      ? { data: null, error: (input as { failed: ScanPartFailure }).failed }
      : { data: input, error: null }
  }
  return out as unknown as ScanStatusAnswer
}

export const SCAN_STATUS_URL = (projectId = 'p1') => `/api/projects/${projectId}/scan-status`

export const isStatusRead = (url: unknown, projectId = 'p1') => String(url) === SCAN_STATUS_URL(projectId)

export const jsonResponse = (status: number, body: unknown) => new Response(JSON.stringify(body), { status })
