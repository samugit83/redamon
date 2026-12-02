/**
 * Every scanner's status for one project in one answer: GET /api/projects/[id]/scan-status builds
 * it from the orchestrator's existing status endpoints, and useScanStatus keeps it in the cache as
 * `projectKeys.scanStatus(id)`. /graph and the project settings read it once per poll instead of
 * once per scanner (UI_LOADING_PERFORMANCE P2-3, P3-1).
 *
 * Pure: imported by the route and by the browser.
 */
import type {
  GithubHuntState,
  GvmState,
  PartialReconState,
  ReconState,
  SupplyChainState,
  TrufflehogState,
} from '@/lib/recon-types'

/** Why one scanner's status could not be read: what its own status route would have answered. */
export interface ScanPartFailure {
  /** A fixed sentence, never the orchestrator's or an exception's text. */
  error: string
  code: string
  /** The HTTP status the scanner's own status route answers for this failure. */
  status: number
  upstreamStatus?: number
  /** The errno when the orchestrator was never reached. */
  cause?: string
}

/**
 * One scanner's state, or why it could not be read. The server sends one of the two; the cache
 * keeps the last `data` beside a later `error` (`keepLastKnown`), since a status that failed to
 * read says nothing about whether the scan is still running.
 */
export interface ScanStatusPart<T> {
  data: T | null
  error: ScanPartFailure | null
}

/** The run-keyed scanners answer every run, several of which can be live at once. */
export interface ScanRunList<T> {
  project_id?: string
  runs: T[]
}

export interface ScanStatusAnswer {
  recon: ScanStatusPart<ReconState>
  partialRecon: ScanStatusPart<ScanRunList<PartialReconState>>
  gvm: ScanStatusPart<GvmState>
  githubHunt: ScanStatusPart<GithubHuntState>
  trufflehog: ScanStatusPart<ScanRunList<TrufflehogState>>
  supplyChain: ScanStatusPart<SupplyChainState>
}

export type ScanStatusKind = keyof ScanStatusAnswer
export type ScanStatusData<K extends ScanStatusKind> = NonNullable<ScanStatusAnswer[K]['data']>

export const SCAN_STATUS_KINDS = [
  'recon', 'partialRecon', 'gvm', 'githubHunt', 'trufflehog', 'supplyChain',
] as const satisfies readonly ScanStatusKind[]

/**
 * The longest one scanner's part of the answer may take. The page polls every 5 s and sends no poll
 * while one is out, so a scanner that hangs is marked failed after this (504 `orchestrator_timeout`)
 * and every other part still answers within the poll.
 */
export const SCAN_STATUS_PART_TIMEOUT_MS = 4_000

/** The sentence each scanner's own status route answers when it cannot read the status. */
export const SCAN_STATUS_UNAVAILABLE: Record<ScanStatusKind, string> = {
  recon: 'Recon status unavailable',
  partialRecon: 'Partial recon list unavailable',
  gvm: 'GVM status unavailable',
  githubHunt: 'GitHub Hunt status unavailable',
  trufflehog: 'Secret Multiscanner status unavailable',
  supplyChain: 'Supply-Chain status unavailable',
}

/**
 * A container doing work whose end the page waits for. Paused is left out: it changes only when a
 * person resumes, and that resume re-reads the status itself.
 */
const WORKING = new Set(['starting', 'running', 'pausing', 'stopping'])

export function isScanWorking(status: string | null | undefined): boolean {
  return !!status && WORKING.has(status)
}

/** True while any scanner or run of the answer is working: the poll then runs at its fast pace. */
export function anyScanWorking(answer: ScanStatusAnswer): boolean {
  return SCAN_STATUS_KINDS.some((kind) => {
    const data = answer[kind]?.data
    if (!data) return false
    return 'runs' in data
      ? Array.isArray(data.runs) && data.runs.some((run) => isScanWorking(run.status))
      : isScanWorking(data.status)
  })
}

/** `next`, where each part that failed keeps the state `previous` last knew. */
export function keepLastKnown(previous: ScanStatusAnswer | undefined, next: ScanStatusAnswer): ScanStatusAnswer {
  if (!previous) return next
  let out = next
  for (const kind of SCAN_STATUS_KINDS) {
    const part = next[kind]
    const known = previous[kind]?.data
    if (part?.error && part.data == null && known != null) {
      out = { ...out, [kind]: { data: known, error: part.error } }
    }
  }
  return out
}

/** `answer` with one scanner's state replaced; a part with no state yet is left as it is. */
export function patchScanPart<K extends ScanStatusKind>(
  answer: ScanStatusAnswer,
  kind: K,
  update: (data: ScanStatusData<K>) => ScanStatusData<K>,
): ScanStatusAnswer {
  const part = answer[kind] as ScanStatusPart<ScanStatusData<K>> | undefined
  if (!part?.data) return answer
  return { ...answer, [kind]: { ...part, data: update(part.data) } }
}

/** A terminal event of a scan's log stream: the orchestrator's `complete` payload. */
export interface ScanEndEvent {
  status: string
  error?: string | null
  completedAt?: string | null
}

/** The fields of a scanner's state an end event sets. */
export function endedState<T extends { status: string; error: string | null; completed_at: string | null }>(
  state: T,
  event: ScanEndEvent,
): T {
  return {
    ...state,
    status: event.status as T['status'],
    error: event.error ?? null,
    completed_at: event.completedAt ?? state.completed_at,
  }
}
