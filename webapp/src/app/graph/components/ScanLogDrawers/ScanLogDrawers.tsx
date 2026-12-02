'use client'

/**
 * The graph page's scan log drawers, one leaf per scan, each holding its own log stream. A log line
 * re-renders the leaf of its scan, never GraphPage: the page passes statuses and handlers, and
 * learns of new lines only through `onGraphChanged` (a debounced graph refetch, no state).
 *
 * A start made from the page empties the previous run's lines through the clear each mounted leaf
 * registers (`registerClear`).
 */
import { memo, useCallback, useLayoutEffect } from 'react'
import { useReconSSE } from '@/hooks/useReconSSE'
import { useGvmSSE } from '@/hooks/useGvmSSE'
import { useGithubHuntSSE } from '@/hooks/useGithubHuntSSE'
import { useTrufflehogSSE } from '@/hooks/useTrufflehogSSE'
import { useSupplyChainSSE } from '@/hooks/useSupplyChainSSE'
import { useMultiPartialReconSSE, type RunEarlierLines } from '@/hooks/useMultiPartialReconSSE'
import { WORKFLOW_TOOLS } from '@/components/projects/ProjectForm/WorkflowView/workflowDefinition'
import {
  GITHUB_HUNT_PHASES, GVM_PHASES, PARTIAL_RECON_TOTAL_PHASES, TRUFFLEHOG_PHASES,
  type PartialReconState, type ReconLogEvent, type ReconStatus,
} from '@/lib/recon-types'
import { ReconLogsDrawer, StreamedLogsDrawer } from '../ReconLogsDrawer'

export type ScanLogKind = 'recon' | 'gvm' | 'githubHunt' | 'trufflehog' | 'supplyChain'
/** Keeps `clear` as the way to empty `kind`'s lines; returns the undo. */
export type RegisterClear = (kind: ScanLogKind, clear: () => void) => () => void

const STREAMING = new Set(['running', 'starting', 'paused', 'stopping', 'pausing'])
const isStreaming = (status: string | null | undefined) => !!status && STREAMING.has(status)
const NO_LINES: readonly ReconLogEvent[] = []

function useClearer(registerClear: RegisterClear, kind: ScanLogKind, clear: () => void) {
  useLayoutEffect(() => registerClear(kind, clear), [registerClear, kind, clear])
}

interface ScanLogsProps {
  projectId: string | null
  isOpen: boolean
  onClose: () => void
  status: string | null | undefined
  errorMessage?: string | null
  statusError: string | null
  registerClear: RegisterClear
  onPause?: () => void
  onResume?: () => void
  onStop?: () => void
}

export const ReconLogs = memo(function ReconLogs({
  projectId, isOpen, onClose, status, errorMessage, statusError, registerClear, onPause, onResume, onStop, onGraphChanged,
}: ScanLogsProps & { onGraphChanged: () => void }) {
  const {
    logBuffer, currentPhase, currentPhaseNumber, currentGroup, groupNumber, totalGroups, clearLogs, error: streamError,
  } = useReconSSE({ projectId, enabled: isStreaming(status), onLog: onGraphChanged })
  useClearer(registerClear, 'recon', clearLogs)
  return (
    <StreamedLogsDrawer
      logBuffer={logBuffer}
      isOpen={isOpen}
      onClose={onClose}
      currentPhase={currentPhase}
      currentPhaseNumber={currentPhaseNumber}
      currentGroup={currentGroup}
      groupNumber={groupNumber}
      totalGroups={totalGroups}
      status={(status as ReconStatus) || 'idle'}
      errorMessage={errorMessage}
      statusError={statusError}
      streamError={streamError}
      onClearLogs={clearLogs}
      onPause={onPause}
      onResume={onResume}
      onStop={onStop}
    />
  )
})

export const GvmLogs = memo(function GvmLogs({
  projectId, isOpen, onClose, status, errorMessage, statusError, registerClear, onPause, onResume, onStop,
}: ScanLogsProps) {
  const { logs, currentPhase, currentPhaseNumber, clearLogs, error: streamError } = useGvmSSE({
    projectId,
    enabled: isStreaming(status),
  })
  useClearer(registerClear, 'gvm', clearLogs)
  return (
    <ReconLogsDrawer
      isOpen={isOpen}
      onClose={onClose}
      logs={logs}
      currentPhase={currentPhase}
      currentPhaseNumber={currentPhaseNumber}
      status={(status as ReconStatus) || 'idle'}
      errorMessage={errorMessage}
      statusError={statusError}
      streamError={streamError}
      onClearLogs={clearLogs}
      onPause={onPause}
      onResume={onResume}
      onStop={onStop}
      title="GVM Vulnerability Scan Logs"
      totalPhases={GVM_PHASES.length}
    />
  )
})

export const GithubHuntLogs = memo(function GithubHuntLogs({
  projectId, isOpen, onClose, status, errorMessage, statusError, registerClear, onPause, onResume, onStop,
}: ScanLogsProps) {
  const { logs, currentPhase, currentPhaseNumber, clearLogs, error: streamError } = useGithubHuntSSE({
    projectId,
    enabled: isStreaming(status),
  })
  useClearer(registerClear, 'githubHunt', clearLogs)
  return (
    <ReconLogsDrawer
      isOpen={isOpen}
      onClose={onClose}
      logs={logs}
      currentPhase={currentPhase}
      currentPhaseNumber={currentPhaseNumber}
      status={(status as ReconStatus) || 'idle'}
      errorMessage={errorMessage}
      statusError={statusError}
      streamError={streamError}
      onClearLogs={clearLogs}
      onPause={onPause}
      onResume={onResume}
      onStop={onStop}
      title="GitHub Secret Hunt Logs"
      totalPhases={GITHUB_HUNT_PHASES.length}
    />
  )
})

export const SupplyChainLogs = memo(function SupplyChainLogs({
  projectId, isOpen, onClose, status, errorMessage, statusError, registerClear, onPause, onResume, onStop,
}: ScanLogsProps) {
  const { logs, clearLogs, error: streamError } = useSupplyChainSSE({ projectId, enabled: isStreaming(status) })
  useClearer(registerClear, 'supplyChain', clearLogs)
  return (
    <ReconLogsDrawer
      isOpen={isOpen}
      onClose={onClose}
      logs={logs}
      currentPhase={null}
      currentPhaseNumber={null}
      status={(status as ReconStatus) || 'idle'}
      errorMessage={errorMessage}
      statusError={statusError}
      streamError={streamError}
      onClearLogs={clearLogs}
      onPause={onPause}
      onResume={onResume}
      onStop={onStop}
      title="Supply Chain Scanner Logs"
      totalPhases={1}
    />
  )
})

const TRUFFLEHOG_STREAMING = new Set(['running', 'starting', 'stopping'])

/** The open TruffleHog source's drawer: one run per source, so the stream follows the open one. */
export const TrufflehogLogs = memo(function TrufflehogLogs({
  projectId, source, runStatus, runError, statusError, registerClear, onClose, onStopSource,
}: {
  projectId: string | null
  /** The source whose drawer is open; null when none is. */
  source: string | null
  runStatus: string | undefined
  runError?: string | null
  statusError: string | null
  registerClear: RegisterClear
  onClose: () => void
  onStopSource: (source: string) => void
}) {
  const { logs, currentPhase, currentPhaseNumber, clearLogs, error: streamError } = useTrufflehogSSE({
    projectId,
    source,
    enabled: !!runStatus && TRUFFLEHOG_STREAMING.has(runStatus),
  })
  useClearer(registerClear, 'trufflehog', clearLogs)
  const onStop = useCallback(() => { if (source) onStopSource(source) }, [source, onStopSource])
  return (
    <ReconLogsDrawer
      isOpen={Boolean(source)}
      onClose={onClose}
      logs={logs}
      currentPhase={currentPhase}
      currentPhaseNumber={currentPhaseNumber}
      status={(runStatus as ReconStatus) || 'idle'}
      errorMessage={runError}
      statusError={statusError}
      streamError={streamError}
      onClearLogs={clearLogs}
      onStop={onStop}
      title={`Secret Multiscanner Logs — ${source ?? ''}`}
      totalPhases={TRUFFLEHOG_PHASES.length}
    />
  )
})

const PartialRunDrawer = memo(function PartialRunDrawer({
  run, isOpen, logs, earlier, phaseNumber, statusError, streamError, onClose, onClearRun, onStopRun,
}: {
  run: PartialReconState
  isOpen: boolean
  logs: readonly ReconLogEvent[]
  earlier?: RunEarlierLines
  phaseNumber: number | null
  statusError: string | null
  streamError: string | null
  onClose: () => void
  onClearRun: (runId: string) => void
  onStopRun: (runId: string) => void
}) {
  const label = WORKFLOW_TOOLS.find(t => t.id === run.tool_id)?.label
  const runId = run.run_id
  const onClearLogs = useCallback(() => onClearRun(runId), [onClearRun, runId])
  const onStop = useCallback(() => onStopRun(runId), [onStopRun, runId])
  return (
    <ReconLogsDrawer
      isOpen={isOpen}
      onClose={onClose}
      logs={logs}
      earlier={earlier}
      currentPhase={label || run.tool_id || null}
      currentPhaseNumber={phaseNumber}
      status={(run.status as ReconStatus) || 'idle'}
      errorMessage={run.error}
      statusError={statusError}
      streamError={streamError}
      onClearLogs={onClearLogs}
      onStop={onStop}
      title={`Partial Recon: ${label || 'Running'}`}
      totalPhases={PARTIAL_RECON_TOTAL_PHASES}
      hidePhaseProgress
    />
  )
})

/** One drawer per partial recon run ever listed; only the open run's stream is connected. */
export const PartialReconLogs = memo(function PartialReconLogs({
  projectId, runs, activeRunId, statusError, onClose, onStopRun, onGraphChanged,
}: {
  projectId: string | null
  runs: readonly PartialReconState[]
  activeRunId: string | null
  statusError: string | null
  onClose: () => void
  onStopRun: (runId: string) => void
  onGraphChanged: () => void
}) {
  const { logsMap, earlierMap, phaseMap, clearLogsForRun, error: streamError } = useMultiPartialReconSSE({
    projectId,
    activeRunId,
    onLog: onGraphChanged,
    // The stream's end event already sets the run's status in the shared scan status.
    onComplete: onGraphChanged,
  })
  return (
    <>
      {runs.map(run => (
        <PartialRunDrawer
          key={run.run_id}
          run={run}
          isOpen={activeRunId === run.run_id}
          logs={logsMap[run.run_id] || NO_LINES}
          earlier={earlierMap[run.run_id]}
          phaseNumber={phaseMap[run.run_id]?.phaseNumber || null}
          statusError={statusError}
          streamError={activeRunId === run.run_id ? streamError : null}
          onClose={onClose}
          onClearRun={clearLogsForRun}
          onStopRun={onStopRun}
        />
      ))}
    </>
  )
})
