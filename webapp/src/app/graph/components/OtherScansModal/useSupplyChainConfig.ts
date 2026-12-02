'use client'

import { useMemo } from 'react'
import { ApiError, toApiError } from '@/lib/apiError'
import { PROJECT_READ_FAILED, useProjectRow, type ProjectRow } from '@/hooks/useProjectRow'

export type SupplyChainSource = 'upload' | 'github' | 'org'

export interface SupplyChainConfig {
  source: SupplyChainSource
  sbomFile: string
  repoUrl: string
  repoRef: string
  org: string
}

export interface SupplyChainConfigState extends SupplyChainConfig {
  loading: boolean
  /** Why the saved input could not be read; "not configured" would then be a false answer. */
  error: string | null
  /** The SELECTED source has a usable value. A configured repository must not
   *  make Start clickable while the upload source is the one selected. */
  ready: boolean
  /** One line naming what a run would actually read, for the card. */
  target: string
  reload: () => void
}

const EMPTY: SupplyChainConfig = {
  source: 'upload', sbomFile: '', repoUrl: '', repoRef: '', org: '',
}

function readySource(c: SupplyChainConfig): boolean {
  if (c.source === 'github') return c.repoUrl.trim() !== ''
  if (c.source === 'org') return c.org.trim() !== ''
  return c.sbomFile.trim() !== ''
}

function describe(c: SupplyChainConfig): string {
  if (c.source === 'github') {
    return c.repoUrl ? `${c.repoUrl}${c.repoRef ? ` @ ${c.repoRef}` : ''}` : ''
  }
  if (c.source === 'org') return c.org
  return c.sbomFile
}

const READ_FAILED = 'Could not read the scan input'

function configOf(p: ProjectRow): SupplyChainConfig {
  const raw = String(p.supplyChainInputMode ?? 'upload')
  return {
    source: raw === 'github' || raw === 'org' ? raw : 'upload',
    sbomFile: String(p.supplyChainSbomFile ?? ''),
    repoUrl: String(p.supplyChainRepoUrl ?? ''),
    repoRef: String(p.supplyChainRepoRef ?? ''),
    org: String(p.supplyChainOrgName ?? ''),
  }
}

/** The card's words for a failed read; a reason the server gave is kept. */
function failureText(err: unknown): string {
  const failure = toApiError(err, READ_FAILED)
  return failure.reason === PROJECT_READ_FAILED
    ? new ApiError({ ...failure, reason: READ_FAILED }).message
    : failure.message
}

/**
 * The Supply-Chain scan's configured input, read for the Other Scans card.
 *
 * The card owns the run controls only; WHAT is scanned is configured in project
 * settings (Other Scans -> Supply Chain Scanner), exactly like the Secret
 * Multiscanner's sources. So the card has to read the saved project to know
 * whether Start can be enabled at all.
 *
 * `enabled` is the modal's open state. The row is the one every reader of the project shares
 * (useProjectRow), read again at each opening all the same: the settings can be changed in another
 * tab, and this must not serve a value cached from a previous opening.
 */
export function useSupplyChainConfig(
  projectId: string | undefined,
  enabled: boolean,
): SupplyChainConfigState {
  const { data: row, error, isFetching, refetch } = useProjectRow(enabled ? projectId : null, { recheck: true })
  const config = useMemo(() => (row ? configOf(row) : EMPTY), [row])
  // A failed read must not break the modal: Start stays disabled (the safe answer), and the card
  // says the read failed rather than "not configured".
  const failure = useMemo(() => (error ? failureText(error) : null), [error])
  return {
    ...config,
    loading: isFetching,
    error: failure,
    ready: readySource(config),
    target: describe(config),
    reload: () => { void refetch() },
  }
}
