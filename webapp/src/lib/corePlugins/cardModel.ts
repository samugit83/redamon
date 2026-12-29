import type { CorePluginInstall } from '@prisma/client'
import { rbacFlags } from '@/lib/authz/flags'
import { rootStanding } from '@/lib/authz/rootPowers'
import { CORE_HOOKS_VERSION } from '@/lib/coreHooks/version'
import { cardAccess, type CardAccess } from '@/lib/plugins/access/cardAccess'
import { now } from '@/lib/plugins/clock'
import prisma from '@/lib/prisma'
import { CORE_PLUGINS } from './index.generated'
import { lastEnd, operationView, type CoreOperationView } from './operation'
import { keptOperations, type OperationStatus } from './operationFiles'
import { CORE_RECORD } from './server.generated'

/**
 * The Core plugins of the Plugins page. Everyone who opens the page sees which are installed, in which
 * version. All the rest is for the confirmed Root alone, and is left out of the answer to anyone else.
 */
export interface CoreCard {
  id: string
  displayName: string
  /** Null while its first installation is under way. */
  version: string | null
  access: 'public' | 'private'
  docs: boolean
  root?: CoreCardForRoot
}

export interface CoreCardForRoot {
  /** `removed`: its data is still here, to be deleted or found again after a reinstall. Without data it is as if it never was. */
  status: 'installed' | 'installing' | 'removed'
  /** Null when nothing about its access can end. */
  accessState: CardAccess | null
  /** The repository it is installed and updated from; null for a build made on this machine. */
  repository: string | null
  /** The development key that signed what runs, or null. */
  devKey: string | null
  /** The versions it says it works with, and the plugin interface that runs. Null when it is not installed. */
  works: { coreHooks: string; redamon: string; runningCoreHooks: string } | null
  operation: CoreOperationView | null
  /** Why the last operation failed, until the next one. */
  failed: { operation: string; reason: string } | null
  /** Its Getting Started page was not offered yet. */
  startHere: string | null
}

export interface CorePage {
  cards: CoreCard[]
  /** For Root: installations that failed and left no card to say so on. */
  failedInstalls?: FailedInstall[]
  /** `root`: the reader. `host`: accounts have no Root here, so the server's command line does. */
  managedBy: 'reader' | 'root' | 'host'
}

export interface FailedInstall {
  pluginId: string
  version: string | null
  reason: string
}

const FAILED_SHOWN_MS = 24 * 3_600_000
export const NO_REASON = 'The updater gave no reason.'

const accessOf = (row: CorePluginInstall | undefined) => (row?.access === 'private' ? 'private' : 'public')

async function forRoot(id: string, row: CorePluginInstall): Promise<CoreCardForRoot> {
  const built = CORE_RECORD?.plugins.find((p) => p.id === id)
  const docs = CORE_PLUGINS.find((p) => p.id === id)?.docs
  const end = row.operation ? null : await lastEnd(id)
  return {
    status: row.version === null || (row.removedAt && row.dataDeletedAt) ? 'installing' : row.removedAt === null ? 'installed' : 'removed',
    accessState: cardAccess(row, now()),
    repository: row.source,
    devKey: row.removedAt === null && row.signer?.startsWith('dev:') ? row.signer.slice(4) : null,
    works: built ? { coreHooks: built.coreHooks, redamon: built.redamon, runningCoreHooks: CORE_HOOKS_VERSION } : null,
    operation: row.operation ? await operationView(row) : null,
    failed: end?.state === 'failed' ? { operation: end.op ?? 'operation', reason: end.reason ?? NO_REASON } : null,
    startHere: built && row.gettingStartedShownAt === null ? (docs?.gettingStarted ?? null) : null,
  }
}

/** Whether the row has something for Root to see: a plugin, an operation, or data kept after a removal. */
const hasCard = (row: CorePluginInstall) =>
  row.operation !== null || (row.version !== null && (row.removedAt === null || row.dataDeletedAt === null))

/**
 * A first installation that fails leaves nothing behind, its row neither: only the updater's report
 * still says why, to a Root who looks after it ended. Its last one on each plugin counts, for a day.
 */
async function failedInstalls(shown: readonly CoreCard[]): Promise<FailedInstall[]> {
  const last = new Map<string, OperationStatus>()
  const kept = (await keptOperations()).sort((a, b) => a.startedAt.getTime() - b.startedAt.getTime())
  for (const op of kept) if (op.id) last.set(op.id, op)
  return [...last].flatMap(([pluginId, { op, state, finishedAt, updatedAt, version, reason }]) => {
    const recent = now().getTime() - (finishedAt ?? updatedAt).getTime() < FAILED_SHOWN_MS
    if (op !== 'install' || state !== 'failed' || !recent || shown.some((c) => c.id === pluginId)) return []
    return [{ pluginId, version: version ?? null, reason: reason ?? NO_REASON }]
  })
}

/** Null when there is nothing to show and nothing the reader could add: the page is then the one without Core plugins. */
export async function buildCorePage(userId: string): Promise<CorePage | null> {
  const { identity } = rbacFlags()
  const rows = await prisma.corePluginInstall.findMany()
  const root = (await rootStanding(userId)) === 'confirmed'
  const byId = new Map(rows.map((r) => [r.pluginId, r]))
  const cards: CoreCard[] = CORE_PLUGINS.map(({ id, displayName, version, docs }) => (
    { id, displayName, version, access: accessOf(byId.get(id)), docs: docs !== undefined }))
  if (root) {
    for (const row of rows.filter(hasCard)) {
      const known = cards.find((c) => c.id === row.pluginId)
      const forThem = await forRoot(row.pluginId, row)
      if (known) known.root = forThem
      else cards.push({ id: row.pluginId, displayName: row.pluginId, version: row.version, access: accessOf(row), docs: false, root: forThem })
    }
  }
  if (cards.length === 0 && !root) return null
  cards.sort((a, b) => a.displayName.localeCompare(b.displayName))
  const failed = root ? await failedInstalls(cards) : []
  return { cards, ...(failed.length > 0 ? { failedInstalls: failed } : {}), managedBy: root ? 'reader' : identity ? 'root' : 'host' }
}
