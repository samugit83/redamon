import type { CorePluginInstall, CorePluginUserNotice, PluginInstall } from '@prisma/client'
import { accountHolds } from '@/lib/authz/adminPermission'
import { rootStanding } from '@/lib/authz/rootPowers'
import { accessState, type AccessState } from '@/lib/plugins/access/accessState'
import { accessNotice, type AccessNotice } from '@/lib/plugins/access/notices'
import { now } from '@/lib/plugins/clock'
import prisma from '@/lib/prisma'
import { HOW_TO_RENEW_UNKNOWN } from './copy'
import { CORE_PLUGINS } from './index.generated'
import { CORE_ALWAYS_AVAILABLE } from './safetyFloor'
import { CORE_RECORD } from './server.generated'

/**
 * What every page asks once: the installed Core plugins, as everyone may know them, and what this
 * person is told about the access to a private plugin. What only Root may know (dates, the renewal
 * text) is left out here for anyone else, never hidden by a page.
 */
export interface CorePluginState {
  id: string
  displayName: string
  version: string
  /** Its docs open at /plugin-docs/<id>. */
  docs: { gettingStarted: string | null } | null
  /** It starts nothing new. */
  locked: boolean
  /** The actions that go on while it is locked. */
  alwaysAvailable: string[]
  /** This person has not yet opened or closed the line that offers Getting Started. */
  firstUseHint: boolean
}

export type StateNotice = AccessNotice & {
  /** How to renew, in the words of the plugin's publisher. Only for who can. */
  accessHelp?: string
}

export interface CoreState {
  plugins: CorePluginState[]
  notices: StateNotice[]
}

type Marks = Map<string, CorePluginUserNotice>

/** The access of an installed Core plugin. One built on this machine came from no repository, so nothing about it ends. */
export function installedAccess(row: CorePluginInstall | undefined, source: string | null, at: Date): AccessState {
  if (source === null) return 'active'
  return row ? accessState(row, at).state : 'locked'
}

function pluginStates(rows: ReadonlyMap<string, CorePluginInstall>, marks: Marks, at: Date): CorePluginState[] {
  return CORE_PLUGINS.map(({ id, displayName, version, docs }) => {
    const built = CORE_RECORD?.plugins.find((p) => p.id === id)
    return {
      id, displayName, version,
      docs: docs ? { gettingStarted: docs.gettingStarted ?? null } : null,
      locked: installedAccess(rows.get(id), built?.source ?? null, at) === 'locked',
      alwaysAvailable: [...new Set([...CORE_ALWAYS_AVAILABLE, ...(built?.alwaysAvailable ?? [])])],
      firstUseHint: docs?.gettingStarted !== undefined && !marks.get(id)?.firstUseHintAt,
    }
  })
}

const nameOf = (row: PluginInstall) => (row.manifest as { displayName?: string } | null)?.displayName ?? row.pluginId

export async function readCoreState(userId: string): Promise<CoreState> {
  const at = now()
  const [core, sandboxed] = await Promise.all([
    prisma.corePluginInstall.findMany({ where: { removedAt: null, version: { not: null } } }),
    prisma.pluginInstall.findMany({ where: { access: 'private', status: { not: 'available' } } }),
  ])
  if (core.length === 0 && sandboxed.length === 0 && CORE_PLUGINS.length === 0) return { plugins: [], notices: [] }

  const marks: Marks = new Map((await prisma.corePluginUserNotice.findMany({ where: { userId } })).map((m) => [m.pluginId, m]))
  const rows = new Map(core.map((r) => [r.pluginId, r]))
  const privateCore = core.filter((r) => r.access === 'private' && r.source !== null)
  const [root, managesSandboxed] = await Promise.all([
    privateCore.length > 0 ? rootStanding(userId).then((s) => s === 'confirmed') : false,
    sandboxed.length > 0 ? accountHolds(userId, 'platform:plugins', { fresh: true }) : false,
  ])

  const notices: StateNotice[] = []
  const tell = (plugin: Parameters<typeof accessNotice>[0], row: CorePluginInstall | PluginInstall) => {
    const notice = accessNotice(plugin, row, marks.get(plugin.pluginId) ?? null, at)
    if (notice) notices.push({ ...notice, ...(plugin.manages ? { accessHelp: row.accessHelp ?? HOW_TO_RENEW_UNKNOWN } : {}) })
  }
  for (const row of privateCore) {
    // One whose images this webapp was not built with has no screens yet to say anything on.
    const built = CORE_PLUGINS.find((p) => p.id === row.pluginId)
    if (built) tell({ pluginId: row.pluginId, displayName: built.displayName, runtime: 'core', manages: root }, row)
  }
  // Everyone else hears of a locked Sandboxed plugin where it is used: its actions are not offered.
  for (const row of managesSandboxed ? sandboxed : []) {
    tell({ pluginId: row.pluginId, displayName: nameOf(row), runtime: 'sandboxed', manages: true }, row)
  }
  return { plugins: pluginStates(rows, marks, at), notices }
}
