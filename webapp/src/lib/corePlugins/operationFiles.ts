import { randomUUID } from 'node:crypto'
import { mkdir, open, readFile, readdir, rename, rm, stat, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { z } from 'zod'
import { now } from '@/lib/plugins/clock'
import { REQUEST_MAX_BYTES } from './caps'

/**
 * The two volumes this webapp shares with the updater (docker-compose.core-updater.yml): the staging
 * folder, which it writes and the updater only reads, and the status folder, the other way round.
 * The updater checks everything it reads there again (services/core_updater/core_updater/staged.py).
 *
 * An operation's id names its staging folder and its status file. The request is written last, by a
 * rename: the updater looks at a folder only once it is there.
 */
const stagingDir = () => process.env.CORE_STAGING_DIR || '/data/core-staging'
const statusDir = () => process.env.CORE_STATUS_DIR || '/data/core-status'

const OPERATION_ID_RE = /^[0-9a-f]{32}$/
const REQUEST = 'request.json'

export const newOperationId = () => randomUUID().replaceAll('-', '')

export interface StagedPackage {
  catalog: Buffer
  signature: Buffer
  archive: Buffer
}

export type UpdaterRequest =
  /** `redamon`: only for the update of RedAmon to that version. */
  | { op: 'install' | 'update'; id: string; version: string; redamon?: string }
  | { op: 'remove'; id: string; deleteData: boolean }

function folderOf(operationId: string): string {
  if (!OPERATION_ID_RE.test(operationId)) throw new Error('not an operation id')
  return path.join(stagingDir(), operationId)
}

/** The package without its request: nothing is asked of the updater yet. */
export async function stagePackage(operationId: string, files: StagedPackage): Promise<void> {
  const folder = folderOf(operationId)
  // The updater runs as another account and only reads.
  await mkdir(folder, { mode: 0o755 })
  await writeFile(path.join(folder, 'catalog.json'), files.catalog, { mode: 0o644, flag: 'wx' })
  await writeFile(path.join(folder, 'catalog.json.sig'), files.signature, { mode: 0o644, flag: 'wx' })
  await writeFile(path.join(folder, 'plugin.tar.gz'), files.archive, { mode: 0o644, flag: 'wx' })
}

/** Asks the updater, which may begin at once: for the staged package, or for a removal, which has none. */
export async function writeRequest(operationId: string, request: UpdaterRequest): Promise<void> {
  const bytes = Buffer.from(JSON.stringify(request))
  if (bytes.length > REQUEST_MAX_BYTES) throw new Error('the request is too large')
  if (request.op === 'remove') await mkdir(folderOf(operationId), { mode: 0o755 })
  const target = path.join(folderOf(operationId), REQUEST)
  const file = await open(`${target}.part`, 'wx', 0o644)
  try {
    await file.writeFile(bytes)
    await file.sync()
  } finally {
    await file.close()
  }
  await rename(`${target}.part`, target)
}

export async function isRequested(operationId: string): Promise<boolean> {
  try {
    return (await stat(path.join(folderOf(operationId), REQUEST))).isFile()
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw e
  }
}

export async function removeStaged(operationId: string): Promise<void> {
  await rm(folderOf(operationId), { recursive: true, force: true })
}

/** The ids of the staged operations. */
export async function listStaged(): Promise<string[]> {
  try {
    return (await readdir(stagingDir())).filter((n) => OPERATION_ID_RE.test(n))
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw e
  }
}

const instant = z.iso.datetime().transform((v) => new Date(v))
const text = z.string().max(1000)

const operationStatus = z.object({
  operation: z.string().regex(OPERATION_ID_RE),
  state: z.enum(['running', 'done', 'failed']),
  step: text.optional(),
  startedAt: instant,
  updatedAt: instant,
  finishedAt: instant.optional(),
  op: text.optional(),
  id: text.optional(),
  version: text.optional(),
  /** Why it failed, in the updater's words, and a code when the webapp has something to offer. */
  reason: text.optional(),
  code: text.nullish(),
  /** The plugin's files and images are the installed ones, whatever the end of the operation says. */
  switched: z.boolean().optional(),
  /** Done by an update of RedAmon, which builds the webapp only after this: no image has it yet. */
  placed: z.boolean().optional(),
})
export type OperationStatus = z.infer<typeof operationStatus>

async function readJson<T>(schema: z.ZodType<T>, file: string): Promise<T | null> {
  let raw: string
  try {
    raw = await readFile(path.join(statusDir(), file), 'utf8')
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw e
  }
  try {
    return schema.parse(JSON.parse(raw))
  } catch {
    console.error(`[core-plugins] the updater's ${file} cannot be read as its report`)
    return null
  }
}

/** What the updater says about an operation; null while it has not begun it. */
export function readOperationStatus(operationId: string): Promise<OperationStatus | null> {
  if (!OPERATION_ID_RE.test(operationId)) throw new Error('not an operation id')
  return readJson(operationStatus, `operations/${operationId}.json`)
}

/** Every operation the updater still keeps: its last twenty. */
export async function keptOperations(): Promise<OperationStatus[]> {
  const names = await readdir(path.join(statusDir(), 'operations')).catch(() => [] as string[])
  const ids = names.map((name) => path.basename(name, '.json')).filter((id) => OPERATION_ID_RE.test(id))
  return (await Promise.all(ids.map(readOperationStatus))).filter((s) => s !== null)
}

/** The updater's last operation on this plugin, from the ones it still keeps. */
export async function lastOperationOf(pluginId: string): Promise<OperationStatus | null> {
  const own = (await keptOperations()).filter((s) => s.id === pluginId)
  return own.reduce<OperationStatus | null>((last, s) => (last === null || s.startedAt > last.startedAt ? s : last), null)
}

/** An operation says every minute that it is still at work. One silent for longer was cut off. */
const SILENT_AFTER_MS = 3 * 60_000

/** Whether an operation runs now, one started from the command line included: no row says so. */
export async function updaterAtWork(): Promise<boolean> {
  return (await keptOperations()).some((s) => s.state === 'running' && now().getTime() - s.updatedAt.getTime() < SILENT_AFTER_MS)
}

const updaterReport = z.object({
  aliveAt: instant,
  redamon: text,
  coreHooks: text,
  coreKeys: z.array(text),
  devKeys: z.array(text),
})
export type UpdaterReport = z.infer<typeof updaterReport>

/**
 * The updater's sign of life, written every 30 seconds but not while an operation runs; null when it
 * never ran. An old one means that nothing carries out what is staged until someone runs
 * ./redamon.sh core-plugin apply.
 */
export function readUpdater(): Promise<UpdaterReport | null> {
  return readJson(updaterReport, 'updater.json')
}
