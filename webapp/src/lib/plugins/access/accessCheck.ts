import prisma from '@/lib/prisma'
import { safeErrorCode } from '@/lib/routeErrors'
import { now } from '../clock'
import { checkDistAccess, type DistAccess } from '../distRepo'
import type { FetchDeps } from '../fetchRemote'
import { accessState, hasEnded } from './accessState'
import { changeAccess, privateInstalls, type AccessChange, type AccessInstall } from './installs'
import { keysFor, recordCheck, recordRefusal } from './keyStore'

/**
 * Asking GitHub, once a day and once after each start of the webapp, whether each private plugin's
 * key still opens its repository. The last step of reconcile(), which the orchestrator drives.
 *
 * It only records: `accessState` decides what the record means, and nothing here stops, removes or
 * deletes anything but a key nothing uses. A 401 or 404 starts the grace, unless another stored key
 * opens the repository, which then takes over; an answer that opens the repository ends the grace;
 * no answer changes nothing but the time and result of the check.
 */
export const CHECK_EVERY_MS = 24 * 3_600_000
/** After no answer or a refusal, which may have been a mistake: sooner, but not at every reconcile. */
export const RETRY_MS = 3_600_000

export interface AccessTickDeps extends FetchDeps {
  /** When this webapp process started. */
  startedAt?: Date
  timeLeft?: () => boolean
}

export interface AccessTickReport {
  checked: { pluginId: string; result: DistAccess['result'] }[]
  /** Due, but left to the next tick: no time was left. */
  deferred: string[]
}

const processStart = () => new Date(Date.now() - process.uptime() * 1000)

function isDue({ lastCheckAt, lastCheckResult }: AccessInstall, at: Date, startedAt: Date): boolean {
  // A time to come was written while this machine's clock was wrong.
  if (lastCheckAt === null || lastCheckAt < startedAt || lastCheckAt > at) return true
  return at.getTime() - lastCheckAt.getTime() >= (lastCheckResult === 'ok' ? CHECK_EVERY_MS : RETRY_MS)
}

/** Only what the answer taught: a column it says nothing about may have changed since it was read. */
function learned({ latestSeenAt, accessEndedAt }: AccessInstall, answer: DistAccess, at: Date): AccessChange {
  const check = { lastCheckAt: at, lastCheckResult: answer.result }
  if (answer.result === 'unknown') return check
  if (answer.result === 'ended') {
    // By GitHub's clock: this machine's may run ahead, which would lengthen the grace, or be set
    // back, which would end it early.
    return { ...check, accessEndedAt: accessEndedAt ?? answer.date ?? at }
  }
  return {
    ...check,
    accessEndedAt: null,
    ...(answer.date !== null && (latestSeenAt === null || answer.date > latestSeenAt) ? { latestSeenAt: answer.date } : {}),
    // A token always had an end date when it was stored, so an answer without one keeps that date.
    ...(answer.endDate !== null ? { endDate: answer.endDate } : {}),
  }
}

/** Writes what was learned and `lockedAt` by the state it leads to, unless a new key took its place. */
async function settle(install: AccessInstall, change: AccessChange, at: Date): Promise<void> {
  const after = { ...install, ...change }
  const locked = accessState(after, at).state === 'locked'
  if (Object.keys(change).length === 0 && locked === (install.lockedAt !== null)) return
  const restored = hasEnded(install, at) && !hasEnded(after, at)
  await recordCheck(install, { ...change, lockedAt: locked ? (install.lockedAt ?? at) : null, ...(restored ? { restoredAt: at } : {}) })
}

/** Asks GitHub, and keeps the answer on the key as well. `since`: when it was first refused, if that is known. */
async function ask(repository: string, accessKeyId: string, since: Date | null, deps: FetchDeps): Promise<DistAccess> {
  const answer = await checkDistAccess(repository, { accessKeyId }, deps)
  if (answer.result !== 'unknown') {
    await recordRefusal(accessKeyId, repository, answer.result === 'ok' ? null : (since ?? answer.date ?? now()))
  }
  return answer
}

/**
 * Another stored key that opens the repository, for an install whose own was refused: one key opens
 * several plugins, and its replacement may have been pasted for another one of them.
 */
async function replacement(repository: string, accessKeyId: string, deps: FetchDeps): Promise<{ answer: DistAccess; accessKeyId: string } | null> {
  for (const { id, endDate, refusedAt } of await keysFor(repository)) {
    if (id === accessKeyId) continue
    const answer = await ask(repository, id, refusedAt, deps)
    if (answer.result === 'ok') return { answer: { ...answer, endDate: answer.endDate ?? endDate }, accessKeyId: id }
  }
  return null
}

export async function accessTick({ startedAt = processStart(), timeLeft = () => true, ...fetchDeps }: AccessTickDeps = {}): Promise<AccessTickReport> {
  const report: AccessTickReport = { checked: [], deferred: [] }
  const installs = await privateInstalls(prisma)
  // The longest unchecked first, so the one that waits for the next tick is never the same one.
  installs.sort((a, b) => (a.lastCheckAt?.getTime() ?? 0) - (b.lastCheckAt?.getTime() ?? 0))
  for (const install of installs) {
    const { pluginId, source, accessKeyId } = install
    const at = now()
    if (source === null || accessKeyId === null || !isDue(install, at, startedAt)) {
      await settle(install, {}, at)
      continue
    }
    // One check per tick always runs, so slow earlier steps can't keep access unchecked for ever.
    if (report.checked.length > 0 && !timeLeft()) {
      await settle(install, {}, at)
      report.deferred.push(pluginId)
      continue
    }
    let answer = await ask(source, accessKeyId, install.accessEndedAt, fetchDeps)
    let moved: AccessChange = {}
    const other = answer.result === 'ended' ? await replacement(source, accessKeyId, fetchDeps) : null
    if (other) {
      answer = other.answer
      moved = { accessKeyId: other.accessKeyId }
      console.info(`[plugins] access to ${source}: moved to another stored key, which opens it`)
    }
    if (answer.result !== 'ok') {
      console.warn(`[plugins] access to ${source}: ${answer.result}${answer.result === 'unknown' ? ` (${answer.reason})` : ''}`)
    }
    await settle(install, { ...learned(install, answer, at), ...moved }, at)
    report.checked.push({ pluginId, result: answer.result })
  }
  return report
}

/** Keeps the "how to renew" text of a repository's catalog, for when the key no longer opens it. */
export async function recordAccessHelp(repository: string, accessHelp: string | null): Promise<void> {
  try {
    for (const kind of ['core', 'sandboxed'] as const) await changeAccess(prisma, kind, { source: repository }, { accessHelp })
  } catch (e) {
    console.warn(`[plugins] the renewal text of ${repository} could not be kept: ${safeErrorCode(e)}`)
  }
}
