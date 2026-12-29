import { accountHolds } from '@/lib/authz/adminPermission'
import { rootStanding } from '@/lib/authz/rootPowers'
import { DISMISS_GRACE_DAYS, SNOOZE_ENDING_DAYS } from '@/lib/plugins/access/notices'
import { now } from '@/lib/plugins/clock'
import prisma from '@/lib/prisma'
import { CORE_PLUGINS } from './index.generated'

/**
 * What one person closed or put off, on their own row. Nothing here changes a plugin or its access:
 * the only thing a mark does is keep one message from this person. What the marks mean is notices.ts.
 */
export const OWN_MARKS = ['first_use_hint'] as const
export const MANAGER_MARKS = ['snooze_ending', 'dismiss_grace_today', 'close_locked_dialog', 'restored_seen'] as const
/** Of the plugin, not of a person: Getting Started is offered once to whoever installed it. */
export const ROOT_MARKS = ['getting_started'] as const
export const MARKS = [...OWN_MARKS, ...MANAGER_MARKS, ...ROOT_MARKS] as const
export type Mark = (typeof MARKS)[number]

const DAY_MS = 86_400_000

function ownMark(mark: Exclude<Mark, 'getting_started'>, at: Date) {
  switch (mark) {
    case 'first_use_hint':
      return { firstUseHintAt: at }
    case 'snooze_ending':
      return { bannerSnoozedUntil: new Date(at.getTime() + SNOOZE_ENDING_DAYS * DAY_MS) }
    case 'dismiss_grace_today':
      return { bannerSnoozedUntil: new Date(at.getTime() + DISMISS_GRACE_DAYS * DAY_MS) }
    case 'close_locked_dialog':
      return { lockedDialogSeenAt: at }
    case 'restored_seen':
      return { restoredSeenAt: at }
  }
}

/** False when there is no such plugin for this person: one answer, whether it is missing or not theirs to manage. */
export async function recordMark(userId: string, pluginId: string, mark: Mark): Promise<boolean> {
  const core = CORE_PLUGINS.some((p) => p.id === pluginId)
  if (!(OWN_MARKS as readonly string[]).includes(mark)) {
    const manages = core
      ? (await rootStanding(userId)) === 'confirmed'
      : (await prisma.pluginInstall.count({ where: { pluginId, access: 'private', status: { not: 'available' } } })) > 0
        && (await accountHolds(userId, 'platform:plugins', { fresh: true }))
    if (!manages) return false
  }
  if (mark === 'getting_started') {
    if (!core) return false
    await prisma.corePluginInstall.updateMany({ where: { pluginId, gettingStartedShownAt: null }, data: { gettingStartedShownAt: now() } })
    return true
  }
  if (!core && mark === 'first_use_hint') return false
  const change = ownMark(mark, now())
  await prisma.corePluginUserNotice.upsert({
    where: { userId_pluginId: { userId, pluginId } }, create: { userId, pluginId, ...change }, update: change,
  })
  return true
}
