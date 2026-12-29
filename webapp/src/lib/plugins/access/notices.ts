import { accessState, lockedSince, type AccessRecord, type AccessState } from './accessState'

/**
 * What one person is told about the access to a private plugin, from what is on record. Pure: it
 * decides what is shown, and nothing here removes, deletes or stops anything.
 *
 * Who manages the plugin (Root for a Core one, `platform:plugins` for a Sandboxed one) hears of it from
 * the last 30 days on. Everyone else hears only what touches their work, and only on the plugin's own
 * screens: from the last 7 days on.
 */
export type NoticeState = Exclude<AccessState, 'active'> | 'restored'

export interface AccessNotice {
  pluginId: string
  displayName: string
  runtime: 'core' | 'sandboxed'
  state: NoticeState
  /** The reader can renew and remove it. */
  manages: boolean
  endsAt: string | null
  /** When new work stops, or stopped. */
  locksAt: string | null
  /** GitHub refused the key before its end date. */
  keyStopped: boolean
  /** Shown on every page, not only on the Plugins page and the plugin's screens. */
  everywhere: boolean
  /** The dialog with the four choices opens by itself, once. */
  dialogDue: boolean
}

/** What this person already closed or put off (CorePluginUserNotice). */
export interface NoticeMarks {
  bannerSnoozedUntil: Date | null
  lockedDialogSeenAt: Date | null
  restoredSeenAt: Date | null
}

const DAY_MS = 86_400_000
export const SNOOZE_ENDING_DAYS = 7
export const DISMISS_GRACE_DAYS = 1
const MEMBERS_KNOW_DAYS = 7

const iso = (date: Date | null) => date?.toISOString() ?? null

export function accessNotice(
  plugin: Pick<AccessNotice, 'pluginId' | 'displayName' | 'runtime' | 'manages'>,
  record: AccessRecord & { lockedAt: Date | null; restoredAt: Date | null },
  marks: NoticeMarks | null,
  now: Date,
): AccessNotice | null {
  const { state, endsAt, locksAt, refusedEarly } = accessState(record, now)
  // Everyone else gets the one date that their sentence says, and nothing about the key.
  const facts = plugin.manages
    ? { endsAt: iso(endsAt), locksAt: iso(locksAt), keyStopped: refusedEarly }
    : { endsAt: state === 'ending' ? iso(endsAt) : null, locksAt: state === 'grace' ? iso(locksAt) : null, keyStopped: false }
  const notice = (shown: NoticeState, extra: Partial<AccessNotice> = {}): AccessNotice => (
    { ...plugin, state: shown, ...facts, everywhere: false, dialogDue: false, ...extra })
  const snoozed = marks?.bannerSnoozedUntil ? marks.bannerSnoozedUntil.getTime() - now.getTime() : 0

  switch (state) {
    case 'active': {
      const { restoredAt } = record
      const unseen = plugin.manages && restoredAt && (!marks?.restoredSeenAt || marks.restoredSeenAt < restoredAt)
      return unseen ? notice('restored', { everywhere: true }) : null
    }
    case 'ending':
      if (plugin.manages) return snoozed > 0 ? null : notice('ending')
      return endsAt!.getTime() - now.getTime() > MEMBERS_KNOW_DAYS * DAY_MS ? null : notice('ending')
    case 'grace':
      // Only what was put off for a day: an earlier "in 7 days" must not hide that access has ended.
      if (plugin.manages && snoozed > 0 && snoozed <= DISMISS_GRACE_DAYS * DAY_MS) return null
      return notice('grace', { everywhere: plugin.manages })
    case 'locked': {
      if (!plugin.manages) return notice('locked')
      // Without a moment on record the next check writes one, and a dialog answered before it would open again.
      const known = record.lockedAt !== null || locksAt !== null
      const seen = marks?.lockedDialogSeenAt
      return notice('locked', { locksAt: iso(record.lockedAt ?? locksAt), dialogDue: known && (!seen || seen < lockedSince(record, now)!) })
    }
  }
}
