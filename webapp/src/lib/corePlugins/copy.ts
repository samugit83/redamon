import type { AccessNotice } from '@/lib/plugins/access/notices'

/**
 * Every sentence about the access to a private plugin, in one place, so the server's refusals, the
 * banners and the dialogs say the same. Dates are written in the reader's language, on the reader's side.
 */
export const accessEndedReason = (name: string) => `Access to ${name} has ended. Your administrator can restore it.`

export const HOW_TO_RENEW_UNKNOWN = 'Ask whoever gave you this access key for a new one.'

const DAY_MS = 86_400_000

export const longDate = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })
const shortDate = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'long' })

export function inDays(iso: string, now: Date): string {
  const days = Math.ceil((new Date(iso).getTime() - now.getTime()) / DAY_MS)
  return days <= 1 ? 'within a day' : `in ${days} days`
}

/** The banner or the note: what `notices.ts` decided to show, in words. */
export function noticeText({ displayName: name, state, manages, endsAt, locksAt, keyStopped }: AccessNotice, now: Date): string {
  switch (state) {
    case 'restored':
      return endsAt ? `Access to ${name} is restored until ${longDate(endsAt)}.` : `Access to ${name} is restored.`
    case 'ending':
      return manages
        ? `Access to ${name} ends on ${longDate(endsAt!)}, ${inDays(endsAt!, now)}.`
        : `Access to ${name} ends on ${shortDate(endsAt!)}. Your administrator has been told.`
    case 'grace': {
      const until = `Everything keeps working until ${shortDate(locksAt!)}; then ${name} starts nothing new.`
      if (!manages) return `${name} starts nothing new after ${shortDate(locksAt!)}. Ask your administrator.`
      return keyStopped ? `The access key of ${name} no longer works. ${until}` : `Access to ${name} ended on ${shortDate(endsAt!)}. ${until}`
    }
    case 'locked':
      return manages
        ? `${name} is locked: it starts nothing new. What it made stays, and can be read, exported and deleted.`
        : `Access to ${name} has ended, so it starts nothing new. What it made stays; your administrator can restore access.`
  }
}

/** The line of the card, beside the badges. */
export function cardAccessText(state: 'active' | 'ending' | 'grace' | 'locked', endsAt: string | null, locksAt: string | null, now: Date): string {
  switch (state) {
    case 'active':
      return endsAt ? `active until ${longDate(endsAt)}` : 'active'
    case 'ending':
      return `ends ${inDays(endsAt!, now)}`
    case 'grace':
      return `grace until ${shortDate(locksAt!)}`
    case 'locked':
      return 'locked'
  }
}

export const uncheckedText = (since: string | 'never', endsAt: string | null) =>
  `Couldn't check access ${since === 'never' ? 'yet' : `since ${shortDate(since)}`}${endsAt ? `; the end date on record is ${longDate(endsAt)}` : ''}.`

export const FULL_ACCESS = 'A Core plugin becomes a part of RedAmon and has full access to this server and to everything stored in it. There is no list of permissions to choose from.'
