import { HOW_TO_RENEW_UNKNOWN } from '@/lib/corePlugins/copy'
import { accessState, type AccessRecord, type AccessState } from './accessState'

/** The access to a private plugin, on its card, for whoever manages it: Root for a Core one, `platform:plugins` for the rest. */
export interface CardAccess {
  state: AccessState
  endsAt: string | null
  /** When new work stops, or stopped. */
  locksAt: string | null
  /** GitHub refused the key before its end date. */
  keyStopped: boolean
  /** GitHub has given no answer for more than a week: since when. */
  uncheckedSince: string | null
  /** How to renew, in the words of the plugin's publisher. */
  accessHelp: string
}

type Row = AccessRecord & { source: string | null; lockedAt: Date | null; accessHelp: string | null }

const iso = (date: Date | null) => date?.toISOString() ?? null

/** Null for a public plugin, and for one built on this machine: nothing about their access can end. */
export function cardAccess(row: Row, at: Date): CardAccess | null {
  if (row.access !== 'private' || row.source === null) return null
  const view = accessState(row, at)
  return {
    state: view.state, endsAt: iso(view.endsAt), locksAt: iso(row.lockedAt ?? view.locksAt), keyStopped: view.refusedEarly,
    uncheckedSince: view.uncheckedSince instanceof Date ? iso(view.uncheckedSince) : view.uncheckedSince,
    accessHelp: row.accessHelp ?? HOW_TO_RENEW_UNKNOWN,
  }
}
