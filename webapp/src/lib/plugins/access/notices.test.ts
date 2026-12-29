/**
 * What one person is told about the access to a private plugin: who hears of it, from when, where, and
 * what putting it off hides.
 *
 * @vitest-environment node
 */
import { describe, expect, it } from 'vitest'
import { cardAccess } from './cardAccess'
import { accessNotice, type NoticeMarks } from './notices'

const DAY = 86_400_000
const END = new Date('2027-03-25T18:00:00Z')
const at = (days: number, ms = 0) => new Date(END.getTime() + days * DAY + ms)
const RECORD = {
  access: 'private', accessKeyId: 'k1', endDate: END, accessEndedAt: null as Date | null, lastCheckResult: 'ok', latestSeenAt: null,
  lockedAt: null as Date | null, restoredAt: null as Date | null,
}
const NONE: NoticeMarks = { bannerSnoozedUntil: null, lockedDialogSeenAt: null, restoredSeenAt: null }

const told = (now: Date, { manages = true, record = {}, marks = {} }: { manages?: boolean; record?: Partial<typeof RECORD>; marks?: Partial<NoticeMarks> } = {}) =>
  accessNotice({ pluginId: 'example', displayName: 'Example', runtime: 'core', manages }, { ...RECORD, ...record }, { ...NONE, ...marks }, now)

describe('who hears of it, and when', () => {
  it.each([
    ['31 days before the end', at(-31), null, null],
    ['30 days before', at(-30), 'ending', null],
    ['a moment before the last 7 days', at(-7, -1), 'ending', null],
    ['7 days before', at(-7), 'ending', 'ending'],
    ['the end', at(0), 'grace', 'grace'],
    ['14 days after', at(14), 'locked', 'locked'],
  ])('%s', (_when, now, manager, member) => {
    expect(told(now)?.state ?? null).toBe(manager)
    expect(told(now, { manages: false })?.state ?? null).toBe(member)
  })

  it('a manager sees that access has ended on every page, anyone else only on the plugin’s screens', () => {
    expect(told(at(1))).toMatchObject({ everywhere: true, dialogDue: false, endsAt: END.toISOString(), locksAt: at(14).toISOString() })
    expect(told(at(1), { manages: false })!.everywhere).toBe(false)
    expect(told(at(-1))!.everywhere).toBe(false)
  })

  it('a public plugin says nothing, whatever is on record', () => {
    expect(told(at(400), { record: { access: 'public' } })).toBeNull()
  })

  it('a key GitHub refused early is said to have stopped', () => {
    expect(told(at(-40), { record: { accessEndedAt: at(-41) } })).toMatchObject({ state: 'grace', keyStopped: true })
    expect(told(at(1))!.keyStopped).toBe(false)
  })
})

describe('what anyone but its manager is told', () => {
  it.each([
    ['ending', at(-3), {}, { endsAt: END.toISOString(), locksAt: null }],
    ['grace', at(-40), { accessEndedAt: at(-41) }, { endsAt: null, locksAt: at(-27).toISOString() }],
    ['locked', at(-20), { accessEndedAt: at(-41), lockedAt: at(-27) }, { endsAt: null, locksAt: null }],
  ])('%s: the one date of its sentence, and never that the key was refused', (state, now, record, dates) => {
    expect(told(now, { manages: false, record })).toMatchObject({ state, keyStopped: false, dialogDue: false, everywhere: false, ...dates })
  })
})

describe('what putting it off hides', () => {
  it('"in 7 days" hides the ending for as long as it was asked', () => {
    expect(told(at(-20), { marks: { bannerSnoozedUntil: at(-13) } })).toBeNull()
    expect(told(at(-13), { marks: { bannerSnoozedUntil: at(-13) } })!.state).toBe('ending')
  })

  it('but never the grace: only what was put off for a day does, for that day', () => {
    expect(told(at(0), { marks: { bannerSnoozedUntil: at(6) } })!.state).toBe('grace')
    expect(told(at(5), { marks: { bannerSnoozedUntil: at(6) } })).toBeNull()
    expect(told(at(6), { marks: { bannerSnoozedUntil: at(6) } })!.state).toBe('grace')
  })

  it('and never the locked dialog, which opens until it is answered, once for each lock', () => {
    const locked = { lockedAt: at(14) }
    expect(told(at(15), { record: locked, marks: { bannerSnoozedUntil: at(100) } })).toMatchObject({ state: 'locked', dialogDue: true })
    expect(told(at(15), { record: locked, marks: { lockedDialogSeenAt: at(14, 1) } })!.dialogDue).toBe(false)
    expect(told(at(15), { record: locked, marks: { lockedDialogSeenAt: at(-200) } })!.dialogDue).toBe(true)
    expect(told(at(15), { record: locked, manages: false })!.dialogDue).toBe(false)
  })

  it('a lock whose moment is not on record yet opens no dialog, which would open again once it is', () => {
    const noKey = { accessKeyId: null as unknown as string, endDate: null as unknown as Date }
    expect(told(at(0), { record: noKey })).toMatchObject({ state: 'locked', dialogDue: false })
    expect(told(at(0), { record: { ...noKey, lockedAt: at(-1) } })!.dialogDue).toBe(true)
    expect(told(at(0), { record: { ...noKey, lockedAt: at(-1) }, marks: { lockedDialogSeenAt: at(0) } })!.dialogDue).toBe(false)
  })
})

describe('after access is back', () => {
  it('its manager is told once, on every page', () => {
    const record = { restoredAt: at(-100) }
    expect(told(at(-99), { record })).toMatchObject({ state: 'restored', everywhere: true, endsAt: END.toISOString() })
    expect(told(at(-99), { record, marks: { restoredSeenAt: at(-99) } })).toBeNull()
    expect(told(at(-99), { record, manages: false })).toBeNull()
  })

  it('a later restoration is told again, and one that ended again is not', () => {
    expect(told(at(-99), { record: { restoredAt: at(-100) }, marks: { restoredSeenAt: at(-300) } })!.state).toBe('restored')
    expect(told(at(1), { record: { restoredAt: at(-100) } })!.state).toBe('grace')
  })

  it('good news nobody closed never hides that access ends again', () => {
    expect(told(at(-20), { record: { restoredAt: at(-100) } })!.state).toBe('ending')
  })
})

describe('the card', () => {
  const row = { ...RECORD, source: 'redamon-dist/redamon-dist-example', accessHelp: null as string | null }

  it('says nothing of a public plugin, and of one built on this machine', () => {
    expect(cardAccess({ ...row, access: 'public' }, at(0))).toBeNull()
    expect(cardAccess({ ...row, source: null }, at(400))).toBeNull()
  })

  it('carries the publisher’s own help, or what to do without one', () => {
    expect(cardAccess({ ...row, accessHelp: 'Write to a@example.com.' }, at(0))!.accessHelp).toBe('Write to a@example.com.')
    expect(cardAccess(row, at(0))!.accessHelp).toMatch(/Ask whoever gave you this access key/)
  })

  it('tells since when GitHub has not answered, and keeps the state on record', () => {
    expect(cardAccess({ ...row, lastCheckResult: 'unknown', latestSeenAt: at(-60) }, at(-50))).toMatchObject({ state: 'active', uncheckedSince: at(-60).toISOString() })
    expect(cardAccess({ ...row, lastCheckResult: 'unknown' }, at(-50))!.uncheckedSince).toBe('never')
  })
})
