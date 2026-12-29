/**
 * The state of a private plugin's access, at each edge of the table: the last 30 days, the end, the
 * 14 days of grace, a key GitHub refused early, and a clock that was moved.
 *
 * @vitest-environment node
 */
import { describe, expect, it } from 'vitest'
import { accessState, allowsNewWork, type AccessRecord } from './accessState'

const DAY = 86_400_000
const END = new Date('2027-03-25T18:00:00Z')
const at = (days: number, ms = 0) => new Date(END.getTime() + days * DAY + ms)
const record = (change: Partial<AccessRecord> = {}): AccessRecord => ({
  access: 'private', accessKeyId: 'k1', endDate: END, accessEndedAt: null, lastCheckResult: 'ok', latestSeenAt: null, ...change,
})

describe('by the end date', () => {
  it.each([
    ['31 days before', at(-31), 'active'],
    ['a moment before the last 30 days', at(-30, -1), 'active'],
    ['30 days before', at(-30), 'ending'],
    ['a moment before the end', at(0, -1), 'ending'],
    ['the end', at(0), 'grace'],
    ['a moment before 14 days after', at(14, -1), 'grace'],
    ['14 days after', at(14), 'locked'],
    ['a year after', at(365), 'locked'],
  ] as const)('%s', (_when, now, state) => {
    expect(accessState(record(), now)).toEqual({ state, endsAt: END, locksAt: at(14), refusedEarly: false, uncheckedSince: null })
  })
})

describe('when GitHub refuses the key', () => {
  it('before its end date, grace starts at once and lasts 14 days', () => {
    const early = record({ accessEndedAt: at(-60), lastCheckResult: 'ended' })
    expect(accessState(early, at(-60))).toMatchObject({ state: 'grace', endsAt: at(-60), locksAt: at(-46), refusedEarly: true })
    expect(accessState(early, at(-46, -1)).state).toBe('grace')
    expect(accessState(early, at(-46)).state).toBe('locked')
  })

  it('after its end date, the end date still counts', () => {
    expect(accessState(record({ accessEndedAt: at(1) }), at(2))).toMatchObject({ state: 'grace', endsAt: END, refusedEarly: false })
  })

  it('and then accepts it again, access is back', () => {
    expect(accessState(record({ accessEndedAt: null }), at(-46)).state).toBe('active')
  })
})

describe('the clock', () => {
  it('more than a day behind the time GitHub gave counts as past the end', () => {
    const seen = record({ latestSeenAt: at(-60) })
    expect(accessState(seen, at(-61)).state).toBe('active')
    expect(accessState(seen, at(-61, -1)).state).toBe('grace')
  })

  it('moved back after the lock does not unlock', () => {
    expect(accessState(record({ latestSeenAt: at(20) }), at(-100)).state).toBe('locked')
  })

  it('that jumped ahead locks nothing once it is right again', () => {
    const seen = record({ latestSeenAt: at(-60) })
    expect(accessState(seen, at(400)).state).toBe('locked')
    expect(accessState(seen, at(-60)).state).toBe('active')
  })
})

describe('a check that gets no answer', () => {
  it('changes no state, and is reported after 7 days', () => {
    const silent = record({ lastCheckResult: 'unknown', latestSeenAt: at(-60) })
    expect(accessState(silent, at(-53))).toMatchObject({ state: 'active', uncheckedSince: null })
    expect(accessState(silent, at(-53, 1))).toMatchObject({ state: 'active', uncheckedSince: at(-60) })
    expect(accessState(record({ lastCheckResult: 'unknown' }), at(-53)).uncheckedSince).toBe('never')
    expect(accessState(record({ latestSeenAt: at(-60) }), at(-40)).uncheckedSince).toBeNull()
  })
})

describe('what needs no key, and what has none', () => {
  it('a public plugin is active, whatever its columns say', () => {
    expect(accessState(record({ access: 'public', accessKeyId: null, endDate: at(-900), accessEndedAt: at(-900) }), at(0)))
      .toEqual({ state: 'active', endsAt: null, locksAt: null, refusedEarly: false, uncheckedSince: null })
  })

  it.each([
    ['no key', { accessKeyId: null }],
    ['no end date', { endDate: null }],
    ['an access this version does not know', { access: 'trial' }],
  ])('a private plugin with %s is locked', (_what, change) => {
    expect(accessState(record(change), at(-60)).state).toBe('locked')
  })

  it('only a locked plugin starts no new work', () => {
    expect((['active', 'ending', 'grace', 'locked'] as const).map(allowsNewWork)).toEqual([true, true, true, false])
  })
})
