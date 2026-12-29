/**
 * The sentences about access. They never speak of licences: what ends is the access to a plugin.
 *
 * @vitest-environment node
 */
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import type { AccessNotice, NoticeState } from '@/lib/plugins/access/notices'
import { cardAccessText, longDate, noticeText, uncheckedText } from './copy'

const NOW = new Date('2027-03-04T12:00:00Z')
const END = '2027-03-25T12:00:00.000Z'
const LOCKS = '2027-04-08T12:00:00.000Z'
const text = (state: NoticeState, change: Partial<AccessNotice> = {}) => noticeText({
  pluginId: 'example', displayName: 'Example', runtime: 'core', state, manages: true, endsAt: END, locksAt: LOCKS,
  keyStopped: false, everywhere: false, dialogDue: false, ...change,
}, NOW)
const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'long' })

describe('the notices', () => {
  it('tell a manager the date and what to expect', () => {
    expect(text('ending')).toBe(`Access to Example ends on ${longDate(END)}, in 21 days.`)
    expect(text('grace')).toBe(`Access to Example ended on ${day(END)}. Everything keeps working until ${day(LOCKS)}; then Example starts nothing new.`)
    expect(text('grace', { keyStopped: true })).toMatch(/^The access key of Example no longer works\./)
    expect(text('locked')).toMatch(/^Example is locked: it starts nothing new\./)
    expect(text('restored')).toBe(`Access to Example is restored until ${longDate(END)}.`)
  })

  it('send everyone else to the administrator', () => {
    for (const state of ['ending', 'grace', 'locked'] as const) expect(text(state, { manages: false })).toMatch(/[Yy]our administrator/)
  })

  it('the last day is "within a day", never "in 0 days"', () => {
    expect(noticeText({ displayName: 'Example', state: 'ending', manages: true, endsAt: END } as AccessNotice, new Date('2027-03-25T11:00:00Z'))).toMatch(/, within a day\.$/)
  })
})

it('the card’s line is one for each state', () => {
  expect(cardAccessText('active', END, LOCKS, NOW)).toBe(`active until ${longDate(END)}`)
  expect(cardAccessText('ending', END, LOCKS, NOW)).toBe('ends in 21 days')
  expect(cardAccessText('grace', END, LOCKS, NOW)).toBe(`grace until ${day(LOCKS)}`)
  expect(cardAccessText('locked', null, null, NOW)).toBe('locked')
  expect(uncheckedText('never', null)).toBe("Couldn't check access yet.")
  expect(uncheckedText(END, LOCKS)).toMatch(/^Couldn't check access since .*; the end date on record is /)
})

it('no screen of a Core plugin speaks of a licence', () => {
  const SRC = path.resolve(__dirname, '../..')
  const files = ['components/corePlugins', 'components/plugins', 'app/plugins', 'lib/corePlugins', 'lib/coreHooks', 'lib/plugins/access']
    .flatMap((dir) => (readdirSync(path.join(SRC, dir), { recursive: true }) as string[]).filter((f) => /\.tsx?$/.test(f) && !/\.test\./.test(f)).map((f) => path.join(SRC, dir, f)))
  expect(files.length).toBeGreaterThan(50)
  expect(files.filter((f) => /licen[cs]/i.test(readFileSync(f, 'utf8')))).toEqual([])
})
