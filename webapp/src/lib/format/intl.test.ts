/**
 * The shared Intl formatters: one instance per option set, and the same text the
 * `toLocaleString(undefined, options)` calls they replace wrote.
 *
 * Run: npx vitest run src/lib/format/intl.test.ts
 */
import { describe, test, expect, vi, afterEach } from 'vitest'

/** Counts `new Intl.DateTimeFormat(...)`, building the real one each time. */
function spyOnDateTimeFormat() {
  const Real = Intl.DateTimeFormat
  return vi.spyOn(Intl, 'DateTimeFormat').mockImplementation(function (...args: ConstructorParameters<typeof Real>) {
    return new Real(...args)
  } as unknown as typeof Real)
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.resetModules()
})

/** A fresh copy of the module, so no earlier test has filled its cache. */
const fresh = () => import('./intl')

describe('shared Intl formatters', () => {
  test('one DateTimeFormat per option set, however many values it formats', async () => {
    const { formatDateTime, MEDIUM_DATE_TIME } = await fresh()
    const ctor = spyOnDateTimeFormat()
    for (let i = 0; i < 500; i++) formatDateTime(Date.UTC(2026, 10, 13, 11, i % 60))
    expect(ctor).toHaveBeenCalledTimes(1)

    formatDateTime('2026-11-13T11:00:00.000Z', { dateStyle: 'short' })
    formatDateTime('2026-11-13T11:00:00.000Z', { dateStyle: 'short' })
    formatDateTime('2026-11-13T11:00:00.000Z', MEDIUM_DATE_TIME)
    expect(ctor).toHaveBeenCalledTimes(2)
  })

  test('writes what toLocaleString wrote', async () => {
    const { formatDateTime } = await fresh()
    for (const iso of ['2026-11-13T11:00:00.000Z', '2026-01-01T00:00:00.000Z', '2026-06-30T23:59:59.000Z']) {
      expect(formatDateTime(iso)).toBe(new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }))
      expect(formatDateTime(iso, { dateStyle: 'short' })).toBe(new Date(iso).toLocaleString(undefined, { dateStyle: 'short' }))
    }
    expect(formatDateTime(new Date('2026-11-13T11:00:00.000Z'))).toBe(formatDateTime('2026-11-13T11:00:00.000Z'))
  })

  test('an unparseable value reads "Invalid Date" rather than throwing', async () => {
    const { formatDateTime } = await fresh()
    expect(formatDateTime('not a date')).toBe('Invalid Date')
    expect(formatDateTime(Number.NaN)).toBe(new Date(Number.NaN).toLocaleString())
  })
})
