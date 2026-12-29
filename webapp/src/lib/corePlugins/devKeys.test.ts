/**
 * @vitest-environment node
 */
import { describe, test, expect, beforeEach, afterEach } from 'vitest'
import { makeKeyPair } from '@/lib/plugins/__testing__/ed25519'
import { setNowForTests } from '@/lib/plugins/clock'
import { OFFICIAL_KEYS } from '@/lib/plugins/keyring'
import { FIXTURE_KEY_IDS } from './coreKeyring'
import { coreDevKeys } from './devKeys'

beforeEach(() => setNowForTests(() => new Date('2027-01-01T00:00:00Z')))
afterEach(() => {
  delete process.env.REDAMON_CORE_DEV_KEYS
  setNowForTests(null)
})

const key = (over: Record<string, unknown> = {}, id = 'dev-1') => {
  const kp = makeKeyPair(id)
  return { keyId: kp.keyId, publicKey: kp.publicKeyRawB64, notAfter: '2027-01-31T00:00:00Z', ...over }
}
const read = (...entries: unknown[]) => coreDevKeys(JSON.stringify(entries))

describe('coreDevKeys', () => {
  test('unset or blank: no key and no problem', () => {
    expect(coreDevKeys()).toEqual({ keys: [], problems: [] })
    expect(coreDevKeys('  ')).toEqual({ keys: [], problems: [] })
  })

  test('a key ending in exactly 30 days is read, from the environment too', () => {
    const k = key()
    process.env.REDAMON_CORE_DEV_KEYS = JSON.stringify([k])
    expect(coreDevKeys()).toEqual({ keys: [k], problems: [] })
  })

  test.each([
    ['no end date', { notAfter: undefined }, /needs a notAfter/],
    ['an end date one second past 30 days', { notAfter: '2027-01-31T00:00:01Z' }, /more than 30 days/],
    ['an end date that has passed', { notAfter: '2027-01-01T00:00:00Z' }, /has ended/],
    ['a date without a time', { notAfter: '2027-01-15' }, /needs a notAfter/],
    ['a date that does not exist', { notAfter: '2027-02-31T00:00:00Z' }, /needs a notAfter/],
    ['another time zone', { notAfter: '2027-01-15T00:00:00+02:00' }, /needs a notAfter/],
    ['an unknown field', { trust: 'core' }, /unknown field/],
    ['a short key', { publicKey: Buffer.alloc(16).toString('base64') }, /not 32 base64 bytes/],
    ['a bad id', { keyId: 'has spaces' }, /no valid keyId/],
  ])('%s is refused', (_name, over, message) => {
    const r = read(key(over))
    expect(r.keys).toEqual([])
    expect(r.problems).toHaveLength(1)
    expect(r.problems[0]).toMatch(message)
  })

  test('an official id and a fixture id are refused', () => {
    const r = read(key({}, OFFICIAL_KEYS[0].keyId), key({}, FIXTURE_KEY_IDS[0]))
    expect(r.keys).toEqual([])
    expect(r.problems.join('\n')).toMatch(/official key[\s\S]*test fixture key/)
  })

  test('a bad entry does not lose the good one, and a second entry with one id is ignored', () => {
    const good = key()
    const r = read(7, good, key())
    expect(r.keys).toEqual([good])
    expect(r.problems).toHaveLength(2)
  })

  test.each(['not json SECRET', '{"keyId":"SECRET"}'])('a value that is not a list of keys is never echoed (%s)', (v) => {
    const r = coreDevKeys(v)
    expect(r.keys).toEqual([])
    expect(r.problems).toHaveLength(1)
    expect(r.problems[0]).not.toContain('SECRET')
  })
})
