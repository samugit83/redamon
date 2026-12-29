/**
 * The host's command that forgets GitHub's clock: which plugins it touches and what it records.
 *
 * @vitest-environment node
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createFakePrisma, type FakePrisma } from '../src/lib/plugins/__testing__/fakePrisma'
import { resetClock as script } from './core-plugin-reset-clock.mjs'

// The script is plain JavaScript: its optional argument reads as `null` to the type checker.
const resetClock = script as (prisma: FakePrisma, pluginId?: string) => Promise<string[] | null>

const SEEN = new Date('2027-01-02T03:04:05Z')
let db: FakePrisma

beforeEach(() => {
  vi.spyOn(console, 'info').mockImplementation(() => {})
  db = createFakePrisma()
  db.seed('corePluginInstall', [
    { pluginId: 'one', access: 'private', source: 'redamon-dist/redamon-dist-one', latestSeenAt: SEEN, endDate: SEEN, accessKeyId: 'k' },
    { pluginId: 'two', access: 'private', source: 'redamon-dist/redamon-dist-two', latestSeenAt: SEEN },
    { pluginId: 'never', access: 'private', source: 'redamon-dist/redamon-dist-never' },
    { pluginId: 'open', access: 'public', latestSeenAt: SEEN },
  ])
  db.seed('pluginInstall', [
    { pluginId: 'boxed', status: 'ready', access: 'private', source: 'redamon-dist/redamon-dist-boxed', latestSeenAt: SEEN, endDate: SEEN, accessKeyId: 'k' },
    { pluginId: 'official', status: 'ready', latestSeenAt: null },
  ])
})
afterEach(() => vi.restoreAllMocks())

const seen = () => Object.fromEntries(db.rows('corePluginInstall').map((r) => [r.pluginId, r.latestSeenAt]))

describe('resetting the clock', () => {
  it('of one plugin leaves the others, and its own end date and key', async () => {
    expect(await resetClock(db, 'one')).toEqual(['one'])
    expect(seen()).toEqual({ one: null, two: SEEN, never: null, open: SEEN })
    expect(db.rows('corePluginInstall')[0]).toMatchObject({ endDate: SEEN, accessKeyId: 'k' })
    expect(db.rows('auditLog')).toEqual([expect.objectContaining({
      action: 'core_plugin.reset_clock', actorId: null, targetType: 'plugin', targetId: 'one', source: 'system',
      before: { latestSeenAt: SEEN.toISOString() },
    })])
  })

  it('of every private plugin writes a row for each one that had a time stored', async () => {
    expect(await resetClock(db)).toEqual(['one', 'two', 'boxed'])
    expect(db.rows('auditLog').map((r) => r.targetId)).toEqual(['one', 'two', 'boxed'])
    expect(await resetClock(db)).toEqual([])
    expect(db.rows('auditLog')).toHaveLength(3)
  })

  it('of a Sandboxed plugin touches its row only', async () => {
    expect(await resetClock(db, 'boxed')).toEqual(['boxed'])
    expect(db.rows('pluginInstall')[0]).toMatchObject({ latestSeenAt: null, endDate: SEEN, accessKeyId: 'k' })
    expect(seen()).toMatchObject({ one: SEEN, two: SEEN })
  })

  it.each(['unknown', 'open', 'official'])('of %s, which is no private plugin, changes nothing', async (id) => {
    expect(await resetClock(db, id)).toBeNull()
    expect(db.rows('auditLog')).toEqual([])
  })
})
