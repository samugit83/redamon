/**
 * Log ids and route keys (CONTRACTS §1). The route key table is the one the Python copies are
 * pinned to (recon_orchestrator/tests/test_log_service.py ROUTE_KEY_VECTORS and
 * agentic/tests/test_logging_routes.py TestRouteKey), so the three writers and readers of a chat's
 * folder name it alike.
 *
 * @vitest-environment node
 */
import { createHash } from 'node:crypto'
import { describe, test, expect } from 'vitest'
import { isLogGroup } from './groups'
import { isHashedKey, isLogStem, logId, parseLogId, routeKey } from './ids'
import { LOG_GROUPS, SCAN_LOG_GROUPS } from './types'

const hashed = (raw: string) => 'h--' + createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 40)

/** recon_orchestrator/tests/test_log_service.py ROUTE_KEY_VECTORS, verbatim. */
const ORCHESTRATOR_VECTORS: Array<[string, string]> = [
  ['session_00000000000000000000000000000000', 'session_00000000000000000000000000000000'],
  ['session_abc', 'session_abc'],
  ['session.abc', 'h--e1a188054395dc9325e80e33b3d99d3501484862'],
  ['h--' + 'a'.repeat(40), 'h--ea4ae3e0b125e09b88ee707b6679d33ee63c895b'],
  ['h--abc', 'h--7b611c7f5cdb69ccdeb226517ca37af5f5cceb6f'],
  ['x'.repeat(120), 'x'.repeat(120)],
  ['x'.repeat(121), 'h--79072a47bfaa54e6057a9ee21e0dea64b9edbfd1'],
  ['sessione-è', 'h--6653519c77c592d8089e2e5bec698d061efd8bf0'],
  ['chat.2026/../x y', 'h--9c2f22dfbf867f7122643274b729caa639244282'],
]

describe('routeKey', () => {
  test.each(ORCHESTRATOR_VECTORS)('the orchestrator vector %j maps to %j', (raw, key) => {
    expect(routeKey(raw)).toBe(key)
    expect(isLogStem(key)).toBe(true)
  })

  test("the agent's vectors: a safe id is itself, anything else the prefix and its hash", () => {
    expect(routeKey('session_abc')).toBe('session_abc')
    expect(routeKey('a'.repeat(120))).toBe('a'.repeat(120))
    expect(routeKey('0123abcd-ef')).toBe('0123abcd-ef')
    for (const raw of ['session.abc', 'h--abc', 'h--' + '0'.repeat(40), 'a'.repeat(121), 'a b', 'sessión', '../x', '']) {
      expect([raw, routeKey(raw)]).toEqual([raw, hashed(raw)])
    }
  })

  test('ids the old lossy filter made one folder get keys of their own', () => {
    const keys = ['session.abc', 'session_abc', 'session abc'].map(routeKey)
    expect(new Set(keys).size).toBe(3)
  })

  test('a safe id never collides with a hashed one: a key that looks hashed is hashed again', () => {
    const k = routeKey('session.abc')
    expect(routeKey(k)).not.toBe(k)
    expect(isHashedKey(k)).toBe(true)
    expect(isHashedKey('session_abc')).toBe(false)
  })
})

describe('log ids', () => {
  test('the ten groups, the seven scan groups first', () => {
    expect([...LOG_GROUPS]).toEqual([
      'recon', 'partial_recon', 'gvm', 'github_hunt', 'trufflehog', 'supply_chain', 'ai_attack', 'agent', 'triage', 'codefix',
    ])
    expect(SCAN_LOG_GROUPS).toEqual(['recon', 'partial_recon', 'gvm', 'github_hunt', 'trufflehog', 'supply_chain', 'ai_attack'])
    for (const g of LOG_GROUPS) expect(isLogGroup(g)).toBe(true)
    for (const g of ['system', 'unassigned', 'projects', 'Recon', '', '__proto__', 'toString', null, 1]) expect(isLogGroup(g)).toBe(false)
  })

  test('a stem is 1-160 of [A-Za-z0-9_-]', () => {
    for (const s of ['a', '20261126T190112Z_0123abcd', 'x'.repeat(160), 'h--' + 'f'.repeat(40)]) expect([s, isLogStem(s)]).toEqual([s, true])
    for (const s of ['', 'x'.repeat(161), '.', '..', 'a.log', 'a/b', 'a b', 'a\nb', 'è', 'a%2e']) expect([s, isLogStem(s)]).toEqual([s, false])
  })

  test('parseLogId takes exactly <group>/<stem>', () => {
    expect(parseLogId('recon/20261126T190112Z_r1')).toEqual({ group: 'recon', stem: '20261126T190112Z_r1', id: 'recon/20261126T190112Z_r1' })
    expect(parseLogId('agent/h--abc')).toEqual({ group: 'agent', stem: 'h--abc', id: 'agent/h--abc' })
    for (const bad of ['recon', 'recon/', '/x', 'recon/a/b', 'recon/../x', 'system/agent', 'agent/a.b', '', 'recon//a', 42, null, ['recon/a']]) {
      expect([bad, parseLogId(bad)]).toEqual([bad, null])
    }
  })

  test('logId checks both parts', () => {
    expect(logId('triage', 't1')).toEqual({ group: 'triage', stem: 't1', id: 'triage/t1' })
    expect(logId('nope', 't1')).toBeNull()
    expect(logId('triage', '..')).toBeNull()
  })
})
