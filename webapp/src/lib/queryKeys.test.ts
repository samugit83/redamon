/**
 * The key factories and freshness classes every Wave 2 read builds on (P2-1). A key that changes
 * between two calls with the same arguments is a cache miss on every render; a family prefix that
 * does not match its members is an invalidation that silently reaches nothing.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi } from 'vitest'
import { QueryClient, QueryObserver, focusManager, hashKey, type QueryKey } from '@tanstack/react-query'
import {
  LIVE_ACTIVE_POLL_MS,
  LIVE_IDLE_POLL_MS,
  STALE_TIME,
  keepPreviousWithin,
  liveRefetchInterval,
  patchQueryData,
  pollFromLastAnswer,
  projectKeys,
  queryClass,
  staticKeys,
  userKeys,
} from './queryKeys'
import { conversationKeys } from '@/hooks/useConversations'

/** Which of `keys` an invalidation of `family` marks stale, through a real cache. */
function invalidatedBy(family: QueryKey, keys: QueryKey[]): QueryKey[] {
  const client = new QueryClient()
  for (const key of keys) client.setQueryData(key, 'x')
  void client.invalidateQueries({ queryKey: family })
  return keys.filter((key) => client.getQueryState(key)?.isInvalidated)
}

describe('stable keys', () => {
  test('the same arguments give equal tuples, and equal hashes', () => {
    const pairs: Array<[QueryKey, QueryKey]> = [
      [projectKeys.row('p1'), projectKeys.row('p1')],
      [projectKeys.scanStatus('p1', 'recon'), projectKeys.scanStatus('p1', 'recon')],
      [projectKeys.table('p1', 'jsrecon', { page: 2, q: 'a' }), projectKeys.table('p1', 'jsrecon', { q: 'a', page: 2 })],
      [projectKeys.conversations('p1', 'list'), projectKeys.conversations('p1', 'list')],
      [userKeys.settings('u1'), userKeys.settings('u1')],
      [staticKeys.hostIp(), staticKeys.hostIp()],
    ]
    for (const [a, b] of pairs) {
      expect(hashKey(a)).toBe(hashKey(b))
    }
    expect(projectKeys.row('p1')).toEqual(projectKeys.row('p1'))
  })

  test('another project or person is another key', () => {
    expect(hashKey(projectKeys.row('p1'))).not.toBe(hashKey(projectKeys.row('p2')))
    expect(hashKey(projectKeys.graph('p1'))).not.toBe(hashKey(projectKeys.graph('p2')))
    expect(hashKey(userKeys.models('u1'))).not.toBe(hashKey(userKeys.models('u2')))
    expect(hashKey(projectKeys.redzone('p1', 'cves'))).not.toBe(hashKey(projectKeys.redzone('p2', 'cves')))
  })

  test('the resources cached before this module keep their keys, so a moved caller shares the cache', () => {
    expect(projectKeys.row('p1')).toEqual(['project', 'p1'])
    expect(hashKey(projectKeys.list(undefined))).toBe(hashKey(['projects', undefined]))
    expect(projectKeys.list('u1')).toEqual(['projects', 'u1'])
    expect(projectKeys.graph('p1')).toEqual(['graph', 'p1'])
    expect(projectKeys.graph('p1', 'v7')).toEqual(['graph', 'p1', 'v7'])
    expect(projectKeys.scanVersions('p1')).toEqual(['scanVersions', 'p1'])
    expect(projectKeys.conversations('p1', 'list')).toEqual(conversationKeys.list('p1'))
    expect(projectKeys.conversations('p1', 'running')).toEqual(conversationKeys.running('p1'))
    expect(projectKeys.reports('p1')).toEqual(['reports', 'p1'])
    expect(projectKeys.remediations('p1')).toEqual(['remediations', 'p1'])
    expect(staticKeys.versionCheck()).toEqual(['version-check'])
    expect(staticKeys.systemStats()).toEqual(['system', 'stats'])
  })
})

describe('family prefixes', () => {
  test('a project family reaches its members and nothing of another project', () => {
    const keys = [
      projectKeys.scanStatus('p1'),
      projectKeys.scanStatus('p1', 'recon'),
      projectKeys.scanStatus('p1', 'gvm'),
      projectKeys.scanStatus('p2', 'recon'),
    ]
    expect(invalidatedBy(projectKeys.scanStatus('p1'), keys)).toEqual(keys.slice(0, 3))
  })

  test('the project\'s tables include the RedZone ones; the RedZone family is only those', () => {
    const keys = [
      projectKeys.redzone('p1', 'cves'),
      projectKeys.redzone('p1', 'secrets'),
      projectKeys.table('p1', 'jsrecon', { page: 1 }),
      projectKeys.table('p2', 'jsrecon', { page: 1 }),
      projectKeys.redzone('p2', 'cves'),
    ]
    expect(invalidatedBy(projectKeys.table('p1'), keys)).toEqual(keys.slice(0, 3))
    expect(invalidatedBy(projectKeys.redzone('p1'), keys)).toEqual(keys.slice(0, 2))
    expect(invalidatedBy(projectKeys.table('p1', 'jsrecon'), keys)).toEqual([keys[2]])
  })

  test('every view of a graph, and every part of the conversations, falls under its family', () => {
    const graphs = [projectKeys.graph('p1'), projectKeys.graph('p1', 'v1'), projectKeys.graph('p2')]
    expect(invalidatedBy(projectKeys.graph('p1'), graphs)).toEqual(graphs.slice(0, 2))
    const chats = [
      projectKeys.conversations('p1', 'list'),
      projectKeys.conversations('p1', 'running'),
      projectKeys.conversation('p1', 'c1'),
      projectKeys.chatModel('p1', 's1'),
      projectKeys.conversations('p2', 'list'),
      projectKeys.chatModel('p2', 's1'),
    ]
    expect(invalidatedBy(projectKeys.conversations('p1'), chats)).toEqual(chats.slice(0, 4))
  })

  test('the row is not the prefix of another resource: a row write refetches only the row', () => {
    const keys = [projectKeys.row('p1'), projectKeys.graph('p1'), projectKeys.table('p1'), projectKeys.access('p1')]
    expect(invalidatedBy(projectKeys.row('p1'), keys)).toEqual([projectKeys.row('p1')])
  })

  test('every list of projects falls under lists(); filters fall under their remediations and traffic families', () => {
    const lists = [projectKeys.list('u1'), projectKeys.list(null), projectKeys.row('p1')]
    expect(invalidatedBy(projectKeys.lists(), lists)).toEqual(lists.slice(0, 2))
    const rows = [
      projectKeys.remediations('p1', { status: 'open' }),
      projectKeys.traffic('p1', 'list', { host: 'example.com' }),
      projectKeys.traffic('p1', 'facets'),
      projectKeys.traffic('p2', 'list', { host: 'example.com' }),
    ]
    expect(invalidatedBy(projectKeys.remediations('p1'), rows)).toEqual([rows[0]])
    expect(invalidatedBy(projectKeys.traffic('p1'), rows)).toEqual(rows.slice(1, 3))
  })
})

describe('the freshness classes', () => {
  test('each class has the staleTime the plan names', () => {
    expect(STALE_TIME).toEqual({
      static: Infinity,
      slow: 5 * 60_000,
      project: 60_000,
      live: 0,
      heavy: 30_000,
      version: 60 * 60_000,
    })
    expect(queryClass.static.staleTime).toBe(Infinity)
    expect(queryClass.slow.staleTime).toBe(STALE_TIME.slow)
    expect(queryClass.project.staleTime).toBe(STALE_TIME.project)
    expect(queryClass.live.staleTime).toBe(0)
    expect(queryClass.version.staleTime).toBe(STALE_TIME.version)
    expect(queryClass.heavy(projectKeys.table('p1', 'jsrecon')).staleTime).toBe(STALE_TIME.heavy)
  })

  test('a Live read polls 5 s while work runs and 30 s otherwise, and never stops by itself', () => {
    const interval = liveRefetchInterval((s: { running: boolean }) => s.running)
    expect(interval({ state: { data: { running: true } } })).toBe(LIVE_ACTIVE_POLL_MS)
    expect(interval({ state: { data: { running: false } } })).toBe(LIVE_IDLE_POLL_MS)
    expect(interval({ state: { data: undefined } })).toBe(LIVE_IDLE_POLL_MS)
    expect([LIVE_ACTIVE_POLL_MS, LIVE_IDLE_POLL_MS]).toEqual([5_000, 30_000])
    // A read may name its own idle pace.
    expect(liveRefetchInterval((s: { running: boolean }) => s.running, 10_000)({ state: { data: { running: false } } })).toBe(10_000)
  })

  test('a poll counts its pace from the server\'s last answer, so a restart of its timer never pushes the read back', () => {
    const now = Date.now()
    const poll = pollFromLastAnswer<number>(5_000)
    expect(poll({ state: { data: 1, dataUpdatedAt: now - 2_000 } })).toBeGreaterThan(2_900)
    expect(poll({ state: { data: 1, dataUpdatedAt: now - 2_000 } })).toBeLessThanOrEqual(3_000)
    // A failed read is an answer too.
    expect(poll({ state: { data: 1, dataUpdatedAt: now - 20_000, errorUpdatedAt: now - 1_000 } })).toBeLessThanOrEqual(4_000)
    // Overdue: soon, never a busy loop; a read in flight waits for its answer's restart.
    expect(poll({ state: { data: 1, dataUpdatedAt: now - 60_000 } })).toBe(1_000)
    expect(poll({ state: { data: 1, dataUpdatedAt: now - 60_000, fetchStatus: 'fetching' } })).toBe(5_000)
    expect(poll({ state: { data: undefined } })).toBe(5_000)
  })

  test('a patch writes nothing when nothing changed, and keeps the last answer\'s time', () => {
    const client = new QueryClient()
    const key = ['rows']
    client.setQueryData(key, [1], { updatedAt: 1_000 })
    patchQueryData<number[]>(client, key, (rows) => rows)
    expect(client.getQueryState(key)?.dataUpdateCount).toBe(1)
    patchQueryData<number[]>(client, key, (rows) => [...(rows ?? []), 2])
    expect(client.getQueryData(key)).toEqual([1, 2])
    expect(client.getQueryState(key)?.dataUpdatedAt).toBe(1_000)
    // Nothing cached: nothing is made up.
    patchQueryData<number[]>(client, ['none'], (rows) => rows && [...rows, 3])
    expect(client.getQueryState(['none'])).toBeUndefined()
  })

  test('slow, project and heavy show the cached answer at once and read again on every mount and on a stale focus', async () => {
    const classes = {
      slow: queryClass.slow,
      project: queryClass.project,
      heavy: queryClass.heavy(projectKeys.table('p1', 'jsrecon')),
    }
    for (const [name, options] of Object.entries(classes)) {
      const client = new QueryClient()
      client.mount()
      let reads = 0
      const read = { queryKey: [name], queryFn: async () => ++reads, ...options }
      await client.fetchQuery(read)

      // A mount well inside the staleTime: the cached answer first, then a read in the background.
      const observer = new QueryObserver(client, read)
      expect(observer.getCurrentResult().data).toBe(1)
      const off = observer.subscribe(() => {})
      await vi.waitFor(() => expect(observer.getCurrentResult().data).toBe(2), { timeout: 1000 })

      // Back to the tab: nothing while fresh, a read once stale.
      focusManager.setFocused(false)
      focusManager.setFocused(true)
      await Promise.resolve()
      expect(reads).toBe(2)
      client.setQueryData([name], 2, { updatedAt: Date.now() - options.staleTime - 1 })
      focusManager.setFocused(false)
      focusManager.setFocused(true)
      await vi.waitFor(() => expect(reads).toBe(3), { timeout: 1000 })
      off()
      focusManager.setFocused(undefined)
      client.unmount()
    }
  })

  test('a read that overrides its class\'s staleTime with Infinity (an answer that cannot change) is not read on mount', async () => {
    const client = new QueryClient()
    client.mount()
    let reads = 0
    const read = { queryKey: ['diff', 'v1', 'v2'], queryFn: async () => ++reads, ...queryClass.heavy(['diff']), staleTime: Infinity }
    await client.fetchQuery(read)
    const off = new QueryObserver(client, read).subscribe(() => {})
    await new Promise((r) => setTimeout(r, 10))
    expect(reads).toBe(1)
    off()
    client.unmount()
  })

  test('static never asks again: neither a mount nor a focus reads it', async () => {
    const client = new QueryClient()
    client.mount()
    let reads = 0
    const read = { queryKey: staticKeys.gvmAvailable(), queryFn: async () => ++reads, ...queryClass.static }
    await client.fetchQuery(read)
    const off = new QueryObserver(client, read).subscribe(() => {})
    focusManager.setFocused(false)
    focusManager.setFocused(true)
    await new Promise((r) => setTimeout(r, 10))
    expect(reads).toBe(1)
    off()
    focusManager.setFocused(undefined)
    client.unmount()
  })

  test('a Heavy read keeps the previous rows inside its family only', () => {
    const keep = keepPreviousWithin(projectKeys.table('p1', 'jsrecon'))
    const rows = [{ id: 1 }]
    expect(keep(rows, { queryKey: projectKeys.table('p1', 'jsrecon', { page: 1 }) })).toBe(rows)
    // A project switch or another table shows no rows of the old one.
    expect(keep(rows, { queryKey: projectKeys.table('p2', 'jsrecon', { page: 1 }) })).toBeUndefined()
    expect(keep(rows, { queryKey: projectKeys.redzone('p1', 'cves') })).toBeUndefined()
    expect(keep(rows, undefined)).toBeUndefined()
    expect(queryClass.heavy(projectKeys.table('p1', 'jsrecon')).placeholderData(rows, {
      queryKey: projectKeys.table('p2', 'jsrecon'),
    })).toBeUndefined()
  })
})
