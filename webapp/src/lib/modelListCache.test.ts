/**
 * The model-list cache is one per process (final review, item 2). Next.js loads a module once per
 * server bundle: with module-level Maps, `forgetModelLists` in the provider routes dropped the
 * entries of their own copy, never POST /api/models' one. Each copy below is what another route
 * bundle loads.
 *
 * Run: npx vitest run --no-file-parallelism src/lib/modelListCache.test.ts
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'

type CacheModule = typeof import('./modelListCache')

async function freshCopy(): Promise<CacheModule> {
  vi.resetModules()
  return import('./modelListCache')
}

let models: CacheModule
let providers: CacheModule

beforeEach(async () => {
  models = await freshCopy()
  providers = await freshCopy()
  models.resetModelListCache()
})

describe('one model-list cache per process', () => {
  test('the two copies are different module instances', () => {
    expect(providers.forgetModelLists).not.toBe(models.forgetModelLists)
  })

  test('a list kept by one copy is served by another', async () => {
    await models.cachedModelList('user-a', 'own:account', 'prov-a@1', async () => ['model-1'])
    const load = vi.fn(async () => ['model-2'])
    expect(await providers.cachedModelList('user-a', 'own:account', 'prov-a@1', load)).toEqual(['model-1'])
    expect(load).not.toHaveBeenCalled()
  })

  test("a forget from the provider routes' copy drops the list the models route keeps", async () => {
    await models.cachedModelList('user-a', 'own:account', 'prov-a@1', async () => ['model-1'])
    await models.cachedModelList('user-b', 'own:account', 'prov-b@1', async () => ['model-b'])

    providers.forgetModelLists('user-a')

    const load = vi.fn(async () => ['model-2'])
    expect(await models.cachedModelList('user-a', 'own:account', 'prov-a@1', load)).toEqual(['model-2'])
    expect(load).toHaveBeenCalledTimes(1)
    // Another person's list is not touched.
    const other = vi.fn(async () => ['other'])
    expect(await models.cachedModelList('user-b', 'own:account', 'prov-b@1', other)).toEqual(['model-b'])
    expect(other).not.toHaveBeenCalled()
  })

  test('a listing in flight when another copy forgets is answered but never kept', async () => {
    let finish!: (value: string[]) => void
    const listing = models.cachedModelList('user-a', 'own:account', 'prov-a@1', () => new Promise<string[]>((r) => { finish = r }))
    providers.forgetModelLists('user-a')
    finish(['before-the-change'])
    expect(await listing).toEqual(['before-the-change'])

    const load = vi.fn(async () => ['after-the-change'])
    expect(await models.cachedModelList('user-a', 'own:account', 'prov-a@1', load)).toEqual(['after-the-change'])
    expect(load).toHaveBeenCalledTimes(1)
  })
})
