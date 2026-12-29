/**
 * The route Python asks about a Core plugin's feature: who may ask, and what it answers.
 *
 * @vitest-environment node
 */
import { NextRequest } from 'next/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const featureAvailable = vi.hoisted(() => vi.fn())
vi.mock('@/lib/corePlugins/featureCheck', async (original) => ({
  ...(await original<typeof import('@/lib/corePlugins/featureCheck')>()), featureAvailable,
}))

import { GET } from './route'

const KEY = 'internal-key-for-test'
vi.stubEnv('INTERNAL_API_KEY', KEY)
vi.stubEnv('SCANNER_API_KEY', 'scanner-key-for-test')

const ask = (query: string, headers: Record<string, string> = { 'x-internal-key': KEY }) =>
  GET(new NextRequest(`http://localhost:3000/api/internal/core-hooks/features${query}`, { headers }))

beforeEach(() => {
  featureAvailable.mockReset().mockResolvedValue(true)
})

describe('GET /api/internal/core-hooks/features', () => {
  it.each([true, false])('answers the feature and whether it is available (%s)', async (available) => {
    featureAvailable.mockResolvedValue(available)
    const response = await ask('?feature=example_feature')
    expect(response.status).toBe(200)
    expect(await response.json()).toEqual({ feature: 'example_feature', available })
    expect(featureAvailable).toHaveBeenCalledExactlyOnceWith('example_feature')
  })

  it.each([
    ['no key', {}],
    ['another key', { 'x-internal-key': 'wrong' }],
    ["a scan container's key", { 'x-internal-key': 'scanner-key-for-test' }],
    ["a scan container's key in its own header", { 'x-scanner-key': 'scanner-key-for-test' }],
  ])('refuses %s', async (_name, headers) => {
    expect((await ask('?feature=example_feature', headers as Record<string, string>)).status).toBe(401)
    expect(featureAvailable).not.toHaveBeenCalled()
  })

  it.each(['', '?feature=', '?feature=Example', '?feature=../x', `?feature=${'a'.repeat(41)}`])('refuses %j', async (query) => {
    expect((await ask(query)).status).toBe(400)
    expect(featureAvailable).not.toHaveBeenCalled()
  })
})
