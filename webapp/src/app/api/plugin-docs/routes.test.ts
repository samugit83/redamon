/**
 * The docs routes with the real session check and the real store, over a folder made for the test.
 *
 * @vitest-environment node
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

const h = vi.hoisted(() => {
  process.env.AUTH_SECRET = 'a'.repeat(64)
  return { token: undefined as string | undefined, root: '' }
})
vi.mock('next/headers', () => ({
  cookies: async () => ({ get: (n: string) => (n === 'redamon-auth' && h.token ? { value: h.token } : undefined), delete: () => {} }),
  headers: async () => new Headers(),
}))
vi.mock('@/lib/prisma', () => ({
  default: { user: { findUnique: async () => ({ id: 'member', role: 'standard', status: 'active', sessionVersion: 0, mustChangePassword: false }) } },
}))
vi.mock('@/lib/corePlugins/index.generated', () => ({
  CORE_PLUGINS: [{ id: 'example-core-plugin', version: '1.0.0', displayName: 'Example', docs: { home: 'Home' } }], CORE_PLUGIN_ENTRIES: [],
}))
vi.mock('@/lib/corePlugins/docs/store', async (original) => {
  const real = await original<typeof import('@/lib/corePlugins/docs/store')>()
  const { mkdtempSync: make } = await import('node:fs')
  h.root = make(path.join(tmpdir(), 'docs-routes-'))
  return { ...real, docsStore: real.createDocsStore(h.root, [{ id: 'example-core-plugin', version: '1.0.0', displayName: 'Example', docs: { home: 'Home' } }]) }
})

import { createToken } from '@/lib/auth'
import { GET as listing } from './[pluginId]/route'
import { GET as page } from './[pluginId]/pages/[page]/route'
import { GET as image } from './[pluginId]/images/[file]/route'

const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from('rest')])
const ID = 'example-core-plugin'
const ask = (headers: Record<string, string> = {}) => new NextRequest('http://localhost/api/plugin-docs/x', { headers })
const get = {
  listing: (pluginId = ID, headers = {}) => listing(ask(headers), { params: Promise.resolve({ pluginId }) }),
  page: (name: string, pluginId = ID) => page(ask(), { params: Promise.resolve({ pluginId, page: name }) }),
  image: (file: string, pluginId = ID) => image(ask(), { params: Promise.resolve({ pluginId, file }) }),
}

beforeAll(() => {
  mkdirSync(path.join(h.root, ID, 'images'), { recursive: true })
  writeFileSync(path.join(h.root, ID, 'Home.md'), '# Example\n')
  writeFileSync(path.join(h.root, ID, 'images/a.png'), PNG)
  writeFileSync(path.join(h.root, ID, 'images/bad.png'), '<svg onload=alert(1)>')
  mkdirSync(path.join(h.root, 'a-sandboxed-plugin'))
  writeFileSync(path.join(h.root, 'a-sandboxed-plugin', 'Home.md'), '# Not a Core plugin\n')
})
afterAll(() => rmSync(h.root, { recursive: true, force: true }))
beforeEach(async () => {
  h.token = await createToken('member', 'standard')
})

describe('who may read', () => {
  it('nobody who is not signed in, whatever token the request brings', async () => {
    h.token = undefined
    const answers = await Promise.all([get.listing(), get.listing(ID, { authorization: 'Bearer rdmn_mcp_token' }), get.page('Home'), get.image('a.png')])
    expect(answers.map((r) => r.status)).toEqual([401, 401, 401, 401])
  })

  it('everyone who is', async () => {
    expect((await get.listing()).status).toBe(200)
    expect(await (await get.page('Home')).json()).toMatchObject({ name: 'Home', markdown: '# Example\n' })
    expect(Buffer.from(await (await get.image('a.png')).arrayBuffer())).toEqual(PNG)
  })
})

it('one answer for everything that is not there', async () => {
  const answers = await Promise.all([
    get.listing('a-sandboxed-plugin'), get.listing('not-installed'), get.listing('../example-core-plugin'),
    get.page('..'), get.page('..%2f..%2fetc%2fpasswd'), get.page('Home.md'), get.page('home'), get.page('Home', 'a-sandboxed-plugin'),
    get.image('none.png'), get.image('bad.png'), get.image('../Home.md'), get.image('a.png', 'a-sandboxed-plugin'),
  ])
  for (const r of answers) {
    expect(r.status).toBe(404)
    expect(r.headers.get('cache-control')).toBe('private, no-store')
    expect(await r.json()).toEqual({ error: 'Not found' })
  }
})

it('nothing is kept by a shared cache, and an image is only a picture', async () => {
  for (const r of [await get.listing(), await get.page('Home')]) expect(r.headers.get('cache-control')).toBe('private, no-store')
  expect(Object.fromEntries((await get.image('a.png')).headers)).toEqual({
    'content-type': 'image/png', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'",
    'cache-control': 'private, max-age=300', vary: 'Cookie',
  })
})
