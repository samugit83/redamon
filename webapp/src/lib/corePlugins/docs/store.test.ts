/** @vitest-environment node */
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import fs from 'node:fs/promises'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import caps from './caps.json'
import { createDocsStore, type DocsStore } from './store'

const PLUGIN = { id: 'example-core-plugin', version: '1.2.0', displayName: 'Example', docs: { home: 'Second-Page' } }
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from('rest')])
let root: string
let folder: string
let store: DocsStore

const write = (name: string, content: string | Buffer) => writeFileSync(path.join(folder, name), content)
const again = () => (store = createDocsStore(root, [PLUGIN]))

beforeEach(() => {
  root = mkdtempSync(path.join(tmpdir(), 'docs-store-'))
  folder = path.join(root, PLUGIN.id)
  mkdirSync(path.join(folder, 'images'), { recursive: true })
  write('Home.md', '# Example\n\n## Start\n')
  write('Second-Page.md', 'no heading')
  write('_Sidebar.md', '- [Example](Home)\n')
  write('_Footer.md', 'never shown')
  write('images/a.png', PNG)
  again()
})
afterEach(() => {
  rmSync(root, { recursive: true, force: true })
  vi.restoreAllMocks()
})

describe('the listing', () => {
  it('names the pages with their titles and headings, and the sidebar', async () => {
    expect(await store.listing(PLUGIN.id)).toEqual({
      plugin: PLUGIN,
      home: 'Second-Page',
      pages: [
        { name: 'Home', title: 'Example', headings: [{ level: 1, text: 'Example', anchor: 'example', line: 1 }, { level: 2, text: 'Start', anchor: 'start', line: 3 }] },
        { name: 'Second-Page', title: 'Second Page', headings: [] },
      ],
      sidebar: '- [Example](Home)\n',
    })
  })

  it('is made once: a page that appears later is not served', async () => {
    const [one, two] = await Promise.all([store.listing(PLUGIN.id), store.listing(PLUGIN.id)])
    expect(two?.pages).toBe(one?.pages)
    write('Later.md', '# Later')
    expect(await store.page(PLUGIN.id, 'Later')).toBeNull()
  })

  it('is asked again after the disk failed', async () => {
    vi.spyOn(fs, 'readdir').mockRejectedValueOnce(new Error('EIO'))
    await expect(store.listing(PLUGIN.id)).rejects.toThrow('EIO')
    expect((await store.listing(PLUGIN.id))?.pages).toHaveLength(2)
  })

  it('there is none for a plugin that is not installed, one without docs, or a folder that is a link', async () => {
    writeFileSync(path.join(root, 'other.md'), '# Not yours')
    expect(await store.listing('other-plugin')).toBeNull()
    expect(await createDocsStore(root, [{ ...PLUGIN, docs: undefined }]).listing(PLUGIN.id)).toBeNull()
    rmSync(folder, { recursive: true })
    expect(await createDocsStore(root, [PLUGIN]).listing(PLUGIN.id)).toBeNull()
    symlinkSync(root, folder)
    expect(await createDocsStore(root, [PLUGIN]).listing(PLUGIN.id)).toBeNull()
  })

  it.each([
    ['a page', () => write('Big.md', 'x'.repeat(caps.pageBytes + 1))],
    ['an image', () => write('images/big.png', Buffer.concat([PNG, Buffer.alloc(caps.imageBytes)]))],
    ['the number of pages', () => { for (let i = 0; i <= caps.pages; i++) write(`P${i}.md`, 'x') }],
  ])('over the limit for %s nothing is served, and the log says so', async (_what, grow) => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => {})
    grow()
    again()
    expect(await store.listing(PLUGIN.id)).toBeNull()
    expect(await store.page(PLUGIN.id, 'Home')).toBeNull()
    expect(await store.image(PLUGIN.id, 'a.png')).toBeNull()
    expect(log).toHaveBeenCalledTimes(1)
  })
})

describe('a name in a request is looked up, never opened', () => {
  it.each(['..', '../Home', '../../etc/passwd', 'Home.md', 'home', 'Home/', './Home', '_Sidebar', '_Footer', 'images/a.png', '', 'Home\0'])('page %j', async (name) => {
    const opened = vi.spyOn(fs, 'open')
    await store.listing(PLUGIN.id)
    expect(opened).toHaveBeenCalled()
    opened.mockClear()
    expect(await store.page(PLUGIN.id, name)).toBeNull()
    expect(opened).not.toHaveBeenCalled()
  })

  it.each(['../Home.md', 'b.png', 'A.png', 'a.PNG', 'a.png/', '..%2fHome.md', ''])('image %j', async (file) => {
    expect(await store.image(PLUGIN.id, file)).toBeNull()
  })

  it.each(['../', 'Example-core-plugin', '__proto__', ''])('plugin %j', async (id) => {
    expect(await store.page(id, 'Home')).toBeNull()
  })
})

describe('what is served', () => {
  it('a page with its text and headings', async () => {
    expect(await store.page(PLUGIN.id, 'Home')).toMatchObject({ name: 'Home', title: 'Example', markdown: '# Example\n\n## Start\n' })
  })

  it('no page and no image that is a link, also one that became a link after the listing', async () => {
    const secret = path.join(root, 'secret')
    writeFileSync(secret, '# secret')
    symlinkSync(secret, path.join(folder, 'Linked.md'))
    symlinkSync(path.join(folder, 'images/a.png'), path.join(folder, 'images/linked.png'))
    again()
    expect((await store.listing(PLUGIN.id))?.pages.map((p) => p.name)).toEqual(['Home', 'Second-Page'])
    expect(await store.image(PLUGIN.id, 'linked.png')).toBeNull()
    rmSync(path.join(folder, 'Home.md'))
    symlinkSync(secret, path.join(folder, 'Home.md'))
    expect(await store.page(PLUGIN.id, 'Home')).toBeNull()
  })

  it('an image only when its bytes are of the kind that its name says', async () => {
    expect(await store.image(PLUGIN.id, 'a.png')).toEqual({ type: 'image/png', bytes: PNG })
    write('images/html.png', '<script>alert(1)</script>')
    write('images/png.jpg', PNG)
    write('images/ok.jpeg', Buffer.from([0xff, 0xd8, 0xff, 0xe0]))
    write('images/ok.webp', Buffer.from('RIFF\x04\0\0\0WEBPVP8 ', 'latin1'))
    write('images/no.webp', Buffer.from('RIFF\x04\0\0\0WAVE', 'latin1'))
    write('images/a.svg', '<svg/>')
    again()
    const types = await Promise.all(['html.png', 'png.jpg', 'ok.jpeg', 'ok.webp', 'no.webp', 'a.svg'].map(async (f) => (await store.image(PLUGIN.id, f))?.type))
    expect(types).toEqual([undefined, undefined, 'image/jpeg', 'image/webp', undefined, undefined])
  })
})
