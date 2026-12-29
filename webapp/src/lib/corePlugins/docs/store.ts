import { constants } from 'node:fs'
import fs from 'node:fs/promises'
import path from 'node:path'
import type { InstalledPlugin } from '../entries'
import { CORE_PLUGINS } from '../index.generated'
import caps from './caps.json'
import { PAGE_NAME_RE, parsePage, type DocsHeading } from './parse'

/**
 * The docs of the installed Core plugins, as the image build placed them
 * (scripts/place-core-plugins.mjs). A plugin's folder is listed once, and a page or an image that a
 * request names is looked up in that list: no path is ever made from a request. Server only.
 *
 * A folder over a cap is not served at all. The docs lint refuses such a plugin before it is packed.
 */
export interface DocsPageEntry {
  name: string
  title: string
  headings: DocsHeading[]
}

export interface DocsListing {
  plugin: InstalledPlugin
  /** The page the docs open on. */
  home: string
  pages: readonly DocsPageEntry[]
  /** `_Sidebar.md`: the plugin's own order of its pages. */
  sidebar: string | null
}

export interface DocsPage extends DocsPageEntry {
  markdown: string
}

export interface DocsImage {
  type: 'image/png' | 'image/jpeg' | 'image/webp'
  bytes: Buffer
}

interface Folder extends DocsListing {
  images: ReadonlySet<string>
}

export interface DocsStore {
  listing: (pluginId: string) => Promise<DocsListing | null>
  page: (pluginId: string, name: string) => Promise<DocsPage | null>
  image: (pluginId: string, file: string) => Promise<DocsImage | null>
}

// The docs lint's rules (tooling/core_plugins/docs_lint.py).
const IMAGE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]*\.(png|jpe?g|webp)$/
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
const JPEG = Buffer.from([0xff, 0xd8, 0xff])

function imageType(file: string, bytes: Buffer): DocsImage['type'] | null {
  const starts = (with_: Buffer) => bytes.subarray(0, with_.length).equals(with_)
  if (file.endsWith('.png')) return starts(PNG) ? 'image/png' : null
  if (file.endsWith('.webp')) {
    return bytes.toString('latin1', 0, 4) === 'RIFF' && bytes.toString('latin1', 8, 12) === 'WEBP' ? 'image/webp' : null
  }
  return starts(JPEG) ? 'image/jpeg' : null
}

/** A regular file of at most `cap` bytes, or null. Never through a link. */
async function readRegular(file: string, cap: number): Promise<Buffer | null> {
  let handle
  try {
    handle = await fs.open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  } catch {
    return null
  }
  try {
    const info = await handle.stat()
    return info.isFile() && info.size <= cap ? await handle.readFile() : null
  } finally {
    await handle.close()
  }
}

async function filesOf(folder: string): Promise<{ name: string; size: number }[]> {
  const own = await fs.lstat(folder).catch(() => null)
  if (!own?.isDirectory()) return []
  const files = await Promise.all((await fs.readdir(folder)).map(async (name) => ({ name, info: await fs.lstat(path.join(folder, name)) })))
  return files.filter((f) => f.info.isFile()).map((f) => ({ name: f.name, size: f.info.size })).sort((a, b) => (a.name < b.name ? -1 : 1))
}

const text = (bytes: Buffer) => bytes.toString('utf8')

export function createDocsStore(root: string, plugins: readonly InstalledPlugin[]): DocsStore {
  const listed = new Map<string, Promise<Folder | null>>()

  async function read(plugin: InstalledPlugin): Promise<Folder | null> {
    if (!plugin.docs) return null
    const folder = path.join(root, plugin.id)
    const own = await filesOf(folder)
    const pages = own.filter((f) => f.name.endsWith('.md') && PAGE_NAME_RE.test(f.name.slice(0, -3)))
    const images = (await filesOf(path.join(folder, 'images'))).filter((f) => IMAGE_NAME.test(f.name))
    const sidebar = own.find((f) => f.name === '_Sidebar.md')
    const texts = sidebar ? [...pages, sidebar] : pages
    const sum = (files: { size: number }[]) => files.reduce((n, f) => n + f.size, 0)
    const over = pages.length > caps.pages || images.length > caps.images || texts.some((f) => f.size > caps.pageBytes)
      || images.some((f) => f.size > caps.imageBytes) || sum(texts) > caps.textBytes || sum(own) + sum(images) > caps.totalBytes
    if (over) {
      console.error(`[core-plugins] the docs of ${plugin.id} are over the limits in docs/caps.json: none of them is shown`)
      return null
    }
    const entries: DocsPageEntry[] = []
    for (const { name } of pages) {
      const raw = await readRegular(path.join(folder, name), caps.pageBytes)
      if (!raw) continue
      const { title, headings } = parsePage(name.slice(0, -3), text(raw))
      entries.push({ name: name.slice(0, -3), title, headings })
    }
    if (entries.length === 0) return null
    const menu = sidebar && (await readRegular(path.join(folder, sidebar.name), caps.pageBytes))
    const home = entries.find((p) => p.name === plugin.docs?.home) ?? entries[0]
    return { plugin, home: home.name, pages: entries, sidebar: menu ? text(menu) : null, images: new Set(images.map((f) => f.name)) }
  }

  function folderOf(pluginId: string): Promise<Folder | null> {
    const plugin = plugins.find((p) => p.id === pluginId)
    if (!plugin) return Promise.resolve(null)
    const known = listed.get(plugin.id)
    if (known) return known
    const folder = read(plugin)
    listed.set(plugin.id, folder)
    // A disk that failed once is asked again; what the folder holds cannot change in a running image.
    folder.catch(() => listed.delete(plugin.id))
    return folder
  }

  return {
    listing: async (pluginId) => {
      const folder = await folderOf(pluginId)
      if (!folder) return null
      const { plugin, home, pages, sidebar } = folder
      return { plugin, home, pages, sidebar }
    },
    page: async (pluginId, name) => {
      const folder = await folderOf(pluginId)
      const entry = folder?.pages.find((p) => p.name === name)
      if (!folder || !entry) return null
      const raw = await readRegular(path.join(root, folder.plugin.id, `${entry.name}.md`), caps.pageBytes)
      return raw && { name: entry.name, ...parsePage(entry.name, text(raw)) }
    },
    image: async (pluginId, file) => {
      const folder = await folderOf(pluginId)
      const name = folder && [...folder.images].find((i) => i === file)
      if (!name) return null
      const bytes = await readRegular(path.join(root, folder.plugin.id, 'images', name), caps.imageBytes)
      const type = bytes && imageType(name, bytes)
      return type ? { type, bytes } : null
    },
  }
}

export const docsStore = createDocsStore(path.join(process.cwd(), 'core-plugin-docs'), CORE_PLUGINS)
