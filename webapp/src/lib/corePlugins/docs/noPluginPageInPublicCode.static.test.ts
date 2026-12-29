/**
 * RedAmon's own code never links to a page of a plugin's docs by its address: such a link would name a
 * plugin nobody else has, and would be dead wherever it is not installed. The links come from the plugin
 * itself, through the one function that builds them.
 *
 * @vitest-environment node
 */
import { readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'
import { expect, it } from 'vitest'

const SRC = join(__dirname, '../../..')
/** What builds the addresses, and what knows their shape: neither names a plugin. */
const KNOWN = ['lib/corePlugins/docs/href.ts', 'lib/navigator/events.ts']
// The page's address in a string, a template or a regular expression; not the API's, and not in a comment.
const ADDRESS = /(?<!\/api|\* |at )\\?\/plugin-docs\\?\//

const files = readdirSync(SRC, { recursive: true, withFileTypes: true })
  .filter((e) => e.isFile() && /\.(tsx?|json|css)$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) && !e.parentPath.includes('__testing__'))
  .map((e) => join(e.parentPath, e.name))

it('sees the code it is about', () => {
  expect(files.length).toBeGreaterThan(1500)
})

it('would see one', () => {
  expect(ADDRESS.test("href: '/plugin-docs/example/Home'")).toBe(true)
  expect(ADDRESS.test("fetch('/api/plugin-docs/example')")).toBe(false)
})

it('an address under /plugin-docs/ is written in the modules named here only', () => {
  const found = files.filter((f) => ADDRESS.test(readFileSync(f, 'utf8'))).map((f) => relative(SRC, f)).sort()
  expect(found).toEqual(KNOWN)
})
