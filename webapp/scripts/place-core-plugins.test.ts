/**
 * scripts/place-core-plugins.mjs: what a webapp image build takes from an installed Core plugin,
 * on a small webapp of the test's own.
 *
 * @vitest-environment node
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { afterEach, beforeEach, describe, expect, test } from 'vitest'
import { overlap, place, treeSha256 } from './place-core-plugins.mjs'

const FIXTURES = join(process.cwd(), '..', 'tests', 'fixtures')
const ID = 'example-core-plugin'

let base: string, root: string, webapp: string, docs: string, plugin: string
beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'place-'))
  ;[root, webapp, docs] = ['core-plugins', 'webapp', 'docs'].map((n) => join(base, n))
  plugin = join(root, ID)
  cpSync(join(FIXTURES, 'core_plugin_example'), plugin, { recursive: true })
  for (const file of ['src/middleware.ts', 'src/lib/authz/permissionCatalog.json', 'src/lib/corePlugins/index.generated.ts', 'src/lib/corePlugins/server.generated.ts']) {
    put(join(webapp, file), readFileSync(join(process.cwd(), file), 'utf8'))
  }
  for (const route of ['projects/[id]', 'graph/[...path]', 'health']) put(join(webapp, 'src/app/api', route, 'route.ts'), 'export function GET() {}')
  put(join(webapp, 'src/app/(group)/api/grouped/route.ts'), 'export function GET() {}')
  record()
})
afterEach(() => rmSync(base, { recursive: true, force: true }))

function put(file: string, text: string) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

const sha256 = (text: string) => createHash('sha256').update(text).digest('hex')

/** Records every plugin folder there is, as the updater would. */
function record(edition: { sha256: string } | null = null) {
  const plugins = readdirSync(root).filter((n) => n !== 'installed.json' && n !== '.edition').map((id) => ({
    id, version: JSON.parse(readFileSync(join(root, id, 'core-plugin.json'), 'utf8')).version, archiveSha256: 'a'.repeat(64),
    signer: 'core', treeSha256: treeSha256(join(root, id)), source: null,
  }))
  writeFileSync(join(root, 'installed.json'), JSON.stringify({ recordVersion: 1, edition, plugins }))
}

const SETTINGS = 'webapp/src/lib/reconSettings/registry.json'

/** An edition of the webapp's settings and of a file of another service. */
function withEdition() {
  put(join(webapp, SETTINGS.slice('webapp/'.length)), 'public')
  const made: Record<string, string> = { [SETTINGS]: 'with the plugin', 'recon_settings/registry.json': 'with the plugin' }
  for (const [path, text] of Object.entries(made)) put(join(root, '.edition', path), text)
  const of = (text: (path: string) => string) => Object.fromEntries(Object.keys(made).map((p) => [p, sha256(text(p))]))
  const sealed = JSON.stringify({ editionVersion: 1, files: of((p) => made[p]), replaces: of(() => 'public') })
  put(join(root, '.edition/EDITION.json'), sealed)
  record({ sha256: sha256(sealed) })
}

function tree(folder: string): string[] {
  return existsSync(folder) ? (readdirSync(folder, { recursive: true, withFileTypes: true }).filter((e) => e.isFile())
    .map((e) => join(e.parentPath, e.name).slice(folder.length + 1)).sort()) : []
}

const run = () => place(root, webapp, docs)
const route = (path: string, text = GUARDED) => { put(join(plugin, 'webapp/app/api', path, 'route.ts'), text); record() }
const GUARDED = `import { requirePermission } from '@/lib/authz/guards'
export async function POST(request, { params }) { return requirePermission(request, 'recon:read', { projectId: 'x' }) }`

describe('what is placed', () => {
  test('nothing without a build record', () => {
    rmSync(join(root, 'installed.json'))
    const before = tree(webapp)
    expect(run()).toEqual([])
    expect(tree(webapp)).toEqual(before)
    expect(existsSync(docs)).toBe(true)
  })

  test('a plugin’s screens, routes and docs, and the files that import them', () => {
    expect(run()).toEqual([ID])
    expect(tree(join(webapp, 'src/core-plugins', ID))).toEqual(tree(join(plugin, 'webapp')))
    expect(tree(join(docs, ID))).toEqual(tree(join(plugin, 'docs')))
    expect(readFileSync(join(webapp, 'src/lib/corePlugins/index.generated.ts'), 'utf8')).toContain(`@/core-plugins/${ID}/index`)
    const placed = readFileSync(join(webapp, `src/app/(core-${ID})/api/${ID}/[projectId]/status/route.ts`), 'utf8')
    expect(placed).toContain(`import * as route from '@/core-plugins/${ID}/app/api/${ID}/[projectId]/status/route'`)
    expect(placed).toContain(`export const GET = pluginRoute('${ID}', 'read', route.GET)`)
  })

  test('the generated files the plugins add to, over the public ones', () => {
    withEdition()
    const before = tree(webapp)
    expect(run()).toEqual([ID])
    expect(readFileSync(join(webapp, 'src/lib/reconSettings/registry.json'), 'utf8')).toBe('with the plugin')
    // Only the webapp's: the other services read theirs where the installer put it.
    expect(tree(webapp).filter((f) => !before.includes(f) && !f.includes('core-'))).toEqual([])
  })

  test('nothing of a folder the record does not name', () => {
    put(join(root, 'stray/core-plugin.json'), '{}')
    run()
    expect(tree(webapp).some((f) => f.includes('stray'))).toBe(false)
  })

  test('the action the core asks the plugin’s access for', () => {
    route('a', GUARDED.replace('POST', 'DELETE'))
    route('b', `export const coreAction = 'clean_up'\n${GUARDED}`)
    route('c')
    run()
    const action = (path: string) => /pluginRoute\('[^']+', '([^']+)'/.exec(readFileSync(join(webapp, `src/app/(core-${ID})/api/${path}/route.ts`), 'utf8'))?.[1]
    expect([action('a'), action('b'), action('c')]).toEqual(['delete', 'clean_up', 'change'])
  })
})

describe('what fails the build, with nothing placed', () => {
  function refused(why: RegExp) {
    const before = tree(webapp)
    expect(run).toThrow(why)
    expect(tree(webapp)).toEqual(before)
  }

  test('files that are not the ones installed', () => {
    put(join(plugin, 'webapp/planted.ts'), '')
    refused(/example-core-plugin: its files are not the ones that were installed/)
    symlinkSync('/etc/hostname', join(plugin, 'docs/link.md'))
    refused(/is a link or a special file/)
  })

  test.each([
    ['core-plugins/.edition/EDITION.json', /the edition is not the one the build record names/],
    [`core-plugins/.edition/${SETTINGS}`, /registry\.json of the edition is not the one that was built/],
    [SETTINGS, /registry\.json has changed since .* build with \.\/redamon\.sh install/],
  ])('an edition that is not of these files: %s', (path, why) => {
    withEdition()
    put(join(base, path), 'something else')
    refused(why)
  })

  test.each([
    ['projects/[id]', /meets \/api\/projects\/\[id\]/], ['projects/all', /meets/], ['projects/[other]', /meets/],
    ['graph/anything/at/all', /meets/], ['[...everything]', /RedAmon's own|meets/], ['[any]', /RedAmon's own|meets/], ['grouped', /meets/],
    ['health', /RedAmon's own/], ['health/more', /RedAmon's own/], ['internal/x', /RedAmon's own/], ['auth/login', /RedAmon's own/],
    ['plugin-gateway/v1/x', /RedAmon's own/], ['plugin-gateway/v2', /RedAmon's own/], ['mcp-server', /RedAmon's own/], ['invite/x', /RedAmon's own/],
  ])('a route at /api/%s', (path, why) => {
    route(path)
    refused(why)
  })

  test('two plugins that take one address', () => {
    cpSync(plugin, join(root, 'other'), { recursive: true })
    const file = join(root, 'other/core-plugin.json')
    writeFileSync(file, readFileSync(file, 'utf8').replace(ID, 'other'))
    record()
    refused(/other: .*meets/)
  })

  test.each(['login/page.tsx', 'login/route.ts', 'page.tsx', 'api/x/page.tsx', 'api/x/layout.tsx', 'api/route.ts', 'middleware.ts', 'api/(group)/x/route.ts', 'api/x/route.js'])(
    'app/%s, which is no API route', (path) => {
      put(join(plugin, 'webapp/app', path), GUARDED)
      record()
      refused(/is no API route/)
    })

  test.each(['middleware.ts', 'instrumentation.ts', 'next.config.js', 'next.config.mjs', 'proxy.ts', 'package.json'])('a %s', (name) => {
    put(join(plugin, 'webapp', name), '')
    record()
    refused(/belongs to RedAmon's webapp/)
  })

  test('a route that asks nobody who they are', () => {
    route('open', `// requirePermission(request, 'recon:read')\nexport async function GET() {}`)
    refused(/\/api\/open does not check who may use it/)
  })

  test('a route with no method, and one whose action is not a plain name', () => {
    route('none', `import { requirePermission } from 'x'\nrequirePermission(1, 'recon:read')`)
    refused(/answers no method/)
    route('none', `export const coreAction = pick()\n${GUARDED}`)
    refused(/coreAction must be a plain name/)
  })
})

test('the tree hash is the updater’s', () => {
  const hashes = JSON.parse(readFileSync(join(FIXTURES, 'core_build_record/tree_hashes.json'), 'utf8'))
  for (const [name, sha256] of Object.entries(hashes)) expect(treeSha256(join(FIXTURES, 'core_build_record/trees', name))).toBe(sha256)
})

test.each([
  ['/a/b', '/a/b', true], ['/a/b', '/a/c', false], ['/a/[x]', '/a/c', true], ['/a/[x]', '/a', false], ['/a/[x]', '/a/b/c', false],
  ['/a/[...x]', '/a/b/c', true], ['/a/[...x]', '/a', false], ['/a/[x]/c', '/a/b/[y]', true], ['/a/[x]/c', '/a/b/d', false],
])('overlap(%s, %s) is %s', (a, b, both) => {
  expect([overlap(a, b), overlap(b, a)]).toEqual([both, both])
})

test('the real webapp has a place for the example plugin', () => {
  // A copy of its routes, not the checkout: a build that wrote there would be the bug.
  cpSync(join(process.cwd(), 'src/app'), join(webapp, 'src/app'), { recursive: true, filter: (f) => !/\.(tsx|css)$/.test(f) })
  expect(run()).toEqual([ID])
})

test('the command says why it failed', () => {
  const said = spawnSync('node', [join(process.cwd(), 'scripts/place-core-plugins.mjs'), '--plugins', root, '--webapp', webapp, '--docs', docs], { encoding: 'utf8' })
  expect([said.status, said.stdout.trim()]).toEqual([0, `core-plugins: ${ID}`])
  put(join(plugin, 'x'), '')
  const failed = spawnSync('node', [join(process.cwd(), 'scripts/place-core-plugins.mjs'), '--plugins', root, '--webapp', webapp, '--docs', docs], { encoding: 'utf8' })
  expect([failed.status, failed.stderr]).toEqual([1, `place-core-plugins: ${ID}: its files are not the ones that were installed\n`])
})
