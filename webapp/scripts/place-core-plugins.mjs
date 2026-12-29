/**
 * Put the installed Core plugins into the webapp, inside its image build and nowhere else.
 *
 *   node scripts/place-core-plugins.mjs --plugins <core-plugins folder> [--webapp <dir>] [--docs <dir>]
 *
 * For each plugin the build record names, after checking its files against it:
 *   its webapp part     src/core-plugins/<id>/
 *   its API routes      src/app/(core-<id>)/api/, from <webapp part>/app/api/
 *   its docs            <docs>/<id>/
 * and the two generated files that import them, and the generated files the plugins add to, over the
 * public ones: the webapp's part of the edition (core_hooks/_runtime/edition.py). With no record it
 * places nothing.
 *
 * A placed route is a file written here around the plugin's own, so that the core asks for the
 * plugin's access before the plugin's code runs. The action it asks for is `read` for GET and
 * HEAD, `delete` for DELETE, and for the others what the route's file says:
 *
 *   export const coreAction = 'clean_up'      // one of the manifest's `alwaysAvailable`
 *
 * or else `change`, which an ended access refuses.
 */
import { createHash } from 'node:crypto'
import { cpSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript'
import { generate } from './gen-core-plugin-index.mjs'
import { calledGuards, classify, exportedMethods, readMiddlewarePaths, readPermissions } from './gen-route-manifest.mjs'

const RECORD = 'installed.json'
const EDITION = '.edition'
// The rule of core_hooks/_runtime/record.py: the hash is over the names too.
const FILE_NAME = /^[!-[\]-~]+$/
// Next and Node read these by name, from places a plugin's part is not in: they would do nothing.
const NOT_A_PLUGINS = /^(middleware|proxy|instrumentation|instrumentation-client|next\.config|package|tsconfig)\./
// Reached without a session, or with one of RedAmon's own keys.
const RESERVED = ['/api/auth', '/api/health', '/api/internal', '/api/invite', '/api/mcp-server', '/api/plugin-gateway', '/api/plugin-runner']
const SEGMENT = /^(?:[a-z0-9][a-z0-9_-]*|\[[A-Za-z][A-Za-z0-9]*\]|\[\.\.\.[A-Za-z][A-Za-z0-9]*\])$/

/** Every regular file under `folder`, by its path in it. Throws on anything else. */
function files(folder, prefix = '') {
  const out = []
  for (const name of readdirSync(folder)) {
    const path = prefix + name
    if (!FILE_NAME.test(name)) throw new Error('a file name holds a character that is not allowed')
    const info = lstatSync(join(folder, name))
    if (info.isDirectory()) out.push(...files(join(folder, name), `${path}/`))
    else if (info.isFile()) out.push(path)
    else throw new Error(`${path} is a link or a special file`)
  }
  return out
}

/** The twin of tree_sha256 in core_hooks/_runtime/record.py; both run tests/fixtures/core_build_record/. */
export function treeSha256(folder) {
  if (!lstatSync(folder).isDirectory()) throw new Error('is not a real folder')
  const whole = createHash('sha256')
  for (const path of files(folder).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))) {
    whole.update(`${path}\t${createHash('sha256').update(readFileSync(join(folder, path))).digest('hex')}\n`)
  }
  return whole.digest('hex')
}

/** Whether some address is served by both routes. The more exact one would then take it from the other. */
export function overlap(a, b) {
  const left = a.split('/'), right = b.split('/')
  for (let i = 0; ; i++) {
    const x = left[i], y = right[i]
    if (x === undefined || y === undefined) return x === y
    if (x.startsWith('[...') || y.startsWith('[...')) return true
    if (x !== y && !x.startsWith('[') && !y.startsWith('[')) return false
  }
}

function coreRoutes(webapp) {
  return files(join(webapp, 'src', 'app'))
    .filter((f) => /(^|\/)route\.(ts|tsx|js)$/.test(f))
    .map((f) => '/' + dirname(f).split('/').filter((s) => !/^\(.*\)$/.test(s)).join('/').replaceAll('[[...', '[...').replaceAll(']]', ']'))
}

/** `export const coreAction = '<name>'` of a route's file, read without running it. */
function declaredAction(source) {
  for (const statement of ts.createSourceFile('route.ts', source, ts.ScriptTarget.Latest, true).statements) {
    if (!ts.isVariableStatement(statement)) continue
    for (const { name, initializer } of statement.declarationList.declarations) {
      if (name.getText() !== 'coreAction') continue
      if (!initializer || !ts.isStringLiteral(initializer) || !/^[a-z][a-z0-9_]*$/.test(initializer.text)) {
        throw new Error('coreAction must be a plain name')
      }
      return initializer.text
    }
  }
  return 'change'
}

function placedRoute(id, module, methods, action) {
  const actionOf = { GET: 'read', HEAD: 'read', OPTIONS: 'read', DELETE: 'delete' }
  return `/** Placed by scripts/place-core-plugins.mjs around the plugin's own file. */
import * as route from '@/core-plugins/${id}/${module}'
import { pluginRoute } from '@/lib/corePlugins/pluginRoute'

export const dynamic = 'force-dynamic'
${methods.map((m) => `export const ${m} = pluginRoute('${id}', '${actionOf[m] ?? action}', route.${m})\n`).join('')}`
}

/** The plugin's API routes: [{ file, path, content }], checked against `taken`, the routes there are. */
function routesOf(id, folder, taken, webapp) {
  const app = join(folder, 'app')
  if (!existsSync(app)) return []
  const middleware = readMiddlewarePaths(webapp), permissions = readPermissions(webapp)
  return files(app).filter((f) => !/\.test\.tsx?$/.test(f)).map((file) => {
    const segments = dirname(file).split('/')
    if (!file.endsWith('/route.ts') || segments[0] !== 'api' || segments.length < 2 || !segments.every((s) => SEGMENT.test(s))) {
      throw new Error(`app/${file} is no API route: a plugin places only app/api/<path>/route.ts`)
    }
    const path = `/${segments.join('/')}`
    if (RESERVED.some((r) => overlap(path, r) || overlap(path, `${r}/[...rest]`))) throw new Error(`${path} is RedAmon's own`)
    const other = taken.find((t) => overlap(path, t))
    if (other) throw new Error(`${path} meets ${other}, which is there already`)
    taken.push(path)
    const source = readFileSync(join(app, file), 'utf8')
    const guard = classify(path, calledGuards(source, permissions), middleware)
    if (guard === 'public' || guard === 'plugin-token' || guard === 'login-only') {
      throw new Error(`${path} does not check who may use it: call requirePermission first`)
    }
    const methods = exportedMethods(source)
    if (methods.length === 0) throw new Error(`${path} answers no method`)
    return { file, content: placedRoute(id, `app/${dirname(file)}/route`, methods, declaredAction(source)) }
  })
}

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')

/** The edition's files that are the webapp's: [{ file, content }], the path in the webapp. */
function editionFiles(root, edition, webapp) {
  if (edition === null) return []
  const raw = readFileSync(join(root, EDITION, 'EDITION.json'))
  if (sha256(raw) !== edition.sha256) throw new Error('the edition is not the one the build record names')
  const { files: made, replaces } = JSON.parse(raw.toString('utf8'))
  return Object.keys(made).filter((path) => path.startsWith('webapp/')).map((path) => {
    const content = readFileSync(join(root, EDITION, path))
    if (sha256(content) !== made[path]) throw new Error(`${path} of the edition is not the one that was built`)
    const file = path.slice('webapp/'.length)
    if (sha256(readFileSync(join(webapp, file))) !== replaces[path]) {
      throw new Error(`${path} has changed since the installed plugins' files were generated from it: build with ./redamon.sh install, which generates them again`)
    }
    return { file, content }
  })
}

function write(file, content) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, content)
}

export function place(root, webapp, docs) {
  mkdirSync(docs, { recursive: true })
  const record = join(root, RECORD)
  if (!existsSync(record)) return []
  const taken = coreRoutes(webapp)
  // Everything is checked before anything is written: the generator reads each manifest too.
  const generated = generate(record, root)
  const { edition, plugins: recorded } = JSON.parse(readFileSync(record, 'utf8'))
  const overlaid = editionFiles(root, edition, webapp)
  const plugins = recorded.map(({ id, treeSha256: expected }) => {
    const folder = join(root, id)
    try {
      if (treeSha256(folder) !== expected) throw new Error('its files are not the ones that were installed')
      const manifest = JSON.parse(readFileSync(join(folder, 'core-plugin.json'), 'utf8'))
      const part = manifest.webapp && join(folder, manifest.webapp)
      const stray = part && files(part).find((f) => !f.includes('/') && NOT_A_PLUGINS.test(f))
      if (stray) throw new Error(`${stray} belongs to RedAmon's webapp, not to a plugin's part of it`)
      return { id, folder, part, docs: manifest.docs?.path, routes: part ? routesOf(id, part, taken, webapp) : [] }
    } catch (error) {
      throw new Error(`${id}: ${error.message}`)
    }
  })
  for (const plugin of plugins) {
    if (plugin.part) cpSync(plugin.part, join(webapp, 'src', 'core-plugins', plugin.id), { recursive: true })
    for (const { file, content } of plugin.routes) write(join(webapp, 'src', 'app', `(core-${plugin.id})`, file), content)
    if (plugin.docs) cpSync(join(plugin.folder, plugin.docs), join(docs, plugin.id), { recursive: true })
  }
  for (const { file, content } of overlaid) write(join(webapp, file), content)
  for (const [name, content] of Object.entries(generated)) write(join(webapp, 'src', 'lib', 'corePlugins', name), content)
  return plugins.map((p) => p.id)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { values } = parseArgs({ options: { plugins: { type: 'string' }, webapp: { type: 'string' }, docs: { type: 'string' } } })
  try {
    if (!values.plugins) throw new Error('--plugins <folder> is needed')
    const webapp = values.webapp ?? join(dirname(fileURLToPath(import.meta.url)), '..')
    const placed = place(values.plugins, webapp, values.docs ?? join(webapp, 'core-plugin-docs'))
    console.log(`core-plugins: ${placed.join(', ') || 'none'}`)
  } catch (error) {
    console.error(`place-core-plugins: ${error.message}`)
    process.exit(1)
  }
}
