/**
 * scripts/gen-core-plugin-index.mjs: the tracked files hold no plugin, and a plugin reaches an
 * index only through a build record passed by name.
 *
 * @vitest-environment node
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'

const SCRIPT = join(process.cwd(), 'scripts', 'gen-core-plugin-index.mjs')
const EXAMPLE = join(process.cwd(), '..', 'tests', 'fixtures', 'core_plugin_example')
const ID = 'example-core-plugin'

let root: string
let record: string
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'core-plugins-'))
  record = join(root, 'installed.json')
  cpSync(EXAMPLE, join(root, ID), { recursive: true })
  writeRecord({})
})
afterEach(() => { rmSync(root, { recursive: true, force: true }) })

function writeRecord(change: Record<string, unknown>) {
  writeFileSync(record, JSON.stringify({
    recordVersion: 1, edition: null,
    plugins: [{ id: ID, version: '1.0.0', archiveSha256: 'a'.repeat(64), signer: 'core', treeSha256: 'b'.repeat(64), source: null, ...change }],
  }))
}

const run = (...args: string[]) => spawnSync('node', [SCRIPT, ...args], { encoding: 'utf8' })
const forExample = () => run('--record', record, '--plugins-root', root, '--out', root)
const written = (name: string) => readFileSync(join(root, name), 'utf8')

test('the tracked files are the public edition', () => {
  execFileSync('node', [SCRIPT, '--check'])
})

test('a record’s plugins are imported from where the image build copies them', () => {
  expect(forExample().stderr).toBe('')
  expect(written('index.generated.ts')).toContain(`import register0 from '@/core-plugins/${ID}/index'`)
  expect(written('index.generated.ts')).toContain(`{ id: "${ID}", register: register0 }`)
  expect(written('index.generated.ts')).toContain(`{"id":"${ID}","version":"1.0.0","displayName":"Example Core plugin","docs":{"home":"Home","gettingStarted":"Getting-Started"}}`)
  expect(written('server.generated.ts')).toContain(`import register0 from '@/core-plugins/${ID}/server'`)
  const sha256 = createHash('sha256').update(readFileSync(record)).digest('hex')
  expect(written('server.generated.ts')).toContain(`"sha256": "${sha256}"`)
  expect(written('server.generated.ts')).toContain('"example_feature"')
})

test('the record keeps what the manifest adds to the actions that always work', () => {
  const file = join(root, ID, 'core-plugin.json')
  writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, 'utf8')), alwaysAvailable: ['clean_up'] }))
  forExample()
  expect(written('server.generated.ts')).toMatch(/"alwaysAvailable": \[\s*"clean_up"\s*\]/)
})

test('the record keeps what the plugin owns, for a later removal', () => {
  const file = join(root, ID, 'core-plugin.json')
  const manifest = JSON.parse(readFileSync(file, 'utf8'))
  writeFileSync(file, JSON.stringify({ ...manifest, owns: { graphLabels: ['ExampleNode'] } }))
  forExample()
  expect(written('server.generated.ts')).toMatch(/"owns": \{\s*"graphLabels": \[\s*"ExampleNode"\s*\]\s*\}/)
  delete manifest.owns
  writeFileSync(file, JSON.stringify(manifest))
  forExample()
  expect(written('server.generated.ts')).toContain('"owns": {}')
})

test('the browser’s file says nothing of where a plugin came from', () => {
  writeRecord({ source: `someone/redamon-dist-${ID}` })
  forExample()
  expect(written('index.generated.ts')).not.toMatch(/redamon-dist|aaaa/)
  expect(written('server.generated.ts')).toContain(`"source": "someone/redamon-dist-${ID}"`)
})

test('a plugin without a server part, or without a webapp part, is still in the record', () => {
  rmSync(join(root, ID, 'webapp', 'server.ts'))
  forExample()
  expect(written('server.generated.ts')).toContain('CORE_PLUGIN_SERVER_ENTRIES: readonly ServerEntry[] = []')
  const manifest = JSON.parse(readFileSync(join(root, ID, 'core-plugin.json'), 'utf8'))
  delete manifest.webapp
  writeFileSync(join(root, ID, 'core-plugin.json'), JSON.stringify(manifest))
  expect(forExample().status).toBe(0)
  expect(written('index.generated.ts')).toContain('CORE_PLUGIN_ENTRIES: readonly WebappEntry[] = []')
  expect(written('index.generated.ts')).toContain('Example Core plugin')
})

test.each([
  ['its webapp part has no index.ts', () => rmSync(join(root, ID, 'webapp', 'index.ts')), /index\.ts is missing/],
  ['its files are of another version', () => writeRecord({ version: '1.0.1' }), /is of example-core-plugin 1\.0\.0/],
  ['its id would leave the folder', () => writeRecord({ id: '../x' }), /not a plugin id/],
])('refuses a plugin when %s, and writes nothing', (_case, change, reason) => {
  change()
  const result = forExample()
  expect(result.status).toBe(1)
  expect(result.stderr).toMatch(reason)
  expect(() => written('index.generated.ts')).toThrow()
})

test('refuses half of the flags', () => {
  expect(run('--record', record).status).toBe(1)
  expect(run('--check', '--record', record, '--plugins-root', root, '--out', root).status).toBe(1)
})
