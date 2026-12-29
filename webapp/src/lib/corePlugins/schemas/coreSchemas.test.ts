/**
 * The three Core contracts against their shared fixtures (tests/fixtures/core_*), which the
 * Python readers run too, and the catalog fields a Sandboxed plugin gained.
 *
 * @vitest-environment node
 */
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, expect } from 'vitest'
import { parseCatalog } from '@/lib/plugins/schemas/catalog'
import type { SchemaResult } from '@/lib/plugins/schemas/common'
import sandboxed from '@/lib/plugins/__fixtures__/catalogs/two-plugins.valid.json'
import { parseBuildRecord } from './buildRecord'
import { parseCoreCatalog } from './coreCatalog'
import { parseCoreManifest } from './coreManifest'

const FIXTURES = join(__dirname, '../../../../../tests/fixtures')

describe.each<[string, (x: unknown) => SchemaResult<unknown>]>([
  ['core_manifest', parseCoreManifest],
  ['core_catalog', parseCoreCatalog],
  ['core_build_record', parseBuildRecord],
])('%s fixtures', (dir, parse) => {
  const files = readdirSync(join(FIXTURES, dir))
  const load = (f: string) => JSON.parse(readFileSync(join(FIXTURES, dir, f), 'utf8'))

  test.each(files.filter((f) => f.endsWith('.valid.json')))('%s is accepted', (f) => {
    const r = parse(load(f))
    expect(r.ok ? [] : r.errors).toEqual([])
  })

  test.each(files.filter((f) => f.endsWith('.invalid.json')))('%s is refused', (f) => {
    expect(parse(load(f)).ok).toBe(false)
  })
})

describe('the catalog of a Sandboxed key', () => {
  type Doc = Record<string, unknown> & { plugins: Record<string, unknown>[] }
  const parsed = (mutate: (c: Doc) => void = () => {}) => {
    const c = structuredClone(sandboxed) as unknown as Doc
    mutate(c)
    return parseCatalog(c)
  }

  test('an entry that says nothing is sandboxed and public', () => {
    const r = parsed()
    expect(r.ok && r.value.plugins.map((p) => [p.runtime, p.access])).toEqual([
      ['sandboxed', 'public'],
      ['sandboxed', 'public'],
    ])
  })

  test('one Core entry refuses the whole catalog', () => {
    const r = parsed((c) => (c.plugins[1].runtime = 'core'))
    expect(r.ok ? '' : r.errors.join()).toMatch(/plugins\.1\.runtime: this catalog may list only sandboxed plugins/)
  })

  test('a dist catalog names its place and its plugin', () => {
    const r = parsed((c) => Object.assign(c, { source: 'redamon-dist/redamon-dist-echo', pluginId: 'echo' }))
    expect(r.ok && [r.value.source, r.value.pluginId]).toEqual(['redamon-dist/redamon-dist-echo', 'echo'])
    expect(parsed((c) => (c.source = 'redamon-dist/echo')).ok).toBe(false)
  })

  test.each([
    'Ask your contact: they will send a new key.',
    'See https://example.com/renew at 10:30.',
    'Write to mailto:owner@example.com',
    'Renew at https://example.com:8443/renew?t=x:y',
    'Your contact (https://example.com/a) has it.',
  ])('accessHelp may be: %s', (text) => {
    expect(parsed((c) => (c.plugins[0].accessHelp = text)).ok).toBe(true)
  })

  test.each([
    ['a script link', 'Open javascript:alert(1)'],
    ['a script link in capitals', 'Open JavaScript:alert(1)'],
    ['a script link behind punctuation', 'Open (_javascript:alert(1))'],
    ['a plain http link', 'See http://example.com'],
    ['two links', 'See https://example.com or https://example.org'],
    ['too long a text', 'x'.repeat(501)],
    ['an empty text', ''],
  ])('accessHelp may not be %s', (_name, text) => {
    expect(parsed((c) => (c.plugins[0].accessHelp = text)).ok).toBe(false)
  })
})
