/**
 * The registry the browser loads (P5-2, PROJ-13): the committed registry.slim.json is the full
 * registry.json without its prose, up to date, and keeps every column and tool with every other
 * property, so a rule or an input reading it reads what the server reads.
 *
 * Run: npx vitest run scripts/gen-registry-slim.test.ts
 *
 * @vitest-environment node
 */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, expect, test } from 'vitest'
import {
  FIELD_PROSE, FORM_DIR, SOURCE, TARGET, TOOL_PROSE, registryFieldsKeys, run, slimRegistry,
} from './gen-registry-slim.mjs'
import { loadRegistry, shareSecretFields as fullShareSecretFields } from '@/lib/reconSettings/registry'
import { field, fieldKeys, shareSecretFields, tool } from '@/lib/reconSettings/registrySlim'

const WEBAPP = join(__dirname, '..')
const full = loadRegistry()
const slim = JSON.parse(readFileSync(join(WEBAPP, TARGET), 'utf8'))
const shown = registryFieldsKeys()

const without = (obj: object, keys: string[]) =>
  Object.fromEntries(Object.entries(obj).filter(([k]) => !keys.includes(k)))

describe('the slim registry', () => {
  test('--check: the committed copy is up to date', () => {
    expect(run({ check: true }), 'run node scripts/gen-registry-slim.mjs').toBeNull()
  })

  test('keeps every field id, in order, and nothing else', () => {
    expect(Object.keys(slim.fields)).toEqual(Object.keys(full.fields))
    expect(fieldKeys()).toEqual(Object.keys(full.fields).sort())
    expect(Object.keys(full.fields).length).toBeGreaterThan(700)
  })

  test("every field keeps every property but its prose: type, default, bounds, values, share...", () => {
    const differ = Object.keys(full.fields).filter(k =>
      JSON.stringify(without(slim.fields[k], FIELD_PROSE)) !== JSON.stringify(without(full.fields[k], FIELD_PROSE)))
    expect(differ).toEqual([])
    for (const k of Object.keys(full.fields)) {
      expect(field(k)?.type).toBe(full.fields[k].type)
      expect(field(k)?.default).toEqual(full.fields[k].default)
    }
  })

  test('the prose is gone, except the meaning a RegistryFields input shows under it', () => {
    expect(shown.size).toBeGreaterThan(0)
    const kept = Object.keys(slim.fields).filter(k => 'meaning' in slim.fields[k]).sort()
    expect(kept).toEqual([...shown].sort())
    for (const k of shown) expect(slim.fields[k].meaning).toBe(full.fields[k].meaning)
    expect(slim).not.toHaveProperty('runtime_only')
  })

  test('keeps every tool with every property but its description and footguns', () => {
    expect(Object.keys(slim.tools)).toEqual(Object.keys(full.tools))
    for (const id of Object.keys(full.tools)) {
      expect(tool(id)).toEqual(without(full.tools[id], TOOL_PROSE))
    }
  })

  test("the owner's secret columns are the same list as the server's", () => {
    expect(shareSecretFields().map(f => f.key)).toEqual(fullShareSecretFields().map(f => f.key))
  })

  test('a stale copy is reported by --check and written by a plain run', () => {
    const dir = mkdtempSync(join(tmpdir(), 'registry-slim-'))
    try {
      mkdirSync(join(dir, dirname(SOURCE)), { recursive: true })
      mkdirSync(join(dir, FORM_DIR), { recursive: true })
      const source = {
        _generated: 'x',
        version: 1,
        fields: { a: { meaning: 'shown', type: 'int' }, b: { meaning: 'hidden', type: 'boolean' } },
        tools: { t: { title: 'T', description: 'prose', footguns: ['x'] } },
        runtime_only: { K: { meaning: 'm' } },
      }
      writeFileSync(join(dir, SOURCE), JSON.stringify(source))
      writeFileSync(join(dir, FORM_DIR, 'Section.tsx'), "<RegistryFields keys={['a']} />")
      cpSync(join(WEBAPP, TARGET), join(dir, TARGET))

      expect(run({ check: true, root: dir })).toBe(TARGET)
      expect(run({ root: dir })).toBe(TARGET)
      expect(run({ check: true, root: dir })).toBeNull()
      const written = JSON.parse(readFileSync(join(dir, TARGET), 'utf8'))
      expect(written).toEqual(slimRegistry(source, new Set(['a'])))
      expect(written.fields).toEqual({ a: { meaning: 'shown', type: 'int' }, b: { type: 'boolean' } })
      expect(written.tools).toEqual({ t: { title: 'T' } })
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
