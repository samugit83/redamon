/**
 * The TypeScript half of core_hooks/contract.snapshot.json is current. The Python half and the rule
 * on versions are in tests/test_core_hooks_snapshot.py.
 *
 * @vitest-environment node
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { surface } from '../../../scripts/core-hooks-surface.mjs'

const folders: string[] = []
afterEach(() => folders.splice(0).forEach((f) => rmSync(f, { recursive: true })))

function surfaceOf(source: string, name = 'demo.ts') {
  const folder = mkdtempSync(join(tmpdir(), 'core-hooks-'))
  folders.push(folder)
  writeFileSync(join(folder, name), source)
  return surface(folder)
}

describe('the surface of coreHooks', () => {
  it('is the snapshot’s: run python3 tooling/scripts/core_hooks_snapshot.py', () => {
    const snapshot = JSON.parse(readFileSync(join(__dirname, '../../../../core_hooks/contract.snapshot.json'), 'utf8'))
    expect(surface()).toEqual(snapshot.typescript)
  })

  it('has an entry per member and parameter, and marks the optional ones', () => {
    expect(surfaceOf(`
      /** A comment is not the contract. */
      export interface Thing { a: string; b?: number; run(x: string, y?: number): void }
      export const KINDS = ['one', 'two'] as const
      export class Hooks { readonly #things: Thing[] = []; constructor(id: string) {} add(thing: Thing): void {} }
      const hidden = 1
    `)).toEqual({ demo: {
      Thing: 'interface', 'Thing.a': 'string', 'Thing.b': '? number', 'Thing.run': '() => void',
      'Thing.run(x)': 'string #0', 'Thing.run(y)': '? number #1',
      KINDS: 'list', 'KINDS.one': 'item', 'KINDS.two': 'item',
      Hooks: 'class', 'Hooks.add': '() => void', 'Hooks.add(thing)': 'Thing #0',
    } })
  })

  it('sees generics, overloads, an optional method and a signature without a name', () => {
    expect(surfaceOf(`
      export interface Box<T> { [key: string]: unknown; (x: T): void; open?(): T }
      export type Pair<T> = [T, T]
      export function pick<T>(from: T): T
      export function pick(from: string, at: number): string
      export function pick(from: unknown): unknown { return from }
    `)).toEqual({ demo: {
      Box: 'interface<T>', 'Box.[key: string]: unknown;': 'signature', 'Box.(x: T): void;': 'signature', 'Box.open': '? () => T',
      Pair: 'type<T> = [T, T]',
      pick: '<T>() => T', 'pick(from)': 'T #0',
      'pick~2': '() => string', 'pick~2(from)': 'string #0', 'pick~2(at)': 'number #1',
    } })
  })

  it('lists the values of a core type it names, and refuses one it does not know', () => {
    const { demo } = surfaceOf('import type { ProjectLevel } from "@/lib/authz/permissions"\nexport interface A { level: ProjectLevel }')
    expect(demo).toMatchObject({ ProjectLevel: 'list', 'ProjectLevel.R*': 'item', 'ProjectLevel.O': 'item', 'A.level': 'ProjectLevel' })
    expect(() => surfaceOf('import type { Session } from "@/lib/session"\nexport interface A { who: Session }')).toThrow(/Session.*NAMED_LISTS/)
  })

  it('refuses an export whose type is not written down', () => {
    expect(() => surfaceOf('import { x } from "./x"\nexport const made = x()')).toThrow('demo.ts')
  })

  it('leaves the tests out', () => {
    expect(surfaceOf('export const A: string = "a"', 'demo.test.ts')).toEqual({})
  })
})
