/**
 * scripts/core-plugin-contract-check.mjs: the webapp part of a Core plugin stays inside the contract.
 *
 * @vitest-environment node
 */
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, test } from 'vitest'
import { SLOTS } from '@/lib/coreHooks/webapp'
import { checkSource, problems, readContract, usesOf } from './core-plugin-contract-check.mjs'

const EXAMPLE = join(process.cwd(), '..', 'tests', 'fixtures', 'core_plugin_example')
const contract = readContract()
const options = { contract, allowed: new Map([['@/lib/authz/guards', new Set(['requirePermission'])]]), installed: new Set(['react', 'next', '@xyflow/react']) }
const said = (source: string, file = 'screens/tab.ts') => checkSource(file, source, options).found.map(([, what]: [number, string]) => what).join('; ')

let folder: string | undefined
afterEach(() => { if (folder) rmSync(folder, { recursive: true, force: true }); folder = undefined })

test('the example passes', () => {
  expect(problems(EXAMPLE)).toEqual([])
})

test.each([
  "import type { WebappHooks } from '@/lib/coreHooks/webapp'",
  "import { requirePermission as can } from '@/lib/authz/guards'",
  "import React, { useState } from 'react'",
  "import { NextResponse } from 'next/server'\nimport { Handle } from '@xyflow/react/dist/x'",
  "import path from 'node:path'\nimport { createHash } from 'crypto'",
  "import './tab.css'\nimport { x } from '../lib/x'\nconst load = () => import('./More')",
  "const a = { require: 1 }; a.require",
  "// require('x')\nconst text = \"import('y')\"",
  "type T = import('react').ReactNode",
])('it may: %s', (source) => {
  expect(said(source)).toBe('')
})

test.each([
  ["import prisma from '@/lib/prisma'", 'imports @/lib/prisma, which core_hooks/allowed_imports.yaml does not list'],
  ["export { x } from '@/lib/session'", 'imports @/lib/session'],
  ["import { requireAlso } from '@/lib/authz/guards'", 'imports requireAlso from @/lib/authz/guards'],
  ["import * as g from '@/lib/authz/guards'", 'imports @/lib/authz/guards whole'],
  ["import '@/lib/authz/guards'", 'whole'],
  ["export * from '@/lib/authz/guards'", 'whole'],
  ["const g = await import('@/lib/authz/guards')", 'whole'],
  ["import { x } from '@/lib/corePlugins/runtime'", 'imports @/lib/corePlugins/runtime'],
  ["import { x } from '@/lib/coreHooks/../prisma'", 'imports @/lib/coreHooks/../prisma'],
  ["import { x } from '@/core-plugins/other-plugin/x'", 'imports @/core-plugins/other-plugin/x'],
  ["import { x } from '../../lib/prisma'", 'imports ../../lib/prisma, which is outside'],
  ["import { x } from '../screens/../../x'", 'which is outside'],
  ["type P = import('@/lib/prisma').X", 'imports @/lib/prisma'],
  ["const name = './x'; import(name)", 'imports by a name that is not a plain text'],
  ['import(`./${1}`)', 'imports by a name that is not a plain text'],
  ["require('./x')", 'uses require'],
  ["const r = require", 'uses require'],
  ["import fs = require('fs')", 'uses import = require()'],
  ["import { createRequire } from 'node:module'", 'imports node:module'],
  ["import { exec } from 'child_process'", 'imports child_process'],
  ["import net from 'node:net'", 'imports node:net'],
  ["import _ from 'lodash'", 'a package the webapp does not have'],
  ["eval('1')", 'uses eval'],
  ["new Function('return 1')", 'uses Function'],
  ["Function('return 1')()", 'uses Function'],
])('it may not: %s', (source, why) => {
  expect(said(source)).toContain(why)
})

test.each([
  ["import { useState } from 'react'", false],
  ['', false],
  ["const a = 'use client'", false],
  ["import x from './x'\n'use client'", false],
  ["'use client'\nimport { useState } from 'react'", true],
  ['// Why.\n"use client";\nexport default function Tab() { return <p /> }', true],
])('a screen must begin with use client: %s', (source, ok) => {
  expect(said(source, 'Tab.tsx')).toBe(ok ? '' : "does not begin with 'use client', as every screen must")
  expect(said(source, 'tab.ts')).toBe('')
})

test('the file and the line are named, and a test of the plugin is not read', () => {
  folder = mkdtempSync(join(tmpdir(), 'contract-check-'))
  cpSync(EXAMPLE, folder, { recursive: true })
  writeFileSync(join(folder, 'webapp', 'bad.ts'), "const a = 1\n\nimport prisma from '@/lib/prisma'\n")
  writeFileSync(join(folder, 'webapp', 'bad.test.ts'), "import prisma from '@/lib/prisma'\n")
  expect(problems(folder)).toEqual(['webapp/bad.ts:3: imports @/lib/prisma, which core_hooks/allowed_imports.yaml does not list'])
})

test('each use of a hook is read', () => {
  const source = `import { coreFeatureAvailable } from '@/lib/coreHooks/features'
import type { WebappHooks } from '@/lib/coreHooks/webapp'
hooks.addSlotEntry({ slot: 'graph.tabs', id: 'a:b', load() { return import('./x') } })
other.add({ slot: 'x' })`
  expect(checkSource('index.ts', source, options)).toEqual({ found: [], uses: [
    [1, 'coreFeatureAvailable'], [3, 'addSlotEntry'], [3, 'SlotEntry.slot=graph.tabs'], [3, 'SlotEntry.id'], [3, 'SlotEntry.load'],
  ] })
})

test.each([
  ['hooks.addSlotEntry(entry)', 'does not write out what it passes to addSlotEntry'],
  ['hooks.addSlotEntry({ ...entry })', 'does not write out'],
  ["hooks.addSlotEntry({ ['slot']: 'graph.tabs' })", 'does not write out'],
  ['hooks.addSlotEntry({ slot })', 'SlotEntry.slot is not a plain text'],
  ['hooks.addMcpTool({ effect: EFFECT })', 'McpTool.effect is not a plain text'],
])('a use that cannot be read is refused: %s', (source, why) => {
  expect(said(source)).toContain(why)
})

test('a use that the example lacks is refused', () => {
  folder = mkdtempSync(join(tmpdir(), 'contract-check-'))
  cpSync(EXAMPLE, folder, { recursive: true })
  writeFileSync(join(folder, 'webapp', 'more.ts'), "hooks.addSlotEntry({\n  slot: 'graph.other',\n})\n")
  expect(problems(folder)).toEqual(['webapp/more.ts:2: uses SlotEntry.slot=graph.other, which the example plugin does not use'])
})

test('the contract is read whole', () => {
  expect(Object.fromEntries(contract.methods)).toEqual({
    addMcpTool: 'McpTool', addReportSection: 'ReportSection', addSlotEntry: 'SlotEntry', addLogGroup: 'PluginLogGroup',
    addAttackSkill: 'PluginAttackSkill', addAgentTool: 'PluginAgentTool',
  })
  expect(contract.values).toContain('coreFeatureAvailable')
})

test('the example uses every hook in every way', () => {
  // What it lacks is a way no test of RedAmon goes, and a plugin that needs it is refused.
  const { typescript } = JSON.parse(readFileSync(join(process.cwd(), '..', 'core_hooks', 'contract.snapshot.json'), 'utf8'))
  const keys = Object.values(typescript as Record<string, object>).flatMap((entries) => Object.keys(entries))
  const values: Record<string, readonly string[]> = { 'SlotEntry.slot': SLOTS, 'McpTool.effect': ['read', 'write', 'destructive'] }
  const every = [...contract.methods].flatMap(([method, type]) => [
    method,
    ...keys.filter((k) => k.startsWith(`${type}.`)).flatMap((k) => values[k]?.map((v) => `${k}=${v}`) ?? [k]),
  ])
  // Lists: a plugin writes a value of them out as plain text.
  const lists = ['SLOTS', 'AGENT_PHASES', 'McpScope', 'ProjectLevel']
  const uses = usesOf(EXAMPLE)
  expect([...every, ...contract.values].filter((use) => !uses.has(use) && !lists.includes(use))).toEqual([])
})
