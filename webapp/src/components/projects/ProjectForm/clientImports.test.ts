/**
 * What the project form's pages load before their first paint (PROJ-13, P5-2), read from the
 * import graph: no value from `@prisma/client` (its browser build is a stub of about 115 KB, and
 * the DMMF helpers would throw there), one settings registry (not the full and the slim one
 * together), no preset catalog until the preset picker opens, and of the 49 sections only the
 * three the default tab draws.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/clientImports.test.ts
 * @vitest-environment node
 */
import { readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, test } from 'vitest'
import { SRC, clientGraph, importsOf } from './clientGraph.testUtils'

const ENTRIES = ['app/projects/[id]/settings/page.tsx', 'app/projects/new/page.tsx']
const FORM_DIR = path.join(SRC, 'components/projects/ProjectForm')

/**
 * Value imports of `@prisma/client` still reached, outside this form's files: each says how, and
 * leaves this list once it is fixed (the test then fails until the entry is removed).
 */
const KNOWN_PRISMA_LEAKS: Record<string, string> = {
  'lib/prisma.ts':
    'sections/TargetSection reads deriveRoeEnabled from lib/engagement.ts, which also holds the server reads',
}

/**
 * Every module that brings the full registry (registry.json, about 75 KB gzipped) to the pages.
 * registry.slim.json (33 KB; scripts/gen-registry-slim.mjs, registrySlim.ts) holds all of it they
 * read but the prose. It is not wired yet: the form's files can only switch together with the four
 * modules outside it, or the page would load both registries. settingsRisk, project-preset-utils
 * and roeWidening read field/fieldsWhere; roeParse's sameValue/currentValuesForDiff must first move
 * to a module without the registry (its parse keeps the prose, server side). Each entry leaves this
 * list as it switches.
 */
const FULL_REGISTRY_IMPORTERS: Record<string, string> = {
  'components/projects/ProjectForm/ProjectForm.tsx': 'shareSecretFields',
  'components/projects/ProjectForm/RegistryFields.tsx': 'field, and the meaning shown under each input',
  'components/projects/ProjectForm/formDefaults.ts': 'numericDefault',
  'lib/authz/settingsRisk.ts': 'field/fieldsWhere for the collaborator rules (lib/settingsFieldAccess)',
  'lib/project-preset-utils.ts': 'the preset field lists and the applied-preset badge',
  'lib/reconSettings/roeParse.ts': 'sameValue / currentValuesForDiff, imported beside the RoE parse',
  'lib/roe/roeWidening.ts': 'directionOf, for settingsRisk',
}

function formSources(dir = FORM_DIR, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name)
    if (statSync(full).isDirectory()) formSources(full, out)
    else if (/\.(ts|tsx)$/.test(name) && !/\.test\.|\.testUtils\./.test(name)) out.push(full)
  }
  return out
}

describe('the project form imports no Prisma value in the browser', () => {
  test('the walker sees a value import and skips a type-only one', () => {
    const imports = importsOf(path.join(FORM_DIR, 'formDefaults.ts')).values
    expect(imports).not.toContain('@prisma/client')
    expect(importsOf(path.join(SRC, 'lib/prisma.ts')).values).toContain('@prisma/client')
  })

  test('no file of the form imports a value from @prisma/client', () => {
    const offenders = formSources().filter(f => importsOf(f).values.includes('@prisma/client'))
    expect(offenders.map(f => path.relative(SRC, f))).toEqual([])
  })

  test('the pages reach @prisma/client only through the known leaks', () => {
    const graph = clientGraph(ENTRIES)
    const importers = graph.packages.get('@prisma/client') ?? []
    expect(
      [...new Set(importers)].sort(),
      importers.map(f => graph.why(f)).join('\n'),
    ).toEqual(Object.keys(KNOWN_PRISMA_LEAKS).sort())
    expect(graph.files.has('lib/reconSettings/registryPrisma.ts')).toBe(false)
  })
})

describe('the settings registry on the pages', () => {
  test('one registry is loaded, never the full and the slim one together', () => {
    const graph = clientGraph(ENTRIES)
    expect(graph.files.has('lib/reconSettings/registry.json')).toBe(true)
    expect(graph.files.has('lib/reconSettings/registry.slim.json')).toBe(false)
    expect(graph.importersOf('lib/reconSettings/registry.ts')).toEqual(Object.keys(FULL_REGISTRY_IMPORTERS).sort())
  })
})

describe('the preset catalog loads with the preset picker', () => {
  test('neither the built-in presets nor the picker (with every lucide icon) is in the first load', () => {
    const graph = clientGraph(ENTRIES)
    const loaded = [...graph.files.keys()]
    expect(loaded.filter(f => f.startsWith('lib/recon-presets/presets/'))).toEqual([])
    expect(graph.files.has('lib/recon-presets/index.ts')).toBe(false)
    expect(graph.files.has('components/projects/ProjectForm/ReconPresetModal.tsx')).toBe(false)
    expect(graph.files.has('components/projects/ProjectForm/GeneratePresetModal.tsx')).toBe(false)
    expect(importsOf(path.join(FORM_DIR, 'ProjectForm.tsx')).lazy).toContain('./ReconPresetModal')
  })
})

describe('the sections load with their tab', () => {
  test('the first load holds the default tab sections only, and no partial-recon dialog', () => {
    const graph = clientGraph(ENTRIES)
    const sections = [...graph.files.keys()]
      .filter(f => f.startsWith('components/projects/ProjectForm/sections/') && f.endsWith('Section.tsx'))
      .map(f => path.basename(f, '.tsx'))
      .sort()
    expect(sections).toEqual(['AuthenticationSection', 'ScanModulesSection', 'TargetSection'])
    expect(graph.files.has('components/projects/ProjectForm/WorkflowView/PartialReconModal.tsx')).toBe(false)
    expect(graph.files.has('components/projects/ProjectForm/WorkflowView/inputLogicTooltips.tsx')).toBe(false)
  })
})
