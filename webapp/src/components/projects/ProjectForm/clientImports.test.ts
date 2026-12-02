/**
 * What the project form's pages load before their first paint (PROJ-13, P5-2), read from the
 * import graph: no value from `@prisma/client` (its browser build is a stub of about 115 KB, and
 * the DMMF helpers would throw there).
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
