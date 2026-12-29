/**
 * What a plugin may own, by the cases the updater's validator answers too, and what the public
 * schema must say of a table it gives to a plugin.
 *
 * @vitest-environment node
 */
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { Prisma } from '@prisma/client'
import { describe, expect, it } from 'vitest'
import { LOG_GROUPS } from '@/lib/logs/types'
import coreNames from './coreNames.json'
import { ownsProblem } from './owns'
import { ownColumns, pluginColumns } from './__testing__/pluginColumns'
import { readMarkers } from './schemaMarkers'

const vectors = JSON.parse(readFileSync(path.resolve(process.cwd(), '../tests/fixtures/core_owns_vectors.json'), 'utf8'))
const SCHEMA = readFileSync(path.resolve(process.cwd(), 'prisma/schema.prisma'), 'utf8')

describe('the shared cases', () => {
  it.each(vectors.cases as { name: string; manifest: object; others: object; problem: string | null }[])('$name', (c) => {
    expect(ownsProblem('widget', c.manifest, vectors.schema.join('\n'), { ...c.others }, vectors.core)).toBe(c.problem)
  })
})

describe("the columns RedAmon's registry has to describe", () => {
  it("are those no plugin's marker is on", () => {
    const schema = [
      'model Project {', '  id String @id', '  /// owner: core-plugin widget', '  widgetToken String @default("")',
      '  widgetDepth Int @default(1) /// owner: core-plugin widget', '  /// how deep', '  depth Int @default(1)', '}',
      '/// owner: core-plugin widget', 'model WidgetRow {', '  id String @id', '  label String', '}',
    ].join('\n')
    expect([...pluginColumns(schema)]).toEqual(['widgetToken', 'widgetDepth'])
    expect(ownColumns(['id', 'widgetToken', 'widgetDepth', 'depth', 'label'], schema)).toEqual(['id', 'depth', 'label'])
  })
})

describe('the real schema', () => {
  const models = readMarkers(SCHEMA)

  it('is read whole, with the names the database uses', () => {
    // The generated client may be older than the schema; what both hold is the same.
    expect(models.size).toBe(SCHEMA.match(/^model /gm)!.length)
    for (const model of Prisma.dmmf.datamodel.models) {
      const read = models.get(model.name)!
      expect(read.dbName).toBe(model.dbName ?? model.name)
      for (const f of model.fields) expect(read.columns.get(f.name)!.dbName).toBe(f.dbName ?? f.name)
    }
  })

  it('lets a project take the rows of a table it gives to a plugin with it', () => {
    for (const model of Prisma.dmmf.datamodel.models.filter((m) => models.get(m.name)!.owner)) {
      if (!model.fields.some((f) => f.name === 'projectId')) continue
      expect(model.fields.find((f) => f.type === 'Project')?.relationOnDelete, model.name).toBe('Cascade')
    }
  })

  it('names every log group of the core', () => {
    expect(coreNames.logGroups).toEqual([...LOG_GROUPS].sort())
  })
})
