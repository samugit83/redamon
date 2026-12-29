/**
 * Whose the tables and columns of prisma/schema.prisma are: `/// owner: core-plugin <id>` above a
 * model, or above or beside a column, gives it to that plugin; everything else is RedAmon's.
 * Reads the text, because the generated client keeps no comments. As `read_markers` in
 * services/core_updater/core_updater/owns.py (tests/fixtures/core_owns_vectors.json).
 */
export interface SchemaColumn {
  owner: string | null
  /** Whether `SET column = DEFAULT` gives a row the value a new one gets. */
  resettable: boolean
  dbName: string
}

export interface SchemaModel {
  owner: string | null
  dbName: string
  columns: Map<string, SchemaColumn>
}

const OWNER = /\/\/\/\s*owner:\s*core-plugin\s+([a-z0-9-]+)\s*$/
const MODEL = /^model\s+(\w+)\s*\{$/
const FIELD = /^(\w+)\s+(\w+)(\[\]|\?)?(?:\s|$)/
const DATABASE_DEFAULT = /@default\((?!\s*(?:uuid|cuid|ulid|nanoid|auto)\()/

export function readMarkers(schema: string): Map<string, SchemaModel> {
  const models = new Map<string, SchemaModel>()
  let model: SchemaModel | null = null
  let owner: string | null = null
  for (const raw of schema.split(/\r?\n/)) {
    const line = raw.trim()
    const marker = OWNER.exec(line)?.[1] ?? null
    if (line.startsWith('///')) {
      owner = marker ?? owner
      continue
    }
    const opened = MODEL.exec(line)
    const field = FIELD.exec(line)
    if (!model && opened) {
      model = { owner, dbName: opened[1], columns: new Map() }
      models.set(opened[1], model)
    } else if (line === '}') {
      model = null
    } else if (model && line.startsWith('@@map(')) {
      model.dbName = /^@@map\("([^"]+)"\)/.exec(line)?.[1] ?? model.dbName
    } else if (model && field) {
      model.columns.set(field[1], {
        owner: marker ?? owner,
        resettable: !line.includes('@id') && (field[3] === '?' || DATABASE_DEFAULT.test(line)),
        dbName: /@map\("([^"]+)"\)/.exec(line)?.[1] ?? field[1],
      })
    }
    owner = null
  }
  return models
}
