import { readFileSync } from 'node:fs'
import path from 'node:path'

import { readMarkers } from '../schemaMarkers'

const SCHEMA = path.join(__dirname, '../../../../prisma/schema.prisma')

/** The columns of Project that a Core plugin owns, which only that plugin's registry describes. */
export function pluginColumns(schema = readFileSync(SCHEMA, 'utf8')): ReadonlySet<string> {
  const columns = readMarkers(schema).get('Project')?.columns ?? new Map()
  return new Set([...columns].filter(([, column]) => column.owner).map(([name]) => name))
}

/** `columns` without a Core plugin's: the ones RedAmon's own registry has to describe. */
export function ownColumns(columns: string[], schema?: string): string[] {
  const theirs = pluginColumns(schema)
  return columns.filter((name) => !theirs.has(name))
}
