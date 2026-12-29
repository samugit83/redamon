import coreNames from './coreNames.json'
import { CORE_REMOVAL_REFUSED_WHILE } from './safetyFloor'
import { storedOwnsSchema, type CoreManifest } from './schemas/coreManifest'
import { readMarkers } from './schemaMarkers'

/**
 * What a Core plugin may call its own: "Remove plugin and delete its data" deletes what `owns`
 * names. Whose a table or a column is stands in RedAmon's schema, never in the plugin. The same
 * rules and words as services/core_updater/core_updater/owns.py
 * (tests/fixtures/core_owns_vectors.json).
 */
export type Owns = NonNullable<CoreManifest['owns']>

/** The list as a CorePluginInstall row keeps it; a row without one owns nothing. */
export const parseOwns = (stored: unknown): Owns => storedOwnsSchema.parse(stored ?? {})

/** The folders that hold one folder per project, and that the core can delete from. */
export const PATH_ROOTS: readonly string[] = ['workspace']

type CoreNames = Record<'graphLabels' | 'logGroups' | 'workspaceFolders', readonly string[]>

const foldersOf = (path: string) => path.split('/{project}/')[1].replace(/\/$/, '').toLowerCase().split('/')
const overlap = (a: string[], b: string[]) => a.slice(0, b.length).every((name, i) => name === b[i])

/** What a plugin owns once a version with the list `next` follows one with `kept`: what the older one made is its own still. */
export function joinOwns(kept: Owns, next: Owns): Owns {
  const join = <T>(a: readonly T[] = [], b: readonly T[] = []) =>
    [...new Map([...a, ...b].map((v) => [JSON.stringify(v), v])).values()]
  const keys = [...new Set([...Object.keys(kept), ...Object.keys(next)])] as (keyof Owns)[]
  return Object.fromEntries(keys.map((key) => [key, join<unknown>(kept[key], next[key])])) as Owns
}

/** Without the tables and columns that RedAmon no longer has: what was in them went with them. */
export function ownsStillThere(owns: Owns, schema: string): Owns {
  const models = readMarkers(schema)
  return {
    ...owns,
    ...(owns.models ? { models: owns.models.filter((name) => models.has(name)) } : {}),
    ...(owns.columnResets ? { columnResets: owns.columnResets.filter((r) => models.get(r.model)?.columns.has(r.column)) } : {}),
  }
}

const whose = (owner: string | null) => (owner ? `of ${owner}` : "RedAmon's own")

/** What is wrong with a manifest's `owns` and `removalRefusedWhile`, or null. `others`: every other installed plugin's. */
export function ownsProblem(
  pluginId: string,
  manifest: Pick<CoreManifest, 'owns' | 'removalRefusedWhile'>,
  schema: string,
  others: Readonly<Record<string, Owns>>,
  core: CoreNames = coreNames,
): string | null {
  for (const condition of manifest.removalRefusedWhile ?? []) {
    if (!(CORE_REMOVAL_REFUSED_WHILE as readonly string[]).includes(condition)) {
      return `removalRefusedWhile names ${condition}, which RedAmon has no way to check`
    }
  }
  const owns = manifest.owns ?? {}
  const models = readMarkers(schema)
  for (const name of owns.models ?? []) {
    const model = models.get(name)
    if (!model) return `owns.models names ${name}, which RedAmon does not have`
    if (model.owner !== pluginId) return `owns.models names ${name}, which is ${whose(model.owner)}`
  }
  for (const reset of owns.columnResets ?? []) {
    const name = `${reset.model}.${reset.column}`
    const column = models.get(reset.model)?.columns.get(reset.column)
    if (!column) return `owns.columnResets names ${name}, which RedAmon does not have`
    if (column.owner !== pluginId) return `owns.columnResets names ${name}, which is ${whose(column.owner)}`
    if (!column.resettable) return `owns.columnResets names ${name}, which has no default to go back to`
  }
  for (const path of owns.paths ?? []) {
    if (!PATH_ROOTS.includes(path.split('/{project}/')[0])) return `owns.paths names ${path}, which is not in a folder of a project`
    if (path.includes('..')) return `owns.paths names ${path}, which is not a plain path`
    const folders = foldersOf(path)
    // As a disk that ignores case has it: there, Notes and notes are one folder.
    if (core.workspaceFolders.some((name) => name.toLowerCase() === folders[0])) return `owns.paths names ${path}, in a folder of RedAmon's own`
    for (const [other, theirs] of Object.entries(others)) {
      const taken = theirs.paths?.find((p) => overlap(folders, foldersOf(p)))
      if (taken) return `owns.paths names ${path}, which overlaps with ${taken} of ${other}`
    }
  }
  for (const [key, what] of [['graphLabels', 'label'], ['logGroups', 'log group']] as const) {
    for (const name of owns[key] ?? []) {
      if (core[key].includes(name)) return `owns.${key} names ${name}, a ${what} of RedAmon's own`
      const other = Object.keys(others).find((id) => others[id][key]?.includes(name))
      if (other) return `owns.${key} names ${name}, a ${what} of ${other}`
    }
  }
  return null
}
