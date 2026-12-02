/**
 * Prisma's own view of the Project columns, read from the DMMF: which exist, their type and their
 * `@default()`. Prisma stays the source of truth for those three, and the alignment tests compare
 * the registry against this rather than against the registry's joined copy, which would make the
 * comparison a tautology.
 *
 * Its own module, apart from registry.ts: the `Prisma` namespace is a value import, and the project
 * form imports registry.ts in the browser, where it would bring Prisma's browser build (which has
 * no DMMF, so these helpers would throw there anyway). Server code and tests only.
 */
import { Prisma } from '@prisma/client'

/** Every Project scalar column Prisma knows about. */
export function prismaColumns(): string[] {
  return Object.keys(Prisma.ProjectScalarFieldEnum)
}

/**
 * column -> its `@default()` value, read from the DMMF.
 *
 * A function default (`cuid()`, `now()`, `autoincrement()`) has no value, so it
 * maps to `undefined`: the column exists and has a default, but not one this
 * layer can compare against a bound.
 */
export function prismaDefaults(): Record<string, unknown> {
  const model = Prisma.dmmf.datamodel.models.find(m => m.name === 'Project')
  if (!model) throw new Error('Prisma DMMF has no Project model')
  const out: Record<string, unknown> = {}
  for (const f of model.fields) {
    if (f.kind !== 'scalar' || !f.hasDefaultValue) continue
    const d = f.default
    if (d !== null && typeof d === 'object' && 'name' in d) continue // cuid(), now(), ...
    out[f.name] = d
  }
  return out
}

/** column -> its Prisma scalar type, list-ness included, read from the DMMF. */
export function prismaTypes(): Record<string, { type: string; isList: boolean }> {
  const model = Prisma.dmmf.datamodel.models.find(m => m.name === 'Project')
  if (!model) throw new Error('Prisma DMMF has no Project model')
  const out: Record<string, { type: string; isList: boolean }> = {}
  for (const f of model.fields) {
    if (f.kind !== 'scalar') continue
    out[f.name] = { type: f.type, isList: f.isList }
  }
  return out
}
