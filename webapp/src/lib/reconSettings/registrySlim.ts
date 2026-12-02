/**
 * The settings registry the browser loads: registry.ts's queries over registry.slim.json, the full
 * registry without its prose (scripts/gen-registry-slim.mjs writes it; its test fails when it is
 * stale). Every column and tool is here, with every property the rules and inputs read: only a
 * field's `meaning` (kept for the columns a RegistryFields block shows it under), a tool's
 * `description` and `footguns`, and the runtime-only keys are left out.
 *
 * For the browser: registry.ts's JSON is about 75 KB gzipped, this one 33 KB. Server code keeps
 * registry.ts, the one with the prose. Client code moves to it all at once, never module by module,
 * or a page loads both: the modules still on registry.ts are listed, with what holds each back, in
 * components/projects/ProjectForm/clientImports.test.ts (FULL_REGISTRY_IMPORTERS).
 */
import type { RegistryField, RegistryTool } from './registry'
import slimJson from './registry.slim.json'

export type SlimField = Omit<RegistryField, 'meaning'> & {
  /** Only for the columns a RegistryFields block renders. */
  meaning?: string
}
export type SlimTool = Omit<RegistryTool, 'description' | 'footguns'>
export type SlimNamedField = SlimField & { key: string }

interface SlimRegistry {
  version: number
  fields: Record<string, SlimField>
  tools: Record<string, SlimTool>
}

const REGISTRY = slimJson as unknown as SlimRegistry

const own = (obj: object, key: string) => Object.prototype.hasOwnProperty.call(obj, key)

export function fieldsWhere(pred: (f: SlimField, key: string) => boolean): SlimNamedField[] {
  const out: SlimNamedField[] = []
  for (const key of Object.keys(REGISTRY.fields).sort()) {
    const f = REGISTRY.fields[key]
    if (pred(f, key)) out.push({ key, ...f })
  }
  return out
}

export function field(key: string): SlimField | undefined {
  return own(REGISTRY.fields, key) ? REGISTRY.fields[key] : undefined
}

export function fieldKeys(): string[] {
  return Object.keys(REGISTRY.fields).sort()
}

export function tool(id: string): SlimTool | undefined {
  return own(REGISTRY.tools, id) ? REGISTRY.tools[id] : undefined
}

/** The columns that stay the owner's when the project is shared (registry.ts shareSecretFields). */
export function shareSecretFields(): SlimNamedField[] {
  return fieldsWhere(f => f.share === 'secret')
}
