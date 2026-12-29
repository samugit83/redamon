import { z } from 'zod'
import { RANGE_PATTERN, VERSION_PATTERN } from '@/lib/semver'
import { PLUGIN_ID_RE, RESERVED_PLUGIN_IDS } from '@/lib/plugins/ids'
import { parseWith, type SchemaResult } from '@/lib/plugins/schemas/common'

/** Field shapes the Core schemas share. Patterns rather than refines, so the JSON Schema files carry them. */
const NOT_RESERVED_RE = new RegExp(`^(?!(?:${[...RESERVED_PLUGIN_IDS].join('|')})$)`)

/** One namespace for Sandboxed and Core plugins: an id never means two of them. */
export const corePluginId = z
  .string()
  .regex(PLUGIN_ID_RE, 'must match ^[a-z][a-z0-9-]{1,39}$')
  .regex(NOT_RESERVED_RE, 'is a reserved name')

export const version = z.string().regex(new RegExp(VERSION_PATTERN), 'must be a version x.y.z')
export const range = z.string().regex(new RegExp(RANGE_PATTERN), 'must be a version range')
export const sha256 = z.string().regex(/^[0-9a-f]{64}$/, 'must be 64 lower-case hex characters')

/** A feature, action or check a plugin names. */
export const name = z.string().regex(/^[a-z][a-z0-9_]{1,39}$/, 'must match ^[a-z][a-z0-9_]{1,39}$')

/**
 * A path inside the plugin's folder. No segment starts with a dot, which refuses `..`, `.` and
 * hidden files at once; a leading slash and a backslash match nothing.
 */
export const relativePath = z
  .string()
  .max(200)
  .regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]*(\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$/, 'must be a relative path inside the plugin')

// A refine is lost in the JSON Schema files; the meta puts the same rule there.
export const uniqueList = <T extends z.ZodType>(item: T, max: number) =>
  z
    .array(item)
    .max(max)
    .refine((xs) => new Set(xs.map((x) => JSON.stringify(x))).size === xs.length, { message: 'lists an entry twice' })
    .meta({ uniqueItems: true })

function hasProtoKey(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false
  return Object.hasOwn(value, '__proto__') || Object.values(value).some(hasProtoKey)
}

/**
 * `parseWith` for a contract that refuses every unknown key. zod skips an own `__proto__` key
 * without a word, and the Python readers refuse it like any other.
 */
export function parseStrict<T>(schema: z.ZodType<T>, input: unknown): SchemaResult<T> {
  if (hasProtoKey(input)) return { ok: false, errors: ['(root): holds a __proto__ key'] }
  return parseWith(schema, input)
}
