import { PROJECT_SCALAR_COLUMNS } from '@/lib/projectColumns'

/**
 * `?fields=` on GET /api/projects/[id]: a browser reader that needs a few columns asks for them by
 * name. The selection is made from the answer the reader would get whole, after its read view, so
 * it can only narrow it: a column the view withholds (a `share: secret` one, for a non-owner) is
 * absent whether it is asked for or not, exactly as in the whole answer.
 */

/** Keys the GET adds beside the row's columns. */
const DERIVED_KEYS = ['user', 'authProfile', 'scopeGroups', 'myAccess', 'tradecraftOff'] as const

/** The RoE document is served by /roe/download only, so it is never a field of this read. */
const NEVER_SERVED = new Set(['roeDocumentData'])

export const PROJECT_READ_FIELDS: ReadonlySet<string> = new Set(
  [...PROJECT_SCALAR_COLUMNS, ...DERIVED_KEYS].filter((k) => !NEVER_SERVED.has(k)),
)

const MAX_FIELDS = 200
const FIELD_NAME = /^[A-Za-z][A-Za-z0-9_]{0,63}$/

export type FieldsParam =
  | { ok: true; fields: ReadonlySet<string> | null }
  | { ok: false; error: string; code: 'invalid_fields' | 'unknown_fields'; unknown?: string[] }

/**
 * The names `?fields=` asks for (comma-separated), or null when the parameter is absent. A name
 * that is not a column of the project or a key the GET adds is refused (400 `unknown_fields`), so a
 * misspelt name fails at once instead of reading as an empty value.
 */
export function parseFieldsParam(params: URLSearchParams): FieldsParam {
  const raw = params.getAll('fields')
  if (raw.length === 0) return { ok: true, fields: null }
  const names = raw.flatMap((v) => v.split(',')).map((s) => s.trim()).filter(Boolean)
  if (names.length === 0 || names.length > MAX_FIELDS || !names.every((n) => FIELD_NAME.test(n))) {
    return { ok: false, code: 'invalid_fields', error: `fields must list 1 to ${MAX_FIELDS} field names, separated by commas.` }
  }
  const unknown = [...new Set(names.filter((n) => !PROJECT_READ_FIELDS.has(n)))]
  if (unknown.length) {
    return { ok: false, code: 'unknown_fields', error: 'fields names a field the project read does not have.', unknown }
  }
  return { ok: true, fields: new Set(names) }
}

/** The keys of `answer` that `fields` names, in the answer's own order. */
export function selectFields<T extends object>(answer: T, fields: ReadonlySet<string>): Partial<T> {
  return Object.fromEntries(Object.entries(answer).filter(([key]) => fields.has(key))) as Partial<T>
}
