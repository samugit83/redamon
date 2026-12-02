/**
 * Intl formatters shared by every render.
 *
 * Building an `Intl.DateTimeFormat` costs far more than formatting with one, and
 * `toLocaleString(undefined, options)` builds a new one on every call (V8 caches only the call
 * without options), so a table formatting a date per cell paid that per cell per render. One
 * instance per option set is kept here, in the runtime's default locale, which is what
 * `toLocaleString(undefined, ...)` used.
 */

const dateTimeFormats = new Map<string, Intl.DateTimeFormat>()

/** The one `Intl.DateTimeFormat` for these options. */
export function dateTimeFormat(options: Intl.DateTimeFormatOptions = {}): Intl.DateTimeFormat {
  const key = JSON.stringify(options)
  let format = dateTimeFormats.get(key)
  if (!format) {
    format = new Intl.DateTimeFormat(undefined, options)
    dateTimeFormats.set(key, format)
  }
  return format
}

export const MEDIUM_DATE_TIME: Intl.DateTimeFormatOptions = { dateStyle: 'medium', timeStyle: 'medium' }

/**
 * A date and time as `toLocaleString(undefined, options)` writes it, through the shared
 * formatter. An unparseable value reads "Invalid Date", as it did there; `format` itself would
 * throw.
 */
export function formatDateTime(value: string | number | Date, options: Intl.DateTimeFormatOptions = MEDIUM_DATE_TIME): string {
  const date = value instanceof Date ? value : new Date(value)
  return Number.isNaN(date.getTime()) ? 'Invalid Date' : dateTimeFormat(options).format(date)
}
