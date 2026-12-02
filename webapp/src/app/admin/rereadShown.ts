/**
 * The admin list routes' page size and cap (`DEFAULT_PAGE_SIZE` / `MAX_PAGE_SIZE` in
 * lib/authz/userDirectory.ts, shared by the users, projects and shares routes). Copied, not
 * imported: that module is server code.
 */
const PAGE_SIZE = 50
const MAX_PAGE_SIZE = 100

/**
 * Reads a cursor-paged admin list again from its first row, as far as the rows on screen
 * (`shown`), at most 100 per request. A row action refreshes its list this way: reading page 1
 * alone dropped every row reached with "Load more", and with the row any dialog still open on it
 * (Reset credentials' one-time link). `limit` is null for the route's own page size, so a first
 * read asks exactly what it always did.
 */
export async function rereadShown<P extends { nextCursor: string | null }, R>(
  shown: number,
  readPage: (cursor: string | null, limit: number | null) => Promise<P>,
  rowsOf: (page: P) => R[],
): Promise<{ last: P; rows: R[] }> {
  const rows: R[] = []
  let cursor: string | null = null
  let last: P
  do {
    const wanted = shown - rows.length
    last = await readPage(cursor, wanted > PAGE_SIZE ? Math.min(MAX_PAGE_SIZE, wanted) : null)
    rows.push(...rowsOf(last))
    cursor = last.nextCursor
  } while (cursor && rows.length < shown)
  return { last, rows }
}
