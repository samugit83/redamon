/** @vitest-environment node */
/**
 * rereadShown (ADM-3): a refresh reads as many rows as are on screen, from the first one, with
 * the route's own page size when that is enough and at most 100 rows a request.
 *
 * Run: npx vitest run --no-file-parallelism src/app/admin/rereadShown.test.ts
 */
import { describe, test, expect, vi } from 'vitest'
import { rereadShown } from './rereadShown'

/** A list of `total` rows, paged by cursor = index of the next row. */
function list(total: number) {
  return vi.fn(async (cursor: string | null, limit: number | null) => {
    const from = cursor ? Number(cursor) : 0
    const to = Math.min(total, from + (limit ?? 50))
    return { rows: Array.from({ length: to - from }, (_, i) => from + i), nextCursor: to < total ? String(to) : null }
  })
}

describe('rereadShown', () => {
  test('nothing on screen yet: one request with the route\'s own page size', async () => {
    const read = list(500)
    const { rows, last } = await rereadShown(0, read, (p) => p.rows)
    expect(read.mock.calls).toEqual([[null, null]])
    expect(rows).toHaveLength(50)
    expect(last.nextCursor).toBe('50')
  })

  test('150 rows on screen: 100, then the route\'s page of 50, and the cursor after them', async () => {
    const read = list(500)
    const { rows, last } = await rereadShown(150, read, (p) => p.rows)
    expect(read.mock.calls).toEqual([[null, 100], ['100', null]])
    expect(rows).toEqual(Array.from({ length: 150 }, (_, i) => i))
    expect(last.nextCursor).toBe('150')
  })

  test('the list shrank below what was shown: it stops at the end', async () => {
    const read = list(60)
    const { rows, last } = await rereadShown(100, read, (p) => p.rows)
    expect(read.mock.calls).toEqual([[null, 100]])
    expect(rows).toHaveLength(60)
    expect(last.nextCursor).toBeNull()
  })
})
