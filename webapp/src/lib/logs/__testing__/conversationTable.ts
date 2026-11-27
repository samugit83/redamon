/**
 * A `conversation` table double for the log tests: `findMany` evaluates the Prisma `where` that
 * readableConversationsWhere builds (and the route key narrowing joins.ts adds) against rows held in
 * memory, so a test exercises the real predicate instead of a stubbed answer, and answers only the
 * fields its `select` names, so a column the code did not select reads as absent. A where clause of
 * any other shape throws: a change to the predicate fails the tests instead of passing them unread.
 */
import { vi } from 'vitest'

export interface ConversationRow {
  id: string
  projectId: string
  userId: string
  sessionId: string
  title: string
  agentRunning: boolean
  createdAt: Date
  /** The author shared it with the project. */
  shared: boolean
  user: { name: string | null; email: string }
  /** Reassigned from a deleted account: its id and its name as it was. */
  formerAuthorId: string | null
  formerAuthorLabel: string | null
}

type Where = Record<string, unknown>

export function matches(row: ConversationRow, where: Where): boolean {
  for (const [key, value] of Object.entries(where)) {
    if (key === 'AND') {
      if (!(value as Where[]).every((w) => matches(row, w))) return false
    } else if (key === 'OR') {
      if (!(value as Where[]).some((w) => matches(row, w))) return false
    } else if (key === 'share') {
      if (JSON.stringify(value) !== '{"isNot":null}') throw new Error(`unexpected share filter ${JSON.stringify(value)}`)
      if (!row.shared) return false
    } else if (key === 'projectId' || key === 'userId' || key === 'sessionId') {
      if (value && typeof value === 'object') {
        const ops = Object.keys(value)
        if (ops.length !== 1 || ops[0] !== 'in') throw new Error(`unexpected ${key} filter ${JSON.stringify(value)}`)
        if (!((value as { in: unknown[] }).in).includes(row[key])) return false
      } else if (row[key] !== value) {
        return false
      }
    } else {
      throw new Error(`unexpected conversation filter key ${key}`)
    }
  }
  return true
}

export function conversation(fields: Partial<ConversationRow> & Pick<ConversationRow, 'id' | 'userId' | 'sessionId'>): ConversationRow {
  return {
    projectId: 'p1', title: '', agentRunning: false, createdAt: new Date('2026-11-20T10:00:00Z'), shared: false,
    formerAuthorId: null, formerAuthorLabel: null,
    user: { name: `${fields.userId} name`, email: `${fields.userId}@example.test` },
    ...fields,
  }
}

function picked(row: ConversationRow, select: Record<string, unknown> | undefined): Partial<ConversationRow> {
  if (!select) return row
  return Object.fromEntries(Object.keys(select).filter((k) => select[k]).map((k) => [k, row[k as keyof ConversationRow]]))
}

/** The double: `findMany({where, select})` over `rows` (read at call time, so a test may change them). */
export function conversationTable(rows: () => ConversationRow[]) {
  return {
    findMany: vi.fn(async ({ where, select }: { where: Where; select?: Record<string, unknown> }) =>
      rows().filter((r) => matches(r, where)).map((r) => picked(r, select))),
  }
}
