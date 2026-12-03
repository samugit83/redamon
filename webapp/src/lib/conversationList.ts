/**
 * The newest rows GET /api/conversations answers. The history panel and the readers that pick a session
 * from it (the restore, "Open chat") need the recent ones; an unbounded list was polled every 5 s for a
 * badge (API-3). A list this long may have left older sessions out, so a reader that does not find one
 * there asks for it by itself (`&id=` / `&sessionId=`) before concluding it is gone.
 */
export const CONVERSATION_LIST_LIMIT = 200

/** True when `rows` is every conversation the list may answer, not its newest CONVERSATION_LIST_LIMIT. */
export function isWholeConversationList(rows: readonly unknown[]): boolean {
  return rows.length < CONVERSATION_LIST_LIMIT
}
