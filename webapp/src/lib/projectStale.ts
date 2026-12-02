/**
 * A write made in this tab whose effect lands on project rows on the server, by a writer that does
 * not hold the rows it changed: deleting an LLM provider (clears `jevProviderId`), deleting a user
 * skill or saving a proposal as one (rewrite `attackSkillConfig`), deleting a preset (clears its
 * badge), activating a version (its hold moves `updatedAt`). Each moves `updatedAt`, so the cached
 * project row (`projectKeys.row`, which ProjectProvider's summary and the settings form read) is
 * stale after it: the graph header's next single-field save would be refused as someone else's
 * change, and the drawer's tool-confirmation badge could be wrong.
 *
 * A writer that announces the row it saved uses `announceProjectWrite` instead (projectVersion.ts).
 * ProjectProvider turns a mark into an invalidation: a writer that knows the one project it changed
 * names it, and that row is read again at once when a page shows it; without a name, every cached
 * row is read again at its next navigation or mount. Writes from outside the tab (MCP, another tab,
 * a collaborator) are caught by the row's own age limit instead (the Project query class).
 */
type Listener = (projectId: string | null) => void

const listeners = new Set<Listener>()

export function markProjectsStale(projectId?: string | null): void {
  for (const listener of [...listeners]) listener(projectId || null)
}

/** Subscribe to stale marks. Returns the unsubscribe function. */
export function onProjectsStale(listener: Listener): () => void {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}
