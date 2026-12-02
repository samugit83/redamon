/**
 * A write made in this tab whose effect lands on project rows on the server, by a writer that does
 * not hold the rows it changed: deleting an LLM provider (clears `jevProviderId`), deleting a user
 * skill or saving a proposal as one (rewrite `attackSkillConfig`), deleting a preset (clears its
 * badge), activating a version (its hold moves `updatedAt`). Each moves `updatedAt`, so the summary
 * ProjectProvider holds is stale after it: the graph header's next single-field save would be
 * refused as someone else's change, and the drawer's tool-confirmation badge could be wrong.
 *
 * A writer that announces the row it saved uses `announceProjectWrite` instead (projectVersion.ts).
 * A writer that knows the one project it changed names it, and the provider reads that project again
 * at once when it is the one held; without a name, the summary held is read again at the next
 * navigation. Writes from outside the tab (MCP, another tab, a collaborator) are caught by the
 * provider's own age limit instead.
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
