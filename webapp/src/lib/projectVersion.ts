/**
 * The project row's `updatedAt` as the settings form last saw it written.
 *
 * The form's full save is a compare-and-swap on that value: PUT
 * /api/projects/[id] refuses a body whose `updatedAt` is stale, which is what
 * stops a form left open from reverting a change an MCP agent made meanwhile.
 * So every write the form ITSELF causes must move the value forward, or the
 * next save reads the form's own write as someone else's and refuses it.
 *
 * The form's own PUTs return the row and are adopted where they are made. The
 * file-upload sections write the row through their own endpoints from deep
 * inside the form, so they announce the new value here instead of being
 * threaded a callback through every view that renders them.
 *
 * ProjectProvider listens too: the header and /graph hold a summary of the row
 * (the RoE limits, tool confirmation, stealth, the version the graph header
 * saves with) that a navigation no longer reads again. A writer that has the
 * row its save answered passes it, and the summary is patched from it; one
 * without makes the provider read the row again.
 *
 * The React Query cache listens to every project (`onAnyProjectWrite`, mounted
 * once by QueryProvider through useProjectWriteSync), so a writer announces
 * here and never touches `projectKeys.row` itself.
 */
/** `row`: the whole row the write answered, when the writer has it. */
type Listener = (updatedAt: string, row?: Record<string, unknown>) => void
/** A listener to every project's writes. */
type AnyListener = (projectId: string, updatedAt: string, row?: Record<string, unknown>) => void

/** The PUT's 409 when the form's `updatedAt` is stale. */
export const STALE_SAVE_MESSAGE =
  'This project changed since you opened it (possibly by an MCP agent). ' +
  'Reload to see the current settings.'

const listeners = new Map<string, Set<Listener>>()
const anyListeners = new Set<AnyListener>()

/** A row's `updatedAt` as the ISO string the form sends back, or null. */
export function versionOf(value: unknown): string | null {
  if (typeof value === 'string' && !Number.isNaN(Date.parse(value))) return value
  if (value instanceof Date && !Number.isNaN(value.getTime())) return value.toISOString()
  return null
}

/**
 * Tell the open settings form and the header of `projectId` that the row was written. `row` is the
 * whole row the write answered (a PUT's answer), never a partial one: the header's summary is
 * rebuilt from it.
 */
export function announceProjectWrite(
  projectId: string | null | undefined,
  updatedAt: unknown,
  row?: Record<string, unknown> | null,
): void {
  const version = versionOf(updatedAt)
  if (!projectId || !version) return
  const whole = row && typeof row === 'object' && versionOf(row.updatedAt) === version ? row : undefined
  // The cache first: a project listener that reads the row from it then sees this write.
  for (const listener of [...anyListeners]) {
    if (whole) listener(projectId, version, whole)
    else listener(projectId, version)
  }
  for (const listener of [...(listeners.get(projectId) ?? [])]) {
    if (whole) listener(version, whole)
    else listener(version)
  }
}

/** True when `announced` is a later write than `held` (a summary without a version is behind any). */
export function isNewerVersion(announced: string, held: string | null | undefined): boolean {
  const was = Date.parse(held ?? '')
  return Number.isNaN(was) || Date.parse(announced) > was
}

/** Subscribe to writes of `projectId`. Returns the unsubscribe function. */
export function onProjectWrite(projectId: string, listener: Listener): () => void {
  let set = listeners.get(projectId)
  if (!set) {
    set = new Set()
    listeners.set(projectId, set)
  }
  set.add(listener)
  return () => {
    set!.delete(listener)
    if (set!.size === 0) listeners.delete(projectId)
  }
}

/** Subscribe to the writes of every project. Returns the unsubscribe function. */
export function onAnyProjectWrite(listener: AnyListener): () => void {
  anyListeners.add(listener)
  return () => { anyListeners.delete(listener) }
}
