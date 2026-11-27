/**
 * What the Graph page tells the person after a node delete succeeded.
 *
 * The delete can commit and still leave something undone (the RedAmon agent's
 * findings it held could not be re-attached), which the route reports as
 * `warnings` on a 200. Toasting plain success there would hide it.
 */
export type NodeDeleteNotice =
  | { kind: 'success' }
  | { kind: 'warning'; message: string }

export function nodeDeleteNotice(body: unknown): NodeDeleteNotice {
  const warnings = (body as { warnings?: unknown } | null | undefined)?.warnings
  const first = Array.isArray(warnings) ? warnings.find(w => typeof w === 'string' && w.trim()) : undefined
  return typeof first === 'string' ? { kind: 'warning', message: first } : { kind: 'success' }
}

/** The notice from a successful delete's answer. A body that is not JSON is
 *  read as plain success, never thrown: the delete already happened. */
export async function readNodeDeleteNotice(res: Response): Promise<NodeDeleteNotice> {
  return nodeDeleteNotice(await res.json().catch(() => null))
}
