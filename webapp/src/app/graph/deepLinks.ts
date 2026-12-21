/**
 * Links into the Graph Map from other pages (Insights v2, plan §5.7), and the
 * parsers the graph page reads them with. The page applies them in its one
 * deep-link effect and then `router.replace`s them away.
 *
 *   /graph?project=<id>&node=<node_id>[&find=<stored id>]
 *       opens the Node Inspector on that node. `node_id` is the display id the
 *       board row carries (Neo4j's integer id, the value the Graph Map keys its
 *       nodes on). An import or a version activation recreates the node with a
 *       new id, so the link is best effort: when it finds nothing, the page
 *       falls back to the finding's stored `id` (`find`).
 *
 *   /graph?project=<id>&table=triage&disposition=&tier=&q=&finding=[&label=]
 *       opens the Priority Board with its filters set and, with `finding`, that
 *       finding's detail panel.
 *
 *   /graph?project=<id>&chat=<session id>
 *       opens the AI drawer on that chat, when it is one of the viewer's own.
 *
 *   /graph/agent?project=<id>[&session=<session id>]
 *       the agent's full-screen tab on that chat (one of the viewer's own), or on
 *       a new one: the chat and its Workspace, nothing of the graph.
 *
 * Every value is validated: an unknown disposition or tier is dropped, never
 * passed on as a filter that matches nothing.
 */
import { DISPOSITIONS, type Disposition } from '@/lib/triage/disposition'
import { TIER_ORDER, type TriageTier } from '@/lib/triage/layers'
import { isWsSessionId } from '@/lib/wsTicket'

const MAX = 200
const NODE_ID = /^\d{1,20}$/

function text(v: string | null | undefined): string | null {
  if (v == null) return null
  const t = v.trim()
  return t ? t.slice(0, MAX) : null
}

export function graphNodeHref(projectId: string, nodeId: string | null | undefined, storedId?: string | null): string {
  const p = new URLSearchParams({ project: projectId })
  if (nodeId && NODE_ID.test(nodeId)) p.set('node', nodeId)
  const find = text(storedId)
  if (find) p.set('find', find)
  return `/graph?${p.toString()}`
}

export interface NodeDeepLink {
  /** The display id to select; null when only the stored id was given. */
  node: string | null
  /** The finding's stored `id`, searched when the display id finds nothing. */
  find: string | null
}

export function parseNodeDeepLink(params: URLSearchParams): NodeDeepLink | null {
  const raw = params.get('node')
  const node = raw && NODE_ID.test(raw) ? raw : null
  const find = text(params.get('find'))
  return node || find ? { node, find } : null
}

/**
 * The node a link names: its display id first, else the finding's stored id
 * (`id`, or `finding_id` for a MalPackageFinding). Undefined when neither is in
 * the loaded graph: the node was muted, removed, or recreated under a new id.
 */
export function findLinkedNode<N extends { id: string; properties?: Record<string, unknown> }>(
  nodes: readonly N[], link: NodeDeepLink,
): N | undefined {
  const byId = link.node ? nodes.find(n => n.id === link.node) : undefined
  if (byId) return byId
  return link.find ? nodes.find(n => n.properties?.id === link.find || n.properties?.finding_id === link.find) : undefined
}

export interface BoardDeepLink {
  disposition: Disposition | null
  tier: TriageTier | null
  q: string | null
  /** A finding's stored id, whose detail panel opens. */
  finding: string | null
  /** The finding's label, when its id is shared by two labels. */
  label: string | null
}

export function priorityBoardHref(projectId: string, filters: Partial<BoardDeepLink> = {}): string {
  const p = new URLSearchParams({ project: projectId, table: 'triage' })
  if (filters.disposition && (DISPOSITIONS as readonly string[]).includes(filters.disposition)) p.set('disposition', filters.disposition)
  if (filters.tier && TIER_ORDER.includes(filters.tier)) p.set('tier', filters.tier)
  const q = text(filters.q)
  if (q) p.set('q', q)
  const finding = text(filters.finding)
  if (finding) p.set('finding', finding)
  const label = text(filters.label)
  if (finding && label) p.set('label', label)
  return `/graph?${p.toString()}`
}

/** The board's deep-link filters, or null when the link carries none. */
export function parseBoardDeepLink(params: URLSearchParams): BoardDeepLink | null {
  const d = params.get('disposition')
  const t = params.get('tier')
  const link: BoardDeepLink = {
    disposition: d && (DISPOSITIONS as readonly string[]).includes(d) ? (d as Disposition) : null,
    tier: t && TIER_ORDER.includes(t as TriageTier) ? (t as TriageTier) : null,
    q: text(params.get('q')),
    finding: text(params.get('finding')),
    label: text(params.get('label')),
  }
  return link.disposition || link.tier || link.q || link.finding ? link : null
}

/** A chat's link: the graph page opens the AI drawer on it (a chat of the viewer's own). */
export function chatDeepLinkHref(projectId: string, sessionId: string): string {
  return `/graph?${new URLSearchParams({ project: projectId, chat: sessionId }).toString()}`
}

/** The session id a chat link names, or null when it names none a socket would accept. */
export function parseChatDeepLink(params: URLSearchParams): string | null {
  const chat = params.get('chat')
  return isWsSessionId(chat) ? chat : null
}

/** The agent's full-screen tab: `sessionId` opens that chat of the viewer's, none a new one. */
export function agentTabHref(projectId: string, sessionId?: string | null): string {
  const p = new URLSearchParams({ project: projectId })
  if (sessionId && isWsSessionId(sessionId)) p.set('session', sessionId)
  return `/graph/agent?${p.toString()}`
}

/** The session id the full-screen tab's link names, or null when it names none a socket would accept. */
export function parseAgentTabSession(params: URLSearchParams): string | null {
  const session = params.get('session')
  return isWsSessionId(session) ? session : null
}
