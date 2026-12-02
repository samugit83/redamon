import type { GraphLink, GraphNode } from '../../types'

const HTML_ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
}

export const escapeHtml = (value: unknown): string =>
  String(value).replace(/[&<>"']/g, ch => HTML_ESCAPES[ch])

// float-tooltip writes a string label with innerHTML, and node names and types come from
// scanned data (a DNS TXT value, a page title), so every interpolated value is escaped.
// Module-level so the accessors keep one identity across renders.
export const nodeTooltip = (node: object): string => {
  const { name, type } = node as GraphNode
  return `${escapeHtml(name)} (${escapeHtml(type)})`
}

export const linkTooltip = (link: object): string => escapeHtml((link as GraphLink).type)
