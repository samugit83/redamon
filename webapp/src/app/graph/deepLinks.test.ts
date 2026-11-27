/** @vitest-environment node */
/**
 * The Graph Map deep links Insights builds (plan §5.7): a link round-trips
 * through the parser the graph page reads it with, and an unknown value is
 * dropped rather than becoming a filter that matches nothing.
 */
import { describe, test, expect } from 'vitest'
import {
  chatDeepLinkHref, findLinkedNode, graphNodeHref, parseBoardDeepLink, parseChatDeepLink, parseNodeDeepLink, priorityBoardHref,
} from './deepLinks'

const params = (href: string) => new URL(href, 'http://localhost').searchParams

describe('the exact node link', () => {
  test('carries the display id and the stored id to fall back on', () => {
    const href = graphNodeHref('p1', '4127', 'nuclei-cve-2099-0001')
    expect(href).toBe('/graph?project=p1&node=4127&find=nuclei-cve-2099-0001')
    expect(parseNodeDeepLink(params(href))).toEqual({ node: '4127', find: 'nuclei-cve-2099-0001' })
  })

  test('a display id that is not an integer is dropped; the stored id still works', () => {
    expect(graphNodeHref('p1', '4:abc:12', 'f-1')).toBe('/graph?project=p1&find=f-1')
    expect(parseNodeDeepLink(params('/graph?project=p1&node=1%20OR%201'))).toBeNull()
    expect(parseNodeDeepLink(params('/graph?project=p1&node=x&find=f'))).toEqual({ node: null, find: 'f' })
  })

  test('no node, no link', () => {
    expect(parseNodeDeepLink(params('/graph?project=p1'))).toBeNull()
  })
})

describe('the Priority Board filter link', () => {
  test('round trip with every filter', () => {
    const href = priorityBoardHref('p1', { disposition: 'candidate', tier: 'T2', q: 'admin', finding: 'f-9', label: 'Secret' })
    expect(href).toBe('/graph?project=p1&table=triage&disposition=candidate&tier=T2&q=admin&finding=f-9&label=Secret')
    expect(parseBoardDeepLink(params(href))).toEqual({ disposition: 'candidate', tier: 'T2', q: 'admin', finding: 'f-9', label: 'Secret' })
  })

  test('the plain board link carries the table only', () => {
    expect(priorityBoardHref('p1')).toBe('/graph?project=p1&table=triage')
    expect(parseBoardDeepLink(params('/graph?project=p1&table=triage'))).toBeNull()
  })

  test('an unknown disposition or tier is dropped', () => {
    expect(parseBoardDeepLink(params('/graph?table=triage&disposition=all&tier=T7&q=x'))).toEqual({
      disposition: null, tier: null, q: 'x', finding: null, label: null,
    })
    expect(priorityBoardHref('p1', { disposition: 'all' as never, tier: 'T9' as never })).toBe('/graph?project=p1&table=triage')
  })

  test('a label rides only with a finding', () => {
    expect(priorityBoardHref('p1', { label: 'Secret' })).toBe('/graph?project=p1&table=triage')
  })
})

describe('findLinkedNode', () => {
  const nodes = [
    { id: '11', properties: { id: 'nuclei-a' } },
    { id: '12', properties: { finding_id: 'MAL-2099-1' } },
  ]

  test('the display id wins', () => {
    expect(findLinkedNode(nodes, { node: '11', find: 'MAL-2099-1' })?.id).toBe('11')
  })

  test('a recreated node is found by its stored id, a malicious package by finding_id', () => {
    expect(findLinkedNode(nodes, { node: '999', find: 'nuclei-a' })?.id).toBe('11')
    expect(findLinkedNode(nodes, { node: null, find: 'MAL-2099-1' })?.id).toBe('12')
  })

  test('nothing found is undefined, never another node', () => {
    expect(findLinkedNode(nodes, { node: '999', find: 'gone' })).toBeUndefined()
  })
})

describe('the chat link', () => {
  test('names the project and the session, and reads back the session', () => {
    const href = chatDeepLinkHref('p1', 'session-1')
    expect(href).toBe('/graph?project=p1&chat=session-1')
    expect(parseChatDeepLink(new URLSearchParams(href.split('?')[1]))).toBe('session-1')
  })

  test('a session id a socket would refuse is no link', () => {
    expect(parseChatDeepLink(new URLSearchParams('chat='))).toBeNull()
    expect(parseChatDeepLink(new URLSearchParams(`chat=${'x'.repeat(201)}`))).toBeNull()
    expect(parseChatDeepLink(new URLSearchParams('chat=a%0Ab'))).toBeNull()
    expect(parseChatDeepLink(new URLSearchParams('project=p1'))).toBeNull()
  })
})
