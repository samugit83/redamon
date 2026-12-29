/**
 * InjectionPointTable: status, class and proof in words, the Nuclei twin, the
 * snippet masked and rendered as text, the empty state.
 *
 * Run: npx vitest run src/app/graph/components/RedZoneTables/InjectionPointTable.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, cleanup, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { InjectionPointTable } from './InjectionPointTable'

vi.mock('../MuteNode', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../MuteNode')>()),
  MuteNodeButton: () => <button>mute</button>,
}))

const base = { url: null, engine: '', place: 'value', subtype: '', payload: '', severity: 'info', nuclei: '', updatedAt: null }
const ROWS = [
  { ...base, nodeId: '1', host: '10.0.0.5', path: '/shop/search', injectionClass: 'nosql_injection', engine: 'mongodb',
    proof: 'operator', field: 'brand', position: 'body', method: 'POST', confidence: 0.7, status: 'pending',
    evidenceSnippet: '<img src=x onerror=alert(1)> a@lab.invalid 1234567890', nuclei: 'nosqli-error' },
  { ...base, nodeId: '2', host: '10.0.0.5', path: '/go', injectionClass: 'open_redirect', proof: 'redirected',
    field: 'next', position: 'query', method: 'GET', confidence: 0.9, severity: 'low', status: 'finding', evidenceSnippet: '' },
  { ...base, nodeId: '3', host: '10.0.0.5', path: '/filter', injectionClass: 'query_injection', proof: 'pair', place: 'name',
    field: 'sort', position: 'query', method: 'GET', confidence: 0.6, status: 'confirmed', evidenceSnippet: '' },
]

function wrap(children: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

let body: unknown
beforeEach(() => {
  body = { rows: ROWS, meta: { totalRows: 3, pending: 1 } }
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, status: 200, json: async () => body })))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('InjectionPointTable', () => {
  test('lists every row with its status, class and field in words', async () => {
    render(wrap(<InjectionPointTable projectId="p1" />))
    await waitFor(() => expect(screen.getByText('/shop/search')).toBeTruthy())
    for (const text of ['Pending', 'Finding', 'Confirmed', 'NoSQL injection', 'mongodb', 'brand (body)', 'sort (name, query)',
      'nosqli-error', 'an operator and its opposite got opposite answers']) {
      expect(screen.getByText(text), text).toBeTruthy()
    }
    expect(screen.getByText(/1 pending lead\(s\) · 1 confirmed · 3 total/)).toBeTruthy()
  })

  test('the snippet is masked again and rendered as text, never as HTML', async () => {
    const { container } = render(wrap(<InjectionPointTable projectId="p1" />))
    await waitFor(() => expect(screen.getByText('/shop/search')).toBeTruthy())
    expect(container.querySelector('img')).toBeNull()
    const cell = screen.getByText(/onerror=alert\(1\)/)
    expect(cell.textContent).not.toContain('@lab.invalid')
    expect(cell.textContent).not.toContain('1234567890')
  })

  test('the empty state names where to turn the module on', async () => {
    body = { rows: [], meta: { totalRows: 0, pending: 0 } }
    render(wrap(<InjectionPointTable projectId="p1" />))
    await waitFor(() => expect(screen.getByText(/Enable Injection Point Scan/)).toBeTruthy())
  })
})
