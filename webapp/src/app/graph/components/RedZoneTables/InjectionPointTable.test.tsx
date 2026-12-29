/**
 * InjectionPointTable: status, class and proof in words, the Nuclei twin, the
 * snippet masked and rendered as text, the list of posted pages, the empty states.
 *
 * Run: npx vitest run src/app/graph/components/RedZoneTables/InjectionPointTable.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, cleanup, waitFor, fireEvent } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { InjectionPointTable } from './InjectionPointTable'

vi.mock('../MuteNode', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../MuteNode')>()),
  MuteNodeButton: () => <button>mute</button>,
}))

const base = { url: null, engine: '', place: 'value', subtype: '', payload: '', severity: 'info', nuclei: '', jevFetch: null, updatedAt: null }
const ROWS = [
  { ...base, nodeId: '1', host: '10.0.0.5', path: '/shop/search', injectionClass: 'nosql_injection', engine: 'mongodb',
    proof: 'operator', field: 'brand', position: 'body', method: 'POST', confidence: 0.7, status: 'pending',
    evidenceSnippet: '<img src=x onerror=alert(1)> a@lab.invalid 1234567890', nuclei: 'nosqli-error' },
  { ...base, nodeId: '2', host: '10.0.0.5', path: '/go', injectionClass: 'open_redirect', proof: 'redirected',
    field: 'next', position: 'query', method: 'GET', confidence: 0.9, severity: 'low', status: 'finding', evidenceSnippet: '' },
  { ...base, nodeId: '3', host: '10.0.0.5', path: '/filter', injectionClass: 'query_injection', proof: 'pair', place: 'name',
    field: 'sort', position: 'query', method: 'GET', confidence: 0.6, status: 'confirmed', evidenceSnippet: '' },
  { ...base, nodeId: '4', host: '10.0.0.5', path: '/hook', injectionClass: 'ssrf', proof: 'name_only', jevFetch: 82,
    field: 'callback_url', position: 'body', method: 'POST', confidence: 0.3, status: 'confirmed', evidenceSnippet: '' },
]

const POSTED = [
  { nodeId: '7', baseUrl: 'http://10.0.0.5:9111', path: '/contact', postsSent: 40,
    firstAt: '2026-01-02T03:04:05.000+00:00', updatedAt: '2026-01-02T03:05:00.000+00:00' },
  { nodeId: '8', baseUrl: 'http://10.0.0.5:9111', path: '/shop/filter', postsSent: 12,
    firstAt: '2026-01-02T03:06:00.000+00:00', updatedAt: '2026-01-02T03:07:00.000+00:00' },
]

function wrap(children: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

let body: unknown
beforeEach(() => {
  body = { sheets: { leads: ROWS, formTests: POSTED }, meta: {} }
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, status: 200, json: async () => body })))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('InjectionPointTable', () => {
  test('lists every row with its status, class and field in words', async () => {
    render(wrap(<InjectionPointTable projectId="p1" />))
    await waitFor(() => expect(screen.getByText('/shop/search')).toBeTruthy())
    for (const text of ['Pending', 'Finding', 'Confirmed', 'NoSQL injection', 'mongodb', 'brand (body)', 'sort (name, query)',
      'nosqli-error', 'an operator and its opposite got opposite answers']) {
      expect(screen.getAllByText(text).length, text).toBeGreaterThan(0)
    }
    expect(screen.getByText(/1 pending lead\(s\) · 2 confirmed · 4 total/)).toBeTruthy()
  })

  test("Jev's number stands on the SSRF lead it was asked about, and nowhere else", async () => {
    render(wrap(<InjectionPointTable projectId="p1" />))
    await waitFor(() => expect(screen.getByText('/hook')).toBeTruthy())
    const headers = screen.getAllByRole('columnheader').map(th => th.textContent)
    const column = headers.indexOf('Server fetch (Jev)')
    const cells = screen.getAllByRole('row').slice(1).map(row => row.querySelectorAll('td')[column].textContent)
    expect(cells.filter(text => text === '82')).toHaveLength(1)
    expect(new Set(cells).size).toBe(2)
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
    body = { sheets: { leads: [], formTests: [] }, meta: {} }
    render(wrap(<InjectionPointTable projectId="p1" />))
    await waitFor(() => expect(screen.getByText(/Enable Injection Point Scan/)).toBeTruthy())
    fireEvent.click(screen.getByRole('button', { name: /Form tests/ }))
    expect(screen.getByText(/No page received a POST/)).toBeTruthy()
  })

  test('the pages that received a POST, with what the owner has to know', async () => {
    render(wrap(<InjectionPointTable projectId="p1" />))
    await waitFor(() => expect(screen.getByText('/shop/search')).toBeTruthy())
    expect(screen.queryByText(/may have created records/)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /Form tests \(2\)/ }))
    expect(screen.getByText(/may have created records or sent emails. Give this list to the target's owner/)).toBeTruthy()
    for (const text of ['/contact', '40', '2026-01-02 03:04:05', '2026-01-02 03:05:00', '/shop/filter']) {
      expect(screen.getByText(text), text).toBeTruthy()
    }
    expect(screen.getByText(/52 POST request\(s\) on 2 page\(s\)/)).toBeTruthy()
    expect(screen.queryByText('Pending')).toBeNull()
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'contact' } })
    expect(screen.queryByText('/shop/filter')).toBeNull()
  })
})
