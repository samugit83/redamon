/**
 * Param Matrix names the RedAmon agent's own findings "RedAmon agent", never a
 * bare `agent` that reads like a lead or an external agent; the search, the
 * Source filter and the export read the same words. Other sources show as stored.
 *
 * Run: npx vitest run src/app/graph/components/RedZoneTables/ParamMatrixTable.sourceLabel.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, waitFor, fireEvent, cleanup } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createElement, type ReactNode } from 'react'
import { ParamMatrixTable, withSourceLabels } from './ParamMatrixTable'

const row = (over: Record<string, unknown>) => ({
  nodeId: '1', paramName: 'id', position: 'query', endpointPath: '/orders', endpointMethod: 'GET', endpointFullUrl: null,
  baseUrl: 'https://app.example.test', subdomain: 'app.example.test', paramType: null, paramCategory: null,
  isInjectable: false, sampleValue: null, vulnId: 'v-1', vulnName: 'SQL injection in id', vulnSeverity: 'high',
  vulnSource: 'agent', templateId: null, matcherName: null, extractorName: null, fuzzingMethod: null, fuzzingPosition: null,
  matchedAt: null, cvssScore: null, updatedAt: null, ...over,
})

afterEach(() => { cleanup(); vi.restoreAllMocks() })

describe('the source in words', () => {
  test('agent becomes "RedAmon agent"; a scanner source and a missing one stay', () => {
    const rows = withSourceLabels([row({}), row({ vulnSource: 'nuclei' }), row({ vulnSource: null })])
    expect(rows.map(r => r.vulnSource)).toEqual(['RedAmon agent', 'nuclei', null])
  })

  test('the table\'s search finds the agent\'s rows by "RedAmon agent"', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const body = String(url).startsWith('/api/analytics/redzone/paramMatrix')
        ? { rows: [row({ nodeId: '1' }), row({ nodeId: '2', vulnId: 'v-2', vulnName: 'Reflected XSS', vulnSource: 'nuclei' })], meta: {} }
        : {}
      return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })
    }))
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
    const wrapper = ({ children }: { children: ReactNode }) => createElement(QueryClientProvider, { client }, children)
    const { container } = render(createElement(ParamMatrixTable, { projectId: 'proj-1' }), { wrapper })
    await waitFor(() => expect(container.querySelectorAll('tbody tr').length).toBe(2))
    fireEvent.change(screen.getByLabelText(/^Search /), { target: { value: 'RedAmon agent' } })
    await waitFor(() => expect(container.querySelectorAll('tbody tr').length).toBe(1))
    expect(screen.getByText('SQL injection in id')).toBeTruthy()
  })
})
