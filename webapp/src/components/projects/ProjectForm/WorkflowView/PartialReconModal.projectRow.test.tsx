/**
 * The partial-recon modal reads the SAVED project from the row the settings page already holds
 * (P2-2, PROJ-16's read half): opening it on a fresh row sends no project read, and its hostname
 * policy is that row's, not the open form's. A row older than 60 s is read again on open.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/WorkflowView/PartialReconModal.projectRow.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

import { PartialReconModal } from './PartialReconModal'
import { projectKeys, STALE_TIME } from '@/lib/queryKeys'

const GRAPH = {
  domain: 'ip-targets.p1', domains: ['ip-targets.p1'], existing_subdomains: [], existing_subdomains_count: 0,
  existing_ips_count: 1, existing_ports_count: 2, existing_baseurls: [], existing_baseurls_count: 0,
  existing_endpoints_count: 0, source: 'graph',
}

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

function open(client: QueryClient, server: Record<string, unknown>) {
  const calls: string[] = []
  vi.stubGlobal('fetch', vi.fn((url: string) => {
    calls.push(url)
    if (url.includes('/ip-hostnames')) {
      return Promise.resolve(new Response(JSON.stringify({ mode: 'record_filter', totals: { recorded: 0, found: 0 } }), { status: 200 }))
    }
    if (url === '/api/projects/p1') return Promise.resolve(new Response(JSON.stringify(server), { status: 200 }))
    return Promise.resolve(new Response(JSON.stringify(url.includes('/graph-inputs/') ? GRAPH : {}), { status: 200 }))
  }))
  render(
    <QueryClientProvider client={client}>
      <PartialReconModal isOpen toolId="Httpx" onClose={vi.fn()} onConfirm={vi.fn()}
        projectId="p1" targetDomain="" userId="u1" ipTargets={['203.0.113.10']} />
    </QueryClientProvider>,
  )
  return calls
}

describe('the saved project row', () => {
  test('fresh in the cache: no project read, and the policy is the cached row\'s', async () => {
    const client = new QueryClient()
    client.setQueryData(projectKeys.row('p1'), { id: 'p1', ipHostnameMode: 'ip_only', updatedAt: '2026-10-12T10:00:00.000Z' })
    const calls = open(client, { id: 'p1', ipHostnameMode: 'scan_all' })
    await waitFor(() => expect(screen.getByTestId('partial-recon-ip-names-off')).toHaveTextContent('set to IP only'))
    expect(calls).toContain('/api/recon/p1/graph-inputs/Httpx')
    expect(calls).not.toContain('/api/projects/p1')
  })

  test('older than the Project class: read again on open, and the server\'s policy shows', async () => {
    const client = new QueryClient()
    client.setQueryData(projectKeys.row('p1'), { id: 'p1', ipHostnameMode: 'ip_only' }, { updatedAt: Date.now() - STALE_TIME.project - 1_000 })
    const calls = open(client, { id: 'p1', ipHostnameMode: 'record_only' })
    await waitFor(() => expect(screen.getByTestId('partial-recon-ip-names-off')).toHaveTextContent('set to Record hostnames'))
    expect(calls.filter(u => u === '/api/projects/p1')).toHaveLength(1)
  })
})
