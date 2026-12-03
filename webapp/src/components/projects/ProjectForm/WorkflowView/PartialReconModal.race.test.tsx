/**
 * The partial-recon modal's reads on open belong to the tool and project they were sent for
 * (PROJ-16). Opening tool A, then B before A's graph inputs answered, let A's late answer replace
 * B's: its roots, its counts, its "graph unavailable". Each open now aborts the reads of the one
 * before, and an answer that still arrives is dropped.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/WorkflowView/PartialReconModal.race.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

vi.mock('@/providers/ProjectProvider', async orig => ({
  ...(await orig<typeof import('@/providers/ProjectProvider')>()),
  useProject: () => ({ userId: 'u1' }),
  useOptionalProject: () => ({ userId: 'u1' }),
}))

import { PartialReconModal } from './PartialReconModal'

const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })
let releaseNaabu: (r: Response) => void
let signals: Record<string, AbortSignal | undefined>

beforeEach(() => {
  signals = {}
  vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
    signals[url] = init?.signal ?? undefined
    if (url === '/api/recon/p1/graph-inputs/Naabu') return new Promise<Response>((resolve) => { releaseNaabu = resolve })
    if (url === '/api/recon/p1/graph-inputs/Httpx') {
      return Promise.resolve(json({ domain: 'new.example.com', domains: ['new.example.com'], existing_subdomains_count: 3, existing_ports_count: 2, source: 'graph' }))
    }
    return Promise.resolve(json({}))
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const props = { onClose: vi.fn(), onConfirm: vi.fn(), projectId: 'p1', userId: 'u1' }
const settle = () => act(async () => { await new Promise(r => setTimeout(r, 20)) })

describe('PartialReconModal reads on a fast tool switch', () => {
  test("the first tool's late graph inputs never land in the second tool's modal", async () => {
    // The modal reads the project's row through the shared row query.
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
    const { rerender } = render(<PartialReconModal {...props} isOpen toolId="Naabu" />, { wrapper })
    await settle()
    rerender(<PartialReconModal {...props} isOpen toolId="Httpx" />)
    await settle()
    expect(screen.queryByText(/No scan root/)).toBeNull()
    expect(signals['/api/recon/p1/graph-inputs/Naabu']?.aborted).toBe(true)

    // A server that answers anyway: an empty graph with no root.
    releaseNaabu(json({ domain: null, domains: [], existing_subdomains_count: 0, source: 'graph' }))
    await settle()
    expect(screen.queryByText(/No scan root/)).toBeNull()
  })
})
