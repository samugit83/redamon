/**
 * The partial-recon modal reads nothing while closed (PROJ-6): the project settings page draws it
 * closed on every visit, and its key reader (`users/:uid/settings`) ran there anyway. It is mounted
 * when opened, reads then, and a second open starts from a fresh form.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/WorkflowView/PartialReconModal.closed.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render as renderUnwrapped, cleanup, waitFor, act } from '@testing-library/react'
import { PartialReconModal } from './PartialReconModal'
import { QueryProvider } from '@/providers/QueryProvider'

// The modal reads the saved project row through the app's query client.
const render = (ui: Parameters<typeof renderUnwrapped>[0]) => renderUnwrapped(ui, { wrapper: QueryProvider })

vi.mock('@/providers/ProjectProvider', async orig => ({
  ...(await orig<typeof import('@/providers/ProjectProvider')>()),
  useProject: () => ({ userId: 'u1' }),
  useOptionalProject: () => ({ userId: 'u1' }),
}))

let calls: string[]
beforeEach(() => {
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: unknown) => {
    calls.push(String(url))
    return new Response(JSON.stringify(String(url).includes('/graph-inputs/')
      ? { domain: 'example.com', existing_subdomains_count: 0, source: 'graph' }
      : {}), { status: 200 })
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const props = { onClose: vi.fn(), onConfirm: vi.fn(), projectId: 'p1', targetDomain: 'example.com', userId: 'u1' }
const settle = () => act(async () => { await new Promise(r => setTimeout(r, 20)) })

describe('PartialReconModal while closed', () => {
  test('closed, with or without a tool: no request at all', async () => {
    const { rerender } = render(<PartialReconModal {...props} isOpen={false} toolId={null} />)
    rerender(<PartialReconModal {...props} isOpen={false} toolId="Naabu" />)
    await settle()
    expect(calls).toEqual([])
  })

  test('opened: it reads the keys and the graph inputs; closed again: nothing more', async () => {
    const { rerender } = render(<PartialReconModal {...props} isOpen={false} toolId={null} />)
    rerender(<PartialReconModal {...props} isOpen toolId="Naabu" />)
    await waitFor(() => expect(calls).toContain('/api/users/u1/settings'))
    expect(calls).toContain('/api/recon/p1/graph-inputs/Naabu')
    const opened = calls.length
    rerender(<PartialReconModal {...props} isOpen={false} toolId={null} />)
    await settle()
    expect(calls.length).toBe(opened)
  })
})
