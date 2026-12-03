/**
 * /projects/new asks no graph for the id its form generates (P1-10, PROJ-4): the project is not saved,
 * so /api/graph could only answer 404, retried. The page marks its form as unsaved, and the workflow
 * badges read that. The form is a stub that counts badges as WorkflowView does.
 *
 * Run: npx vitest run --no-file-parallelism src/app/projects/new/page.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn() }) }))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'u1', setCurrentProject: vi.fn() }) }))
vi.mock('@/components/ui', () => ({
  useAlertModal: () => ({ alertError: vi.fn(), alertWarning: vi.fn() }),
  useToast: () => ({ success: vi.fn(), error: vi.fn() }),
}))
vi.mock('@/components/projects', async () => {
  const { useDataNodeCounts } = await import('@/components/projects/ProjectForm/WorkflowView/useToolNodeCounts')
  return {
    ProjectForm: ({ mode }: { mode: string }) => {
      useDataNodeCounts('generated0123456789abcdef')
      return <span>form {mode}</span>
    },
  }
})

import NewProjectPage from './page'

let calls: string[]
beforeEach(() => {
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: unknown) => {
    calls.push(String(url))
    return new Response('{}', { status: 200 })
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('/projects/new', () => {
  test('the create form asks no /api/graph for its generated id', async () => {
    render(<QueryClientProvider client={new QueryClient()}><NewProjectPage /></QueryClientProvider>)
    expect(screen.getByText('form create')).toBeInTheDocument()
    await act(async () => { await new Promise(r => setTimeout(r, 30)) })
    expect(calls.filter(u => u.startsWith('/api/graph'))).toEqual([])
  })
})
