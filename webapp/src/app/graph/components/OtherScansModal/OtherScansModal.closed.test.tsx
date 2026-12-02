/**
 * The Other Scans modal reads nothing while closed (PROJ-6): /graph and the project settings page draw
 * it closed on every visit, and its key reader (`users/:uid/settings`) and the saved project's
 * supply-chain read ran there anyway. It is mounted when opened and reads then.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/OtherScansModal/OtherScansModal.closed.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render as renderUnwrapped, cleanup, waitFor, act } from '@testing-library/react'

vi.mock('@/providers/ProjectProvider', async orig => ({
  ...(await orig<typeof import('@/providers/ProjectProvider')>()),
  useProject: () => ({ userId: 'u1' }),
  useOptionalProject: () => ({ userId: 'u1' }),
}))

import { OtherScansModal } from './OtherScansModal'
import { QueryProvider } from '@/providers/QueryProvider'

// The modal reads the saved project row through the app's query client.
const render = (ui: Parameters<typeof renderUnwrapped>[0]) => renderUnwrapped(ui, { wrapper: QueryProvider })

let calls: string[]
beforeEach(() => {
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: unknown) => {
    calls.push(String(url))
    return new Response('{}', { status: 200 })
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const props = { onClose: () => {}, hasReconData: true, hasGithubToken: false, projectId: 'p1' }

describe('OtherScansModal while closed', () => {
  test('closed: no request at all, and nothing drawn', async () => {
    const { container } = render(<OtherScansModal {...props} isOpen={false} />)
    await act(async () => { await new Promise(r => setTimeout(r, 20)) })
    expect(calls).toEqual([])
    expect(container).toBeEmptyDOMElement()
  })

  test("opened: it reads the account's keys", async () => {
    const { rerender } = render(<OtherScansModal {...props} isOpen={false} />)
    rerender(<OtherScansModal {...props} isOpen />)
    await waitFor(() => expect(calls).toContain('/api/users/u1/settings'))
  })
})
