/**
 * The Logs tab (LOGS_MANAGEMENT §7.3, D4): saved logs are raw data, so the tab shows only with
 * logs:read in the person's set AND Raw data & files (R*) on the open project. A read share without
 * the toggle never offers it; the owner, a read share with the toggle, and sharing off (no
 * `myAccess`) do. Cosmetic: the logs routes decide every call the tab makes.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/ViewTabs/ViewTabs.logs.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import type { MyAccess } from '@/lib/authz/projectAccess'
import { ProjectAccessContext } from '@/providers/projectAccessContext'

const h = vi.hoisted(() => ({ granted: new Set<string>() }))
vi.mock('../GraphCanvas', () => ({ AUTO_2D_THRESHOLD: 5000 }))
vi.mock('@/components/ui', () => ({ Toggle: () => null }))
vi.mock('@/hooks/useCan', () => ({
  useCan: (p: string) => h.granted.has(p),
  useRbacFlags: () => ({ sharedToolsCompat: false, identity: true, permissions: true, sharing: true, sharingWrite: false, governance: false }),
}))

import { ViewTabs } from './ViewTabs'

beforeEach(() => { h.granted = new Set(['logs:read']) })
afterEach(() => cleanup())

const OWNER = { name: 'Alice', email: 'alice@e2e.local' }
const READ: MyAccess = { level: 'read', toggles: { rawData: false }, via: 'share', owner: OWNER }
const READ_RAW: MyAccess = { level: 'read', toggles: { rawData: true }, via: 'share', owner: OWNER }
const OWNS: MyAccess = { level: 'owner', toggles: { rawData: true }, via: 'owner', owner: OWNER }

function tabs(access: MyAccess | null) {
  const onViewChange = vi.fn()
  render(
    <ProjectAccessContext.Provider value={{ projectId: 'p1', myAccess: access }}>
      <ViewTabs activeView="graph" onViewChange={onViewChange} />
    </ProjectAccessContext.Provider>,
  )
  return { tab: screen.queryByRole('tab', { name: /^Logs$/ }), onViewChange }
}

describe('the Logs tab', () => {
  test('hidden without logs:read, even for the owner; the other tabs stay', () => {
    h.granted = new Set()
    expect(tabs(OWNS).tab).toBeNull()
    expect(screen.getByRole('tab', { name: /RoE/ })).toBeInTheDocument()
  })

  test('hidden without Raw data & files (R*), even with logs:read', () => {
    expect(tabs(READ).tab).toBeNull()
  })

  test('shown with logs:read and R*: the owner, a read share with the toggle, and sharing off', () => {
    expect(tabs(OWNS).tab).not.toBeNull()
    cleanup()
    expect(tabs(READ_RAW).tab).not.toBeNull()
    cleanup()
    expect(tabs(null).tab).not.toBeNull()
  })

  test('sits right of RoE and opens the logs view', () => {
    const { tab, onViewChange } = tabs(OWNS)
    const names = screen.getAllByRole('tab').map((t) => t.textContent?.trim())
    expect(names[names.indexOf('RoE') + 1]).toBe('Logs')
    fireEvent.click(tab!)
    expect(onViewChange).toHaveBeenCalledWith('logs')
  })

  test('marked selected while the logs view is open', () => {
    render(<ViewTabs activeView="logs" onViewChange={vi.fn()} />)
    expect(screen.getByRole('tab', { name: /^Logs$/ })).toHaveAttribute('aria-selected', 'true')
  })
})
