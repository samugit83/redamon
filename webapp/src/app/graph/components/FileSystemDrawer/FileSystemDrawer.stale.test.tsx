/**
 * FS-1: the file system drawer's reads had no stale guard. A listing of the folder or project
 * just left could land after the one on screen and replace it, and a preview closed before it
 * loaded opened again when its answer arrived. Each read now lands only while it is the newest of
 * its kind and still for what is on screen, and a superseded one is aborted.
 *
 * Run: npx vitest run src/app/graph/components/FileSystemDrawer/FileSystemDrawer.stale.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor, cleanup, act } from '@testing-library/react'
import type { ReactNode } from 'react'
import { FileSystemDrawer } from './FileSystemDrawer'

vi.mock('@/components/ui/Drawer', () => ({
  Drawer: ({ children }: { children: ReactNode }) => <div data-testid="drawer">{children}</div>,
}))
const alertSpies = vi.hoisted(() => ({
  alert: vi.fn(async () => {}),
  alertError: vi.fn(async () => {}),
  alertWarning: vi.fn(async () => {}),
  confirm: vi.fn(async () => true),
  dangerConfirm: vi.fn(async () => true),
}))
vi.mock('@/components/ui', async (orig) => ({
  ...((await orig()) as Record<string, unknown>),
  useAlertModal: () => alertSpies,
}))

const file = (name: string) => ({ name, path: name, isDir: false, isSymlink: false, size: 3, mtime: '2026-05-14T10:00:00Z' })
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })

type Answer = () => Response | Promise<Response>
let routes: Array<{ match: (url: string) => boolean; answer: Answer }>
let calls: Array<{ url: string; signal?: AbortSignal | null }>

beforeEach(() => {
  routes = []
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url)
    calls.push({ url: u, signal: init?.signal })
    const route = routes.find(r => r.match(u))
    return route ? route.answer() : json({ entries: [] })
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

function serve(match: (url: string) => boolean, answer: Answer) {
  routes.push({ match, answer })
}
function held() {
  let release: (r: Response) => void = () => {}
  const promise = new Promise<Response>(r => { release = r })
  return { answer: () => promise, release: (r: Response) => release(r) }
}
const listing = (project: string, path: string) => (u: string) =>
  u.includes('/workspace/list') && u.includes(`projectId=${project}&`) && u.endsWith(`path=${encodeURIComponent(path)}`)

describe('FileSystemDrawer never shows a stale answer', () => {
  test("a listing of the folder just left is aborted and never replaces the one on screen", async () => {
    const root = held()
    serve(listing('p1', '.'), root.answer)
    serve(listing('p1', 'reports'), () => json({ entries: [file('report.txt')] }))
    const { rerender } = render(<FileSystemDrawer isOpen onClose={() => {}} projectId="p1" initialPath="." />)
    await waitFor(() => expect(calls.some(c => c.url.endsWith('path=.'))).toBe(true))

    rerender(<FileSystemDrawer isOpen onClose={() => {}} projectId="p1" initialPath="reports" />)
    expect(await screen.findByText('report.txt')).toBeInTheDocument()
    expect(calls.find(c => c.url.endsWith('path=.'))?.signal?.aborted).toBe(true)

    await act(async () => { root.release(json({ entries: [file('old.txt')] })) })
    await act(async () => { await new Promise(r => setTimeout(r, 10)) })
    expect(screen.queryByText('old.txt')).toBeNull()
    expect(screen.getByText('report.txt')).toBeInTheDocument()
  })

  test("the previous project's late listing never shows under the new one", async () => {
    const first = held()
    serve(listing('p1', '.'), first.answer)
    serve(listing('p2', '.'), () => json({ entries: [file('b.txt')] }))
    const { rerender } = render(<FileSystemDrawer isOpen onClose={() => {}} projectId="p1" />)
    await waitFor(() => expect(calls.some(c => c.url.includes('projectId=p1'))).toBe(true))

    rerender(<FileSystemDrawer isOpen onClose={() => {}} projectId="p2" />)
    expect(await screen.findByText('b.txt')).toBeInTheDocument()

    await act(async () => { first.release(json({ entries: [file('a.txt')] })) })
    await act(async () => { await new Promise(r => setTimeout(r, 10)) })
    expect(screen.queryByText('a.txt')).toBeNull()
    expect(screen.getByText('b.txt')).toBeInTheDocument()
  })

  test('a preview closed before it loaded stays closed when its answer arrives', async () => {
    const preview = held()
    serve(u => u.includes('/workspace/list'), () => json({ entries: [file('a.txt')] }))
    serve(u => u.includes('/workspace/preview'), preview.answer)
    render(<FileSystemDrawer isOpen onClose={() => {}} projectId="p1" />)
    fireEvent.click(await screen.findByText('a.txt'))
    await waitFor(() => expect(screen.getByTitle('Back to files')).toBeInTheDocument())

    fireEvent.click(screen.getByTitle('Back to files'))
    expect(screen.queryByTitle('Back to files')).toBeNull()
    await act(async () => {
      preview.release(json({ content: 'secret plan', isBinary: false, truncated: false, mime: 'text/plain', size: 11 }))
    })
    await act(async () => { await new Promise(r => setTimeout(r, 10)) })
    expect(screen.queryByTitle('Back to files')).toBeNull()
    expect(screen.queryByText(/secret plan/)).toBeNull()
  })
})
