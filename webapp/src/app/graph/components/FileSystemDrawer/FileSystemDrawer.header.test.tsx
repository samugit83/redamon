/**
 * The Workspace's header, the same in the graph page's drawer and in the agent's full-screen tab: the
 * folder on screen, the project and the jobs running, whose chip opens the Jobs tab. In the tab the
 * header is drawn in the tab's bar and has neither the close button nor the wiki link.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, waitFor, fireEvent, within } from '@testing-library/react'
import { FileSystemDrawer } from './FileSystemDrawer'
import { workspacePathLabel } from './WorkspaceHeader'

vi.mock('@/components/ui', async (orig) => {
  const real = (await orig()) as Record<string, unknown>
  return {
    ...real,
    useAlertModal: () => ({
      alert: vi.fn(), alertError: vi.fn(), alertWarning: vi.fn(),
      confirm: vi.fn(async () => true), dangerConfirm: vi.fn(async () => true),
    }),
  }
})

const job = (id: string, status: string) => ({
  job_id: id, project_id: 'p1', tool_name: 'nuclei', args: {}, label: null, status,
  started_at: '2026-11-03T00:00:00Z', ended_at: null, exit_code: null,
  output_path: `/workspace/p1/jobs/${id}.log`, error: null,
})

let jobs: unknown[]

beforeEach(() => {
  jobs = []
  global.fetch = vi.fn(async (url: string | URL | Request) => {
    const u = String(url)
    if (u.includes('/api/agent/workspace/list')) {
      return new Response(JSON.stringify({
        entries: [{ name: 'notes', path: 'notes', isDir: true, isSymlink: false, size: 0, mtime: '2026-11-03T00:00:00Z' }],
      }), { status: 200 })
    }
    if (u.includes('/api/agent/workspace/jobs')) return new Response(JSON.stringify({ jobs }), { status: 200 })
    return new Response(JSON.stringify({ ok: true }), { status: 200 })
  }) as unknown as typeof fetch
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('the Workspace header', () => {
  test('names the folder on screen and the project, and follows the folder', async () => {
    render(<FileSystemDrawer isOpen={true} onClose={() => {}} projectId="p1" projectName="Demo Lab" />)
    expect(screen.getByTitle('Current folder: /workspace')).toHaveTextContent('/workspace')
    expect(screen.getByTitle('Project')).toHaveTextContent('Demo Lab')

    fireEvent.click(await screen.findByText('notes'))
    await waitFor(() => expect(screen.getByTitle('Current folder: /workspace/notes')).toBeInTheDocument())
  })

  test('counts the running jobs from the Files tab, and its chip opens the Jobs tab', async () => {
    jobs = [job('a1', 'running'), job('b2', 'running'), job('c3', 'done')]
    render(<FileSystemDrawer isOpen={true} onClose={() => {}} projectId="p1" />)
    const chip = await screen.findByRole('button', { name: /2 jobs running/ })

    fireEvent.click(chip)
    await waitFor(() => expect(screen.getAllByText('nuclei').length).toBeGreaterThan(0))
  })

  test('no chip with no job running', async () => {
    jobs = [job('c3', 'done')]
    render(<FileSystemDrawer isOpen={true} onClose={() => {}} projectId="p1" />)
    await waitFor(() => expect(vi.mocked(global.fetch).mock.calls.some(([u]) => String(u).includes('/workspace/jobs'))).toBe(true))
    expect(screen.queryByRole('button', { name: /running/ })).toBeNull()
  })

  test('the drawer keeps its close button and wiki link', () => {
    const onClose = vi.fn()
    render(<FileSystemDrawer isOpen={true} onClose={onClose} projectId="p1" />)
    fireEvent.click(screen.getByRole('button', { name: 'Close drawer' }))
    expect(onClose).toHaveBeenCalled()
    expect(screen.getByRole('link', { name: 'Open Agent Workspace wiki page' })).toBeInTheDocument()
  })

  test('in the tab the header goes to its slot, with neither close nor wiki', () => {
    const slot = document.createElement('div')
    document.body.appendChild(slot)
    render(<FileSystemDrawer isOpen={true} onClose={() => {}} projectId="p1" variant="panel" headerSlot={slot} />)
    expect(within(slot).getByText('Agent Workspace')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Close drawer' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Open Agent Workspace wiki page' })).toBeNull()
    slot.remove()
  })

  test.each([['.', '/workspace'], ['', '/workspace'], ['tool-outputs', '/workspace/tool-outputs'], ['notes/a/', '/workspace/notes/a']])(
    'path %j reads %s', (path, label) => {
      expect(workspacePathLabel(path)).toBe(label)
    })
})
