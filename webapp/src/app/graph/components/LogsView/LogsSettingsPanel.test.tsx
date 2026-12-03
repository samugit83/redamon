/**
 * The Logs tab's settings panel (LOGS_MANAGEMENT §7.3): the Logging section against the project,
 * saved through the project PUT the way the settings form saves a field. Only the changed columns
 * go, with the row's updatedAt; a stale save (409) reloads the row instead of overwriting it; a
 * settings-risk refusal the PUT answers is shown in the route's words and keeps the edit; a change
 * the access does not reach is refused where it is made; a read access changes nothing.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LogsView/LogsSettingsPanel.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { screen, cleanup, fireEvent, waitFor } from '@testing-library/react'
// The panel reads the project row through the app's query layer.
import { render } from '@/hooks/__testing__/queryRender'
import { fieldsWhere } from '@/lib/reconSettings/registry'
import { STALE_FIELD_NOTICE } from '@/lib/projectFieldSave'
import { STALE_SAVE_MESSAGE, onProjectWrite } from '@/lib/projectVersion'

const ui = vi.hoisted(() => ({
  success: vi.fn(),
  warning: vi.fn(),
  error: vi.fn(),
  dangerConfirm: vi.fn(),
}))
vi.mock('@/components/ui', async () => {
  const actual = await vi.importActual<typeof import('@/components/ui')>('@/components/ui')
  return {
    ...actual,
    useToast: () => ({ success: ui.success, warning: ui.warning, error: ui.error }),
    useAlertModal: () => ({ dangerConfirm: ui.dangerConfirm }),
  }
})

import { LogsSettingsPanel } from './LogsSettingsPanel'

const V1 = '2026-11-27T08:00:00.000Z'
const V2 = '2026-11-27T08:05:00.000Z'
const DEFAULTS = Object.fromEntries(fieldsWhere(f => f.group === 'logging').map(f => [f.key, f.default]))
const OWNER_ACCESS = { level: 'owner', via: 'owner', toggles: { rawData: true }, owner: { name: 'Owner', email: null } }
const share = (level: 'read' | 'write', toggles: Record<string, boolean> = {}) =>
  ({ level, via: 'share', toggles: { rawData: true, ...toggles }, owner: { name: 'Owner', email: null } })

type Fetch = (url: string, init?: RequestInit) => Promise<Response>
let fetchMock: ReturnType<typeof vi.fn<Fetch>>
let stored: Record<string, unknown>
let putAnswer: () => Response

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
const puts = () => fetchMock.mock.calls.filter(c => c[1]?.method === 'PUT').map(c => JSON.parse(String(c[1]!.body)))
const gets = () => fetchMock.mock.calls.filter(c => (c[1]?.method ?? 'GET') === 'GET')

beforeEach(() => {
  vi.clearAllMocks()
  stored = { id: 'p1', updatedAt: V1, ...DEFAULTS, agentLogMaxMb: 10, agentLogBackupCount: 5, myAccess: OWNER_ACCESS }
  // The PUT writes what it was sent and answers the row at its new version.
  putAnswer = () => json(stored)
  fetchMock = vi.fn<Fetch>(async (url, init) => {
    if (url !== '/api/projects/p1') throw new Error(`unexpected ${url}`)
    if ((init?.method ?? 'GET') === 'GET') return json(stored)
    const sent = JSON.parse(String(init!.body)) as Record<string, unknown>
    delete sent.updatedAt
    const answer = putAnswer()
    if (answer.ok) stored = { ...stored, ...sent, updatedAt: V2 }
    return answer.ok ? json(stored) : answer
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

async function open(onClose = vi.fn()) {
  render(<LogsSettingsPanel projectId="p1" onClose={onClose} />)
  await waitFor(() => expect(document.getElementById('logging-logReconLevel')).not.toBeNull())
  return { onClose }
}
const level = (key: string) => document.getElementById(`logging-${key}`) as HTMLSelectElement
const saveButton = () => screen.getByRole('button', { name: 'Save' })

describe('the shared project row', () => {
  test('the panel reads the row as it opens, and the answer is every reader\'s', async () => {
    const { newTestQueryClient } = await import('@/hooks/__testing__/queryRender')
    const { projectKeys } = await import('@/lib/queryKeys')
    const queryClient = newTestQueryClient()
    // The header holds an older read of the row.
    queryClient.setQueryData(projectKeys.row('p1'), { ...stored, updatedAt: '2026-11-27T07:00:00.000Z', agentLogMaxMb: 1 })
    render(<LogsSettingsPanel projectId="p1" onClose={vi.fn()} />, { queryClient })
    await waitFor(() => expect(document.getElementById('logging-logReconLevel')).not.toBeNull())
    expect(gets()).toHaveLength(1)
    expect(queryClient.getQueryData(projectKeys.row('p1'))).toMatchObject({ updatedAt: V1, agentLogMaxMb: 10 })
  })
})

describe('the save', () => {
  test('sends only the changed columns with the row version, and the next save the new version', async () => {
    await open()
    expect(saveButton()).toBeDisabled()
    fireEvent.change(level('logReconLevel'), { target: { value: 'verbose' } })
    fireEvent.change(level('logReconLevel'), { target: { value: 'debug' } })
    fireEvent.change(level('logAgentLevel'), { target: { value: 'verbose' } })
    fireEvent.change(level('logAgentLevel'), { target: { value: 'normal' } })
    fireEvent.click(saveButton())
    await waitFor(() => expect(ui.success).toHaveBeenCalledWith('Logging settings saved.'))
    expect(puts()).toEqual([{ logReconLevel: 'debug', updatedAt: V1 }])
    expect(saveButton()).toBeDisabled()
    expect(level('logReconLevel').value).toBe('debug')

    fireEvent.change(level('logGvmLevel'), { target: { value: 'verbose' } })
    fireEvent.click(saveButton())
    await waitFor(() => expect(puts()).toHaveLength(2))
    expect(puts()[1]).toEqual({ logGvmLevel: 'verbose', updatedAt: V2 })
  })

  test('a stale row (409) is reloaded, never overwritten, and says so', async () => {
    await open()
    putAnswer = () => json({ error: STALE_SAVE_MESSAGE, code: 'stale_save' }, 409)
    fireEvent.change(level('logTriageLevel'), { target: { value: 'debug' } })
    stored = { ...stored, logTriageLevel: 'verbose', updatedAt: V2 }
    fireEvent.click(saveButton())
    await waitFor(() => expect(ui.warning).toHaveBeenCalledWith(STALE_FIELD_NOTICE))
    await waitFor(() => expect(level('logTriageLevel').value).toBe('verbose'))
    expect(gets()).toHaveLength(2)
    expect(puts()).toHaveLength(1)
    expect(saveButton()).toBeDisabled()
  })

  test("a settings-risk refusal is shown in the route's words and the edit is kept", async () => {
    await open()
    const words = 'Your access to this project does not reach this change (project:settings): logReconEnabled needs Manage (loosens a safety gate: turns off a restriction). Nothing was saved.'
    putAnswer = () => json({ error: words, code: 'forbidden', permission: 'project:settings', level: 'M' }, 403)
    fireEvent.click(screen.getByRole('switch', { name: 'Save the Full recon logs' }))
    fireEvent.click(saveButton())
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(words))
    expect(screen.getByRole('alert')).toHaveTextContent('forbidden · HTTP 403')
    expect(screen.getByRole('switch', { name: 'Save the Full recon logs' })).toHaveAttribute('aria-checked', 'false')
    expect(saveButton()).toBeEnabled()
    expect(ui.success).not.toHaveBeenCalled()
  })
})

// ProjectProvider holds the version the graph header saves with: a save it is not told about made
// the header's next single-field save a 409 against this tab's own write.
describe('the save is announced', () => {
  test('with the row the PUT answered', async () => {
    const heard = vi.fn()
    const stop = onProjectWrite('p1', heard)
    try {
      await open()
      fireEvent.change(level('logReconLevel'), { target: { value: 'debug' } })
      fireEvent.click(saveButton())
      await waitFor(() => expect(ui.success).toHaveBeenCalledWith('Logging settings saved.'))
      expect(heard).toHaveBeenCalledTimes(1)
      expect(heard).toHaveBeenCalledWith(V2, expect.objectContaining({ id: 'p1', updatedAt: V2, logReconLevel: 'debug' }))
    } finally {
      stop()
    }
  })

  test('a save written before a later step failed is announced with the row read again', async () => {
    const heard = vi.fn()
    const stop = onProjectWrite('p1', heard)
    try {
      await open()
      putAnswer = () => {
        stored = { ...stored, logReconLevel: 'debug', updatedAt: V2 }
        return json({ error: 'Failed to update project', code: 'P2034', stage: 'after_write' }, 500)
      }
      fireEvent.change(level('logReconLevel'), { target: { value: 'debug' } })
      fireEvent.click(saveButton())
      await waitFor(() => expect(heard).toHaveBeenCalledTimes(1))
      expect(heard).toHaveBeenCalledWith(V2, expect.objectContaining({ id: 'p1', updatedAt: V2, logReconLevel: 'debug' }))
    } finally {
      stop()
    }
  })

  test('a stale save (409) is someone else\'s write: nothing is announced', async () => {
    const heard = vi.fn()
    const stop = onProjectWrite('p1', heard)
    try {
      await open()
      putAnswer = () => json({ error: STALE_SAVE_MESSAGE, code: 'stale_save' }, 409)
      fireEvent.change(level('logTriageLevel'), { target: { value: 'debug' } })
      fireEvent.click(saveButton())
      await waitFor(() => expect(ui.warning).toHaveBeenCalledWith(STALE_FIELD_NOTICE))
      expect(heard).not.toHaveBeenCalled()
    } finally {
      stop()
    }
  })
})

describe('the access', () => {
  test('a read access sees the settings, every control disabled, no save, the reason said', async () => {
    stored.myAccess = share('read')
    await open()
    expect(screen.getByRole('status')).toHaveTextContent('Read access, shared by Owner')
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
    for (const el of [...screen.getAllByRole('switch'), ...screen.getAllByRole('combobox'), ...screen.getAllByRole('spinbutton')]) {
      expect(el).toBeDisabled()
    }
  })

  test('an editor below Manage is refused a group turned off where it is made', async () => {
    stored.myAccess = share('write')
    await open()
    fireEvent.click(screen.getByRole('switch', { name: 'Save the Agent chat logs' }))
    expect(ui.warning).toHaveBeenCalledWith(expect.stringMatching(/^logAgentEnabled needs Manage/), 'Not changed')
    expect(screen.getByRole('switch', { name: 'Save the Agent chat logs' })).toHaveAttribute('aria-checked', 'true')
    expect(saveButton()).toBeDisabled()
  })

  test('an editor types 30 -> 90 key by key: no keystroke is refused, the box ends at 90 and saves it', async () => {
    stored.myAccess = share('write')
    await open()
    const box = document.getElementById('logging-logAgentRetentionDays') as HTMLInputElement
    fireEvent.focus(box)
    // Save is pressable while the box holds an edit: pressing it leaves the box, which writes the edit.
    expect(saveButton()).toBeEnabled()
    fireEvent.change(box, { target: { value: '9' } })
    fireEvent.change(box, { target: { value: '90' } })
    expect(ui.warning).not.toHaveBeenCalled()
    fireEvent.blur(box)
    expect(ui.warning).not.toHaveBeenCalled()
    expect(box.value).toBe('90')
    fireEvent.click(saveButton())
    await waitFor(() => expect(puts()).toEqual([{ logAgentRetentionDays: 90, updatedAt: V1 }]))
  })

  test('an editor going 30 -> 7 is refused only when the box is written, and the box goes back to 30', async () => {
    stored.myAccess = share('write')
    await open()
    const box = document.getElementById('logging-logAgentRetentionDays') as HTMLInputElement
    fireEvent.focus(box)
    fireEvent.change(box, { target: { value: '7' } })
    expect(ui.warning).not.toHaveBeenCalled()
    expect(box.value).toBe('7')
    fireEvent.blur(box)
    expect(ui.warning.mock.calls).toEqual([[expect.stringMatching(/^logAgentRetentionDays needs Manage/), 'Not changed']])
    expect(box.value).toBe('30')
    expect(saveButton()).toBeDisabled()
    // Enter writes the box too, and is judged the same way.
    fireEvent.focus(box)
    fireEvent.change(box, { target: { value: '3' } })
    fireEvent.keyDown(box, { key: 'Enter' })
    expect(ui.warning).toHaveBeenCalledTimes(2)
    expect(box.value).toBe('30')
  })
})

describe('the Logs tab', () => {
  test('its Settings button opens the panel over the list, and the panel closes', async () => {
    const { LogsView } = await import('./LogsView')
    const { projectLogs } = await import('./__testing__/logEntries')
    fetchMock.mockImplementation(async (url) => json(url === '/api/projects/p1/logs' ? projectLogs([]) : stored))
    render(<LogsView projectId="p1" />)
    expect(screen.queryByRole('region', { name: 'Logging settings' })).toBeNull()
    const button = screen.getByRole('button', { name: 'Logging settings' })
    fireEvent.click(button)
    expect(button).toHaveAttribute('aria-expanded', 'true')
    await waitFor(() => expect(document.getElementById('logging-logReconLevel')).not.toBeNull())
    expect(screen.getByRole('region', { name: 'Logging settings' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Close the logging settings' }))
    await waitFor(() => expect(screen.queryByRole('region', { name: 'Logging settings' })).toBeNull())
  })
})

describe('closing', () => {
  test('with nothing changed it closes; with an unsaved change it asks first', async () => {
    const { onClose } = await open()
    fireEvent.click(screen.getByRole('button', { name: 'Close the logging settings' }))
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1))
    expect(ui.dangerConfirm).not.toHaveBeenCalled()

    fireEvent.change(level('logCodefixLevel'), { target: { value: 'verbose' } })
    ui.dangerConfirm.mockResolvedValueOnce(false)
    fireEvent.click(screen.getByRole('button', { name: 'Close the logging settings' }))
    await waitFor(() => expect(ui.dangerConfirm).toHaveBeenCalledTimes(1))
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  test('a project that cannot be read says so, with a retry', async () => {
    fetchMock.mockImplementationOnce(async () => json({ error: 'Project not found' }, 404))
    render(<LogsSettingsPanel projectId="p1" onClose={vi.fn()} />)
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Project not found'))
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(document.getElementById('logging-logReconLevel')).not.toBeNull())
  })
})
