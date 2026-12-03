/**
 * Global Settings never saves from a cached answer.
 *
 * The settings query is shared and cached: the graph page, the project form and the AI drawer read
 * it too. A key added since in another tab, by MCP or by an administrator is not in that cached
 * answer, and the PUT reads a key sent as '' as "erase it". The page showed the cached answer as
 * loaded and enabled Save on it, so the next save of any other field wiped the newer key. It now
 * shows and saves only an answer read after it mounted.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { screen, cleanup, fireEvent, waitFor, act } from '@testing-library/react'
import { newTestQueryClient, render } from '@/hooks/__testing__/queryRender'
import { ToastProvider } from '@/components/ui/Toast/Toast'
import { userKeys } from '@/lib/queryKeys'

vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams('tab=keys'),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn(), back: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => '/settings',
}))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'user-1' }) }))

const alertSpies = vi.hoisted(() => ({
  alert: vi.fn(async () => {}),
  alertError: vi.fn(async () => {}),
  alertWarning: vi.fn(async () => {}),
  confirm: vi.fn(async () => true),
  dangerConfirm: vi.fn(async () => true),
}))
vi.mock('@/components/ui/AlertModal/AlertModal', async orig => ({
  ...((await orig()) as Record<string, unknown>),
  useAlertModal: () => alertSpies,
}))
vi.mock('@/components/ui', async orig => ({
  ...((await orig()) as Record<string, unknown>),
  useAlertModal: () => alertSpies,
}))

const SettingsPage = (await import('./page')).default

const BASE = '/api/users/user-1'
const CHISEL_URL = 'e.g. http://your-vps.com:9090'
/** What the cache held before the page mounted: no Shodan key, no tunnel server. */
const CACHED = { shodanApiKey: '', chiselServerUrl: '', rotationConfigs: {} }
/** What the server holds now: a Shodan key and a tunnel server saved in another tab. */
const STORED = { shodanApiKey: '••••••••ab12', chiselServerUrl: 'http://fresh.example:9090', rotationConfigs: {} }

const fetchMock = vi.fn()
let releaseSettings: () => void = () => {}

beforeEach(() => {
  vi.clearAllMocks()
  const settingsAnswered = new Promise<void>((resolve) => { releaseSettings = resolve })
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 })
    if (method === 'GET' && url === `${BASE}/settings`) {
      await settingsAnswered
      return json(STORED)
    }
    if (method === 'PUT' && url === `${BASE}/settings`) return json({ ...STORED, ...JSON.parse(String(init?.body)) })
    if (url === `${BASE}/settings/api-usage`) return json({ enabled: true, report: null, running: null, runBy: null, activity: null, tracked: [] })
    if (url === '/api/models') return json({})
    return json([])
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

function renderOverCachedAnswer() {
  const queryClient = newTestQueryClient()
  queryClient.setQueryData(userKeys.settings('user-1'), CACHED)
  return render(<ToastProvider><SettingsPage /></ToastProvider>, { queryClient })
}

const puts = () => fetchMock.mock.calls.filter(c => (c[1] as RequestInit | undefined)?.method === 'PUT')

describe('Global Settings: the form waits for the read made after it mounted', () => {
  test('a cached answer is neither shown nor saveable while the read made on mount is out', async () => {
    renderOverCachedAnswer()
    await waitFor(() => expect(fetchMock.mock.calls.some(c => c[0] === `${BASE}/settings`)).toBe(true))
    expect(screen.queryByRole('button', { name: 'Save Settings' })).toBeNull()
    expect(screen.queryByPlaceholderText(CHISEL_URL)).toBeNull()
    expect(screen.getAllByText('Loading...').length).toBeGreaterThan(0)
    expect(puts()).toHaveLength(0)
  })

  test('the newer answer is what the form shows and saves: a key added elsewhere is never sent as empty', async () => {
    renderOverCachedAnswer()
    await act(async () => { releaseSettings() })
    const url = await screen.findByPlaceholderText(CHISEL_URL)
    expect(url).toHaveValue(STORED.chiselServerUrl)

    fireEvent.change(url, { target: { value: 'http://vps.example:9090' } })
    fireEvent.click(await screen.findByRole('button', { name: 'Save Settings' }))
    await waitFor(() => expect(puts()).toHaveLength(1))
    const sent = JSON.parse(String((puts()[0][1] as RequestInit).body))
    expect(sent.shodanApiKey).toBe(STORED.shodanApiKey)
    expect(sent.chiselServerUrl).toBe('http://vps.example:9090')
  })
})
