/**
 * The /plugins page's runner banner and plugin pages read beside /api/plugins, not after it
 * (PLG-1): both are mounted with the skeleton, where they stay once the page answers, so each is
 * read once. A person the page refuses sees the refusal alone, never the banner.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('next/navigation', () => ({ usePathname: () => '/plugins', useRouter: () => ({ push: vi.fn() }) }))

import { AlertProvider } from '@/components/ui'
import { PluginsPageClient } from './PluginsPageClient'
import type { PluginsPage } from '@/lib/plugins/pageModel'

const PAGE: PluginsPage = {
  platformVersion: '1.0.0', managesPlugins: false,
  catalog: { state: 'ok', message: null, official: true, extraKey: false, replayed: false, serial: 3 },
  plugins: [],
}
const CONTRIBUTIONS = [{
  pluginId: 'echo', displayName: 'Echo', updating: false, nav: { label: 'Echo board', icon: 'puzzle', screen: 'main' },
  chatSessionActions: [], projectSkillsRow: [],
}]

let pageAnswer: () => Promise<Response>
let statusAnswer: () => Response
const fetchMock = vi.fn()
const calls = (url: string) => fetchMock.mock.calls.filter(([u]) => u === url).length

beforeEach(() => {
  statusAnswer = () => new Response(JSON.stringify({ platformVersion: '1.0.0', runner: { reachable: false, error: 'runner_unavailable', reason: 'unreachable' } }))
  pageAnswer = async () => new Response(JSON.stringify(PAGE))
  fetchMock.mockReset().mockImplementation(async (url: string) => {
    if (url === '/api/plugins') return pageAnswer()
    if (url === '/api/plugins/status') return statusAnswer()
    if (url === '/api/plugins/contributions') return new Response(JSON.stringify(CONTRIBUTIONS))
    return new Response('{}', { status: 404 })
  })
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}><AlertProvider><PluginsPageClient /></AlertProvider></QueryClientProvider>)
}

describe('the banner and the plugin pages read beside /api/plugins', () => {
  test('both are read and shown while /api/plugins is still pending, and not read again when it answers', async () => {
    let answerPage!: (r: Response) => void
    pageAnswer = () => new Promise((r) => { answerPage = r })
    show()
    expect(screen.getByTestId('plugins-loading')).toBeTruthy()
    await waitFor(() => {
      expect(calls('/api/plugins/status')).toBe(1)
      expect(calls('/api/plugins/contributions')).toBe(1)
    })
    expect(await screen.findByTestId('runner-banner')).toBeTruthy()
    expect(await screen.findByRole('link', { name: 'Open Echo board' })).toBeTruthy()

    answerPage(new Response(JSON.stringify(PAGE)))
    expect(await screen.findByRole('heading', { name: 'Plugins' })).toBeTruthy()
    expect(screen.queryByTestId('plugins-loading')).toBeNull()
    expect(screen.getByTestId('runner-banner')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Open Echo board' })).toBeTruthy()
    expect(calls('/api/plugins/status')).toBe(1)
    expect(calls('/api/plugins/contributions')).toBe(1)
  })

  test('a person the page refuses sees the refusal, without the banner or the plugin pages', async () => {
    pageAnswer = async () => new Response(JSON.stringify({ error: 'x', code: 'forbidden', permission: 'plugins:use' }), { status: 403 })
    show()
    expect(await screen.findByText('plugins:use')).toBeTruthy()
    expect(screen.queryByTestId('runner-banner')).toBeNull()
    expect(screen.queryByRole('link', { name: 'Open Echo board' })).toBeNull()
  })
})
