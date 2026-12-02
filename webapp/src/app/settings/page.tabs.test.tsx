/**
 * /settings loads each tab's code when the tab shows (SET-2), and every tab still draws its content
 * with the props the page gives it. The tab modules are doubles that record when their module is
 * evaluated, so the test sees which code the first paint asked for.
 *
 * Run: npx vitest run --no-file-parallelism src/app/settings/page.tabs.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { screen, cleanup, fireEvent } from '@testing-library/react'
import { render } from '@/hooks/__testing__/queryRender'
import { ToastProvider } from '@/components/ui/Toast/Toast'
import { AlertProvider } from '@/components/ui/AlertModal/AlertModal'

const h = vi.hoisted(() => ({ loaded: [] as string[], report: null as null | Record<string, unknown> }))

vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams('tab=providers'),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn(), back: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => '/settings',
}))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'user-1' }) }))

vi.mock('@/components/settings/AgentSkillsTab', () => {
  h.loaded.push('AgentSkillsTab')
  return { AgentSkillsTab: ({ userId }: { userId: string }) => <div data-testid="tab">agent skills of {userId}</div> }
})
vi.mock('@/components/settings/tradecraft/TradecraftTab', () => {
  h.loaded.push('TradecraftTab')
  return { TradecraftTab: ({ userId }: { userId: string }) => <div data-testid="tab">tradecraft of {userId}</div> }
})
vi.mock('@/components/settings/mcp/McpServersTab', () => {
  h.loaded.push('McpServersTab')
  return { default: ({ userId }: { userId: string }) => <div data-testid="tab">mcp servers of {userId}</div> }
})
vi.mock('@/components/settings/mcp-tokens/McpTokensTab', () => {
  h.loaded.push('McpTokensTab')
  return { default: ({ userId }: { userId: string }) => <div data-testid="tab">mcp tokens of {userId}</div> }
})
vi.mock('@/components/settings/CredentialDrawer', () => {
  h.loaded.push('CredentialDrawer')
  return { CredentialDrawer: ({ title }: { title: string }) => <section data-testid="drawer">{title}</section> }
})

vi.mock('@/components/settings/api-usage/ApiUsageReportModal', () => {
  h.loaded.push('ApiUsageReportModal')
  return {
    ApiUsageReportModal: ({ controller }: { controller: { view: string; close: () => void } }) => (
      <div role="dialog" aria-label="usage report">{controller.view}<button type="button" onClick={controller.close}>Close report</button></div>
    ),
  }
})

const SettingsPage = (await import('./page')).default
const page = () => <ToastProvider><AlertProvider><SettingsPage /></AlertProvider></ToastProvider>

function json(body: unknown) {
  return { ok: true, status: 200, json: async () => body }
}

// Not reset between tests: a module is evaluated once per file, and the first test must see that
// importing the page evaluated none of them.
beforeEach(() => {
  h.report = null
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url === '/api/users/user-1/llm-providers') return json([])
    if (url === '/api/users/user-1/settings') return json({ featureModels: {}, rotationConfigs: {} })
    if (url === '/api/users/user-1/settings/api-usage') {
      return json({ enabled: true, report: h.report, running: null, runBy: null, activity: null, tracked: [] })
    }
    if (/\/(attack-skills|chat-skills|tradecraft-resources)$/.test(url) || url === '/api/projects') return json([])
    return json({})
  }))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('/settings tabs', () => {
  test('the default tab asks for no other tab\'s code', async () => {
    render(page())
    expect(await screen.findByRole('button', { name: /Add Provider/ })).toBeInTheDocument()
    await new Promise((r) => setTimeout(r, 30))
    expect(h.loaded).toEqual([])
  })

  test('each tab draws its content when shown, with the person\'s id', async () => {
    render(page())
    const tabs: Array<[RegExp, string, string]> = [
      [/Agent Skills/, 'agent skills of user-1', 'AgentSkillsTab'],
      [/Tradecraft/, 'tradecraft of user-1', 'TradecraftTab'],
      [/MCP Tool Plugins/, 'mcp servers of user-1', 'McpServersTab'],
      [/MCP Server$/, 'mcp tokens of user-1', 'McpTokensTab'],
    ]
    for (const [name, content, module] of tabs) {
      fireEvent.click(screen.getByRole('button', { name }))
      expect(await screen.findByTestId('tab')).toHaveTextContent(content)
      expect(h.loaded).toContain(module)
    }

    fireEvent.click(screen.getByRole('button', { name: /API Keys & Tunneling/ }))
    const drawers = await screen.findAllByTestId('drawer')
    expect(drawers.map((d) => d.textContent)).toEqual(['GitHub & Supply Chain', 'Secret Multiscanner'])
    expect(h.loaded).toContain('CredentialDrawer')
  })

  test('the API usage report loads when it is opened, and unmounts when closed', async () => {
    h.report = { finishedAt: '2026-11-01T10:00:00Z', services: [] }
    render(page())
    const last = await screen.findByRole('button', { name: /Last report/ })
    expect(h.loaded).not.toContain('ApiUsageReportModal')
    fireEvent.click(last)
    expect(await screen.findByRole('dialog', { name: 'usage report' })).toHaveTextContent('report')
    fireEvent.click(screen.getByRole('button', { name: 'Close report' }))
    expect(screen.queryByRole('dialog', { name: 'usage report' })).toBeNull()
  })
})
