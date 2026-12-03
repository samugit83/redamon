/**
 * Global Settings belongs to the account it was read for (admin review X-1). The page is keyed by
 * the effective user, so an act-as switch mounts a new page: a late answer of the previous account's
 * settings read lands nowhere, and nothing typed for the previous account can be saved into the next.
 *
 * Run: npx vitest run --no-file-parallelism src/app/settings/page.identity.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { screen, cleanup, within, act } from '@testing-library/react'
import { render } from '@/hooks/__testing__/queryRender'
import { ToastProvider } from '@/components/ui/Toast/Toast'

const h = vi.hoisted(() => ({ userId: 'user-a' }))

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams('tab=keys'),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn(), back: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => '/settings',
}))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: h.userId }) }))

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

const json = (body: unknown) => ({ ok: true, status: 200, json: async () => body })

describe('Global Settings across an act-as switch', () => {
  test("the previous account's settings answer, landing after the switch, is never shown", async () => {
    let answerA!: (res: unknown) => void
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url === '/api/users/user-a/settings') return new Promise(resolve => { answerA = resolve })
      if (url === '/api/users/user-b/settings') return json({ urlscanApiKey: '••••••••bbbb', rotationConfigs: {} })
      if (url.endsWith('/settings/api-usage')) {
        return json({ enabled: true, report: null, running: null, runBy: null, activity: null, tracked: [] })
      }
      if (/\/(llm-providers|attack-skills|chat-skills|tradecraft-resources)$/.test(url) || url === '/api/projects') return json([])
      return { ok: false, status: 404, json: async () => ({}) }
    }))

    h.userId = 'user-a'
    const { rerender } = render(<ToastProvider><SettingsPage /></ToastProvider>)
    h.userId = 'user-b'
    rerender(<ToastProvider><SettingsPage /></ToastProvider>)
    const group = (await screen.findByText('URLScan API Key')).closest('.formGroup') as HTMLElement
    expect(await within(group).findByDisplayValue('••••••••bbbb')).toBeInTheDocument()

    await act(async () => { answerA(json({ urlscanApiKey: '••••••••aaaa', rotationConfigs: {} })) })
    expect(within(group).queryByDisplayValue('••••••••aaaa')).toBeNull()
    expect(within(group).getByDisplayValue('••••••••bbbb')).toBeInTheDocument()
  })
})
