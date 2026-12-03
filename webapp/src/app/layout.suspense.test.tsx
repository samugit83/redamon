/**
 * SHELL-20: the root Suspense wraps the page only. Around the whole app, a page that suspended
 * blanked the header, footer and providers with it; now the shell stays and the page area shows
 * the route skeleton.
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi } from 'vitest'
import { use, type ReactNode } from 'react'
import { renderToString } from 'react-dom/server'

// Hoisted with the vi.mock factories below, which run before the imports.
const { pass } = vi.hoisted(() => ({ pass: ({ children }: { children?: unknown }) => children }))

vi.mock('@/providers/QueryProvider', () => ({ QueryProvider: pass }))
vi.mock('@/providers/AuthProvider', () => ({ AuthProvider: pass }))
vi.mock('@/providers/ProjectProvider', () => ({ ProjectProvider: pass }))
vi.mock('@/components/ui', () => ({ ToastProvider: pass, AlertProvider: pass }))
vi.mock('@/context/NavigationGuardContext', () => ({ NavigationGuardProvider: pass }))
vi.mock('@/components/shared/FeatureModelGate', () => ({ FeatureModelGateProvider: pass }))
vi.mock('@/components/ThemeDbBridge', () => ({ ThemeDbBridge: () => null }))
vi.mock('@/hooks/agentWsUrl', () => ({ resolveWsHint: () => null }))
vi.mock('@/components/layout', () => ({
  AppLayout: ({ children }: { children: ReactNode }) => (
    <div>
      <header>RedAmon header</header>
      <main>{children}</main>
      <footer>RedAmon footer</footer>
    </div>
  ),
}))

import RootLayout from './layout'

const never = new Promise<never>(() => {})

function SuspendingPage(): ReactNode {
  return use(never)
}

describe('root layout Suspense (SHELL-20)', () => {
  test('a page that suspends leaves the header and footer up, with the skeleton in its place', () => {
    const html = renderToString(<RootLayout><SuspendingPage /></RootLayout>)
    expect(html).toContain('RedAmon header')
    expect(html).toContain('RedAmon footer')
    expect(html).toContain('Loading the page…')
  })

  test('a page that renders is shown inside the shell', () => {
    const html = renderToString(<RootLayout><p>page body</p></RootLayout>)
    expect(html).toMatch(/<main>.*page body.*<\/main>/)
    expect(html).not.toContain('Loading the page…')
  })
})
