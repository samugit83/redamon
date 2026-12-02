/**
 * A plugin's nav screen and the feature-model gate (PLG-2). The gate's context value changes
 * whenever a model is saved (`savedVersion`), often in the gate the screen's own action opened.
 * The screen used to rebuild its action runner on that change, so every source reloaded page 1
 * (dropping the "Load more" pages) and posted its action again, a second model-spending call when
 * the action was `llm:invoke`.
 *
 * Run: npx vitest run --no-file-parallelism 'src/app/plugins/[pluginId]/[[...screen]]/PluginNavClient.test.tsx'
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import type { FeatureModelGateApi } from '@/components/shared/FeatureModelGate'
import type { NavScreen } from '@/lib/plugins/navScreens'

const h = vi.hoisted(() => ({ gate: null as unknown as FeatureModelGateApi }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('next/link', () => ({ default: ({ href, children, ...p }: { href: string; children: ReactNode }) => <a href={href} {...p}>{children}</a> }))
vi.mock('@/components/shared/FeatureModelGate', () => ({ useFeatureModelGate: () => h.gate }))

import { PluginNavClient } from './PluginNavClient'

const nav: NavScreen = {
  kind: 'ok', pluginId: 'echo', displayName: 'Echo', navLabel: 'Echo items', navIcon: 'list', screenPath: 'ui/home.json',
  screen: { type: 'list', source: { action: 'list_items' }, itemTitle: 'name', emptyText: 'Nothing yet' },
}

let fetchMock: ReturnType<typeof vi.fn>
const posts = () => fetchMock.mock.calls.filter(([u]) => String(u) === '/api/plugins/echo/actions/list_items')

beforeEach(() => {
  const fetchWithFeatureModel = vi.fn((_feature: unknown, doFetch: () => Promise<Response>) => doFetch())
  h.gate = { ensureFeatureModel: vi.fn(), fetchWithFeatureModel, userId: 'u1', savedVersion: 0 } as unknown as FeatureModelGateApi
  fetchMock = vi.fn(async (_url: string, init?: RequestInit) => {
    const { params } = JSON.parse(String(init?.body)) as { params: { cursor?: string } }
    const result = params.cursor === 'p2'
      ? { items: [{ name: 'Second item' }] }
      : { items: [{ name: 'First item' }], next: 'p2' }
    return new Response(JSON.stringify({ ok: true, result }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('a plugin nav screen when a feature model is saved', () => {
  test('the sources keep their pages and post nothing again', async () => {
    const { rerender } = render(<PluginNavClient nav={nav} handoffKey={null} />)
    expect(await screen.findByText('First item')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(await screen.findByText('Second item')).toBeInTheDocument()
    expect(posts()).toHaveLength(2)

    // The gate saved a model: a new context value, the same stable fetchWithFeatureModel.
    h.gate = { ...h.gate, savedVersion: 1 }
    rerender(<PluginNavClient nav={nav} handoffKey={null} />)
    await act(async () => { await new Promise(r => setTimeout(r, 0)) })

    expect(posts()).toHaveLength(2)
    expect(screen.getByText('First item')).toBeInTheDocument()
    expect(screen.getByText('Second item')).toBeInTheDocument()
  })
})
