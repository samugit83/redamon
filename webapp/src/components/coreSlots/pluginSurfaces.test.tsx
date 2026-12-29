/**
 * The core screens that list what a Core plugin registers, beside their own entries: the graph
 * page's table menu, the attack skills of a project, the chat's badge and the drawer's list.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

vi.mock('@/lib/corePlugins/index.generated', () => ({
  CORE_PLUGINS: [{ id: 'demo', version: '1.0.0', displayName: 'Demo' }],
  CORE_PLUGIN_ENTRIES: [{
    id: 'demo',
    register: (hooks: import('@/lib/coreHooks/webapp').WebappHooks) => {
      hooks.addSlotEntry({ slot: 'redZone.sections', id: 'demo:table', label: 'Demo table', load: async () => ({ default: () => null }) })
      hooks.addAttackSkill({ id: 'demo_skill', name: 'Demo skill', description: 'What the demo skill does', shortLabel: 'DEMO' })
      // The agent refuses this plugin's half for it; the core's own row stays the only one here.
      hooks.addAttackSkill({ id: 'ssrf', name: 'Not the core’s', description: 'x', shortLabel: 'X' })
    },
  }],
}))
vi.mock('@/hooks/useCan', () => ({ useCan: () => true, useRbacFlags: () => null }))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: null }), useOptionalProject: () => ({ userId: null }) }))
vi.mock('@/components/plugins/skills/PluginSkillRow', () => ({ PluginSkillRow: () => null }))
vi.mock('@/components/plugins/skills/usePluginSkillOverrides', () => ({
  usePluginSkillOverrides: () => ({ bySkill: new Map(), rowActions: {}, reload: vi.fn(), error: null }),
}))
vi.mock('@/components/projects/ProjectForm/sections/TradecraftResourcesAccordion', () => ({ TradecraftResourcesAccordion: () => null }))
vi.mock('@/lib/prisma', () => ({ default: { userAttackSkill: { findMany: async () => [] } } }))
vi.mock('@/lib/session', () => ({ requireUserAccess: async () => null }))
vi.mock('@/lib/authz/selfService', () => ({ requireSelfPermission: async () => null }))

import { GET } from '@/app/api/users/[id]/attack-skills/available/route'
import { getAttackPathConfig } from '@/app/graph/components/AIAssistantDrawer/phaseConfig'
import { ViewTabs } from '@/app/graph/components/ViewTabs'
import { AttackSkillsSection } from '@/components/projects/ProjectForm/sections/AttackSkillsSection'
import { AlertProvider, ToastProvider } from '@/components/ui'

beforeEach(() => { vi.stubGlobal('fetch', vi.fn(async () => new Response('[]'))) })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('the graph page’s table menu', () => {
  test('lists the plugin’s table last, and opens it as a view of its own', () => {
    const onViewChange = vi.fn()
    const { container } = render(<ViewTabs activeView="table" onViewChange={onViewChange} />)
    fireEvent.click(container.querySelector('svg.lucide-chevron-down')!)
    fireEvent.click(screen.getByRole('button', { name: /Demo table/ }))
    expect(onViewChange).toHaveBeenCalledWith('demo:table')
    expect(screen.queryByRole('button', { name: /Demo table/ })).toBeNull()
  })

  test('while it is open the menu’s tab carries its name', () => {
    render(<ViewTabs activeView="demo:table" onViewChange={vi.fn()} />)
    expect(screen.getByRole('tab', { name: /Demo table/ })).toHaveAttribute('aria-selected', 'true')
    expect(screen.queryByRole('tab', { name: /All Nodes/ })).toBeNull()
  })
})

describe('the plugin’s attack skill', () => {
  function section(builtIn: Record<string, boolean>) {
    const updateField = vi.fn()
    render(
      <QueryClientProvider client={new QueryClient()}><ToastProvider><AlertProvider>
        <AttackSkillsSection data={{ attackSkillConfig: { builtIn, user: {} } } as never} updateField={updateField} />
      </AlertProvider></ToastProvider></QueryClientProvider>,
    )
    return updateField
  }
  const toggle = () => screen.getByRole('switch', { name: 'Demo skill' })

  test('has a row, off until a person turns it on', () => {
    const updateField = section({ ssrf: true })
    expect(toggle()).toHaveAttribute('aria-checked', 'false')
    fireEvent.click(toggle())
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { ssrf: true, demo_skill: true }, user: {} })
  })

  test('never takes the place of the core’s skill of the same id', async () => {
    section({})
    expect(screen.queryByText('Not the core’s')).toBeNull()
    expect(getAttackPathConfig('ssrf').shortLabel).toBe('SSRF')
    const { builtIn } = await (await GET({} as never, { params: Promise.resolve({ id: 'u1' }) })).json()
    expect(builtIn.filter((s: { id: string }) => s.id === 'ssrf')).toHaveLength(1)
    expect(builtIn.at(-1)).toEqual({ id: 'demo_skill', name: 'Demo skill', description: 'What the demo skill does' })
  })

  test('has its own badge in the chat', () => {
    expect(getAttackPathConfig('demo_skill')).toMatchObject({ label: 'Demo skill', shortLabel: 'DEMO' })
  })
})
