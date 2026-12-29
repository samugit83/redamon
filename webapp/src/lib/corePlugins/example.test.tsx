/**
 * The example Core plugin's webapp part, through the real registries and the real screens. Its
 * code is imported from tests/fixtures/core_plugin_example: when it cannot load, this file fails.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'

vi.mock('@/lib/corePlugins/index.generated', async () => ({
  CORE_PLUGINS: [{ id: 'example-core-plugin', version: '1.0.0', displayName: 'Example Core plugin' }],
  CORE_PLUGIN_ENTRIES: [{ id: 'example-core-plugin', register: (await import('@core-plugin-example/index')).default }],
}))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/hooks/useCan', () => ({ useCan: () => true, useRbacFlags: () => null }))

import { coreState, plugin, serve, show, STATE } from '@/components/corePlugins/__testing__/coreScreens'
import { CoreSlotScreen } from '@/components/coreSlots/CoreSlot'
import { SLOTS } from '@/lib/coreHooks/webapp'
import { ViewTabs } from '@/app/graph/components/ViewTabs'
import { activeSlot } from './activeSlot'
import { CORE_PLUGIN_REGISTRY, slotDocsPage, slotEntries } from './runtime'

const TAB = 'example-core-plugin:example-tab'
const SECTION = 'example-core-plugin:example-section'

beforeEach(() => { serve({ [STATE]: coreState([plugin()]) }) })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('the example Core plugin in the webapp', () => {
  test('registers a screen in every slot, and the rows of its other parts', () => {
    expect(CORE_PLUGIN_REGISTRY.refused).toEqual([])
    expect(slotEntries('graph.tabs').map((e) => e.id)).toEqual([TAB])
    expect(slotEntries('project.settings.sections').map((e) => e.id)).toEqual([SECTION])
    expect(SLOTS.map((slot) => slotEntries(slot).length)).toEqual(SLOTS.map(() => 1))
    expect(CORE_PLUGIN_REGISTRY.logGroups.map((g) => g.group)).toEqual(['example_core_plugin'])
    expect(CORE_PLUGIN_REGISTRY.attackSkills.map((s) => s.id)).toEqual(['example_skill'])
    expect(CORE_PLUGIN_REGISTRY.agentTools.map((t) => [t.name, t.dangerous])).toEqual([['example_echo', false], ['example_touch', true]])
    expect(slotDocsPage(TAB)).toBe('example-core-plugin:Example-Feature')
    expect(slotDocsPage(SECTION)).toBeNull()
  })

  test('its tab comes after the core’s and opens its screen', () => {
    const onViewChange = vi.fn()
    render(<ViewTabs activeView={TAB} onViewChange={onViewChange} />)
    const tabs = screen.getAllByRole('tab')
    expect(tabs.at(-1)).toHaveTextContent('Example tab')
    expect(tabs.at(-1)).toHaveAttribute('aria-selected', 'true')
    fireEvent.click(tabs.at(-1)!)
    expect(onViewChange).toHaveBeenCalledWith(TAB)
  })

  test.each(['example-tab', 'example-table', 'example-card', 'example-section'])('its %s gets the project', async (name) => {
    show(<CoreSlotScreen id={`example-core-plugin:${name}`} projectId="p1" />)
    expect(await screen.findByText(/for project p1/)).toBeInTheDocument()
  })

  test('its screen gets the project, and is the active one only while it shows', async () => {
    const { unmount } = show(<CoreSlotScreen id={TAB} projectId="p1" />)
    expect(await screen.findByText(/for project p1/)).toBeInTheDocument()
    expect(activeSlot()).toBe(TAB)
    unmount()
    expect(activeSlot()).toBeNull()
  })
})
