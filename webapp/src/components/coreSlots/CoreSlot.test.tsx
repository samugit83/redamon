/** A plugin screen that breaks says so in its own place; the page around it goes on. */
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'

vi.mock('@/lib/corePlugins/index.generated', () => ({
  CORE_PLUGINS: [{ id: 'demo', version: '1.0.0', displayName: 'Demo' }],
  CORE_PLUGIN_ENTRIES: [{
    id: 'demo',
    register: (hooks: import('@/lib/coreHooks/webapp').WebappHooks) => {
      const add = (name: string, load: () => Promise<{ default: () => null }>) =>
        hooks.addSlotEntry({ slot: 'insights.sections', id: `demo:${name}`, label: `Demo ${name}`, load })
      add('throws', async () => ({ default: () => { throw new Error('boom') } }))
      add('works', async () => ({ default: () => 'it works' as unknown as null }))
    },
  }],
}))

import { activeSlot, showSlot } from '@/lib/corePlugins/activeSlot'
import { slotEntries } from '@/lib/corePlugins/runtime'
import { CoreSlotPart, CoreSlotScreen } from './CoreSlot'

beforeEach(() => { vi.spyOn(console, 'error').mockImplementation(() => {}) })
afterEach(() => { cleanup(); vi.restoreAllMocks() })

test('one screen throws while the page draws: it says so, and the rest is there', async () => {
  render(<main>{slotEntries('insights.sections').map((e) => <CoreSlotPart key={e.id} entry={e} projectId="p1" />)}</main>)
  expect(await screen.findByRole('alert')).toHaveTextContent('Demo throws')
  expect(await screen.findByText('it works')).toBeInTheDocument()
})

test('a part of a core page does not become the active screen', async () => {
  render(<CoreSlotPart entry={slotEntries('insights.sections')[1]} projectId="p1" />)
  await screen.findByText('it works')
  expect(activeSlot()).toBeNull()
})

test('an id that no plugin registered draws nothing and marks nothing', () => {
  const { container } = render(<CoreSlotScreen id="gone:tab" projectId="p1" />)
  expect(container).toBeEmptyDOMElement()
  expect(activeSlot()).toBeNull()
})

test('a screen that goes after the next one came does not clear it', () => {
  const first = showSlot('demo:a')
  const second = showSlot('demo:b')
  first()
  expect(activeSlot()).toBe('demo:b')
  second()
  expect(activeSlot()).toBeNull()
})
