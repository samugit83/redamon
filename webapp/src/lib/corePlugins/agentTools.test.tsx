/**
 * A Core plugin's own agent tools in a project's settings: a person sets their phases and forbids
 * them as they do a tool of the core, and the same approvals stand in front of a dangerous one.
 */
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { cleanup, fireEvent, screen } from '@testing-library/react'
import { render } from '@/hooks/__testing__/queryRender'

vi.mock('@/lib/corePlugins/index.generated', () => ({
  CORE_PLUGINS: [{ id: 'demo', version: '1.0.0', displayName: 'Demo' }],
  CORE_PLUGIN_ENTRIES: [{
    id: 'demo',
    register: (hooks: import('@/lib/coreHooks/webapp').WebappHooks) => {
      hooks.addAgentTool({ name: 'demo_strike', phases: ['exploitation'], dangerous: true })
      hooks.addAgentTool({ name: 'demo_look', phases: ['exploitation'], dangerous: false })
    },
  }],
}))
vi.mock('@/lib/prisma', () => ({ default: {} }))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'u1' }) }))
vi.mock('@/components/ui/WikiInfoButton', () => ({ WikiInfoButton: () => null }))
vi.mock('@/components/shared/ModelPicker', () => ({ ModelPicker: () => null }))

import { AgentBehaviourSection } from '@/components/projects/ProjectForm/sections/AgentBehaviourSection'
import { ToolMatrixSection } from '@/components/projects/ProjectForm/sections/ToolMatrixSection'
import { classifyField } from '@/lib/authz/settingsRisk'
import { field } from '@/lib/reconSettings/registry'
import { validateValue } from '@/lib/reconSettings/validators'

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url.endsWith('/mcp') ? { servers: [] } : {}))))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const boxes = (tool: string) => {
  const row = screen.getByText(tool).parentElement!
  return [...row.querySelectorAll<HTMLInputElement>('input[type=checkbox]')]
}

test('a row shows the plugin’s phases until the project sets its own, and a change starts from them', () => {
  const updateField = vi.fn()
  const { unmount } = render(<ToolMatrixSection data={{ agentToolPhaseMap: {} } as never} updateField={updateField} />)
  expect(boxes('demo_strike').map((b) => b.checked)).toEqual([false, true, false])
  fireEvent.click(boxes('demo_strike')[2])
  expect(updateField).toHaveBeenCalledWith('agentToolPhaseMap', { demo_strike: ['exploitation', 'post_exploitation'] })
  unmount()
  render(<ToolMatrixSection data={{ agentToolPhaseMap: { demo_strike: [] } } as never} updateField={updateField} />)
  expect(boxes('demo_strike').map((b) => b.checked)).toEqual([false, false, false])
})

test('it can be forbidden, in the form and by name', () => {
  const updateField = vi.fn()
  render(<AgentBehaviourSection data={{ roeForbiddenTools: [] } as never} updateField={updateField as never} />)
  fireEvent.click(screen.getByRole('checkbox', { name: 'demo_strike' }))
  expect(updateField).toHaveBeenCalledWith('roeForbiddenTools', ['demo_strike'])
  const spec = field('roeForbiddenTools')!
  expect(validateValue('roeForbiddenTools', spec, ['demo_strike', 'kali_shell'])).toBeNull()
  expect(validateValue('roeForbiddenTools', spec, ['demo_other'])).toMatch(/demo_strike/)
})

test.each<[string, Record<string, string[]>, Record<string, string[]>, string]>([
  ['opened earlier than its default', {}, { demo_strike: ['informational'] }, 'manage+exploit'],
  ['back to its default from a later phase', { demo_strike: ['post_exploitation'] }, {}, 'manage+exploit'],
  ['switched on again', { demo_strike: [] }, {}, 'manage+exploit'],
  ['moved later', {}, { demo_strike: ['post_exploitation'] }, 'write'],
  ['not dangerous', {}, { demo_look: ['informational'] }, 'write'],
])('a dangerous tool %s', (_case, before, after, needs) => {
  expect(classifyField('agentToolPhaseMap', before, after).needs).toBe(needs)
})
