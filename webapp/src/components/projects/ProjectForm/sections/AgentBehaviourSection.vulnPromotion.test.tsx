/**
 * The "Add Agent Findings to the Priority Board" toggle (agent-vulnerability plan §5.9).
 *
 * On by default in every layer: the Prisma column, AGENT_VULN_PROMOTION in
 * agentic/project_settings.py, and here. A project saved before the column
 * existed must show the agent's real behaviour (on), and a click writes the
 * boolean to the one column the agent reads.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/AgentBehaviourSection.vulnPromotion.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import {
  AgentBehaviourSection, AGENT_VULN_PROMOTION_DEFAULT, AGENT_VULN_PROMOTION_LABEL,
} from './AgentBehaviourSection'
import { field } from '@/lib/reconSettings/registry'

vi.mock('@/components/shared/ModelPicker', () => ({ ModelPicker: () => null }))
vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'u1' }) }))
vi.mock('@/components/ui', () => ({
  Toggle: (props: { checked: boolean; onChange: (v: boolean) => void; 'aria-label'?: string }) =>
    props['aria-label']
      ? (
        <input
          type="checkbox"
          aria-label={props['aria-label']}
          checked={props.checked}
          onChange={(e) => props.onChange(e.target.checked)}
        />
      )
      : null,
  WikiInfoButton: () => null,
}))

afterEach(cleanup)

function renderSection(initial: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  render(<AgentBehaviourSection data={initial as never} updateField={updateField as never} />)
  return { updateField, toggle: screen.getByLabelText(AGENT_VULN_PROMOTION_LABEL) as HTMLInputElement }
}

describe('the agent findings toggle', () => {
  test('a project with no value shows it on, the default of every layer', () => {
    expect(AGENT_VULN_PROMOTION_DEFAULT).toBe(true)
    expect(renderSection().toggle.checked).toBe(true)
  })

  test('a stored value is shown as it is', () => {
    expect(renderSection({ agentVulnPromotion: false }).toggle.checked).toBe(false)
    cleanup()
    expect(renderSection({ agentVulnPromotion: true }).toggle.checked).toBe(true)
  })

  test('turning it off writes false to agentVulnPromotion', () => {
    const { toggle, updateField } = renderSection({ agentVulnPromotion: true })
    fireEvent.click(toggle)
    expect(updateField).toHaveBeenCalledWith('agentVulnPromotion', false)
  })

  test('the registry and the Prisma column agree on the default', () => {
    const spec = field('agentVulnPromotion')
    expect(spec?.default).toBe(AGENT_VULN_PROMOTION_DEFAULT)
    expect(spec?.form_section).toBe('AgentBehaviourSection')
    const schema = readFileSync(join(process.cwd(), 'prisma', 'schema.prisma'), 'utf-8')
    expect(schema).toMatch(/agentVulnPromotion\s+Boolean\s+@default\(true\)\s+@map\("agent_vuln_promotion"\)/)
  })
})
