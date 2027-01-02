/**
 * Pins AttackSkillsSection as it was before plugins added version controls (phase 06 step 6.7
 * changes it; this file was written and run green against the old component first): the
 * built-in skills with their toggles, the sub-settings that appear when a skill is on, and the
 * user-skills list with its Import control.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup, waitFor } from '@testing-library/react'

vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'user-1' }) }))
vi.mock('@/components/ui/AlertModal', () => ({ useAlertModal: () => ({ alert: vi.fn(), alertError: vi.fn() }) }))

import { AttackSkillsSection } from './AttackSkillsSection'

type FormData = React.ComponentProps<typeof AttackSkillsSection>['data']

function draw(over: Partial<FormData> = {}) {
  const data = { attackSkillConfig: { builtIn: {}, user: {} }, hydraEnabled: false, ...over } as FormData
  const updateField = vi.fn()
  render(<AttackSkillsSection data={data} updateField={updateField} />)
  return { updateField }
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify([]), { status: 200 })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('built-in skills', () => {
  test('lists the 28 built-in skills', async () => {
    draw()
    // Each built-in skill renders its name; count the "Active" badges on the skill cards.
    expect(await screen.findByText('SQL Injection')).toBeInTheDocument()
    expect(screen.getByText('Server-Side Request Forgery')).toBeInTheDocument()
    expect(screen.getByText('Cross-Site Scripting')).toBeInTheDocument()
    expect(screen.getByText('Availability Testing')).toBeInTheDocument()
    expect(screen.getByText('Template Injection')).toBeInTheDocument()
    // All off, so no sub-settings add a switch: one per skill.
    expect(screen.getAllByRole('switch')).toHaveLength(28)
  })

  test('Template Injection: turned on by its own id, and its settings show only while it is on', async () => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name: 'Template Injection' }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { template_injection: true }, user: {} })
    expect(screen.queryByRole('switch', { name: 'Sandbox escape to command execution' })).toBeNull()
    cleanup()

    draw({ attackSkillConfig: { builtIn: { template_injection: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: 'Sandbox escape to command execution' })).toBeInTheDocument()
  })

  test.each([
    ['OAuth / OIDC / SAML', 'federated_identity', 'Create or link test accounts'],
    ['Business Logic', 'business_logic', 'Complete value-changing actions'],
    ['Race Conditions', 'race_condition', 'Race orders, payments and balances'],
  ])('%s: turned on by its own id, and its setting shows only while it is on', async (name, id, setting) => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { [id]: true }, user: {} })
    expect(screen.queryByRole('switch', { name: setting })).toBeNull()
    cleanup()

    draw({ attackSkillConfig: { builtIn: { [id]: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: setting })).toBeInTheDocument()
  })

  test.each([
    ['ORM / NoSQL Injection', 'orm_nosql_injection'],
    ['Account Takeover', 'account_takeover'],
  ])('%s: turned on by its own id, and it brings no setting of its own', async (name, id) => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { [id]: true }, user: {} })
    cleanup()

    draw({ attackSkillConfig: { builtIn: { [id]: true }, user: {} } })
    expect(await screen.findByRole('switch', { name })).toHaveAttribute('aria-checked', 'true')
    expect(screen.getAllByRole('switch')).toHaveLength(28)
  })

  test('CI/CD and Supply Chain: turned on by its own id, and it brings no setting of its own', async () => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name: 'CI/CD and Supply Chain' }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { supply_chain_cicd: true }, user: {} })
    const off = screen.getAllByRole('switch').length
    cleanup()

    draw({ attackSkillConfig: { builtIn: { supply_chain_cicd: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: 'CI/CD and Supply Chain' })).toHaveAttribute('aria-checked', 'true')
    expect(screen.getAllByRole('switch')).toHaveLength(off)
  })

  test('AI Feature Attacks: turned on by its own id, and its setting shows only while it is on', async () => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name: 'AI Feature Attacks' }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { llm_application_attack: true }, user: {} })
    expect(screen.queryByRole('switch', { name: 'Let the assistant act and learn' })).toBeNull()
    cleanup()

    draw({ attackSkillConfig: { builtIn: { llm_application_attack: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: 'Let the assistant act and learn' })).toBeInTheDocument()
  })

  test('API Protocol Attacks: turned on by its own id, and its setting shows only while it is on', async () => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name: 'API Protocol Attacks' }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { api_protocol_attacks: true }, user: {} })
    expect(screen.queryByRole('switch', { name: 'Make real changes on test objects' })).toBeNull()
    cleanup()

    draw({ attackSkillConfig: { builtIn: { api_protocol_attacks: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: 'Make real changes on test objects' })).toBeInTheDocument()
  })

  test('Web Cache Poisoning: turned on by its own id, and its setting shows only while it is on', async () => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name: 'Web Cache Poisoning' }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { web_cache_poisoning: true }, user: {} })
    expect(screen.queryByRole('switch', { name: 'Send test values to caches' })).toBeNull()
    cleanup()

    draw({ attackSkillConfig: { builtIn: { web_cache_poisoning: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: 'Send test values to caches' })).toBeInTheDocument()
  })

  test('Cloud IAM: turned on by its own id, and its setting shows only while it is on', async () => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name: 'Cloud IAM' }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { cloud_iam: true }, user: {} })
    expect(screen.queryByRole('switch', { name: 'Create one test object in the cloud account' })).toBeNull()
    cleanup()

    draw({ attackSkillConfig: { builtIn: { cloud_iam: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: 'Create one test object in the cloud account' })).toBeInTheDocument()
  })

  test('Parser Differentials: turned on by its own id, and its setting shows only while it is on', async () => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name: 'Parser Differentials' }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { parser_differential: true }, user: {} })
    expect(screen.queryByRole('switch', { name: 'Create test accounts' })).toBeNull()
    cleanup()

    draw({ attackSkillConfig: { builtIn: { parser_differential: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: 'Create test accounts' })).toBeInTheDocument()
  })

  test('Cross-Origin Attacks: turned on by its own id, and its setting shows only while it is on', async () => {
    const { updateField } = draw()
    fireEvent.click(await screen.findByRole('switch', { name: 'Cross-Origin Attacks' }))
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', { builtIn: { cross_origin_attacks: true }, user: {} })
    expect(screen.queryByRole('switch', { name: 'Changes sent from another site' })).toBeNull()
    cleanup()

    draw({ attackSkillConfig: { builtIn: { cross_origin_attacks: true }, user: {} } })
    expect(await screen.findByRole('switch', { name: 'Changes sent from another site' })).toBeInTheDocument()
  })

  test('toggling a built-in skill writes attackSkillConfig', async () => {
    const { updateField } = draw()
    const toggles = await screen.findAllByRole('switch')
    fireEvent.click(toggles[0])
    expect(updateField).toHaveBeenCalledWith('attackSkillConfig', expect.objectContaining({ builtIn: expect.any(Object) }))
  })

  test('the brute-force toggle also syncs hydraEnabled', async () => {
    const { updateField } = draw({ attackSkillConfig: { builtIn: { brute_force_credential_guess: false }, user: {} } })
    await screen.findByText('Credential Testing')
    // The credential-testing card's switch is the one whose row holds that name.
    const row = screen.getByText('Credential Testing').closest('div')!.parentElement!.parentElement!
    fireEvent.click(row.querySelector('[role="switch"]')!)
    expect(updateField).toHaveBeenCalledWith('hydraEnabled', true)
  })
})

describe('user skills', () => {
  test('empty state links to Global Settings', async () => {
    draw()
    expect(await screen.findByText(/No user skills uploaded yet/i)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Global Settings/i })).toBeInTheDocument()
  })

  test('the Import from Community button is present', async () => {
    draw()
    expect(await screen.findByRole('button', { name: /Import from Community/i })).toBeInTheDocument()
  })

  test('user skills from the API are listed with a toggle', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) =>
      url.includes('/attack-skills')
        ? new Response(JSON.stringify([{ id: 's1', name: 'My Skill', description: 'desc', createdAt: new Date().toISOString() }]), { status: 200 })
        : new Response(JSON.stringify([]), { status: 200 }),
    ))
    draw()
    expect(await screen.findByText('My Skill')).toBeInTheDocument()
  })
})

describe('no plugin controls without the feature', () => {
  test('no Versions or Reset buttons when no projectId and no plugin summary', async () => {
    draw()
    await screen.findByText('SQL Injection')
    await waitFor(() => expect(screen.queryByRole('button', { name: /^Versions$/ })).toBeNull())
    expect(screen.queryByRole('button', { name: /Reset to factory/i })).toBeNull()
  })
})
