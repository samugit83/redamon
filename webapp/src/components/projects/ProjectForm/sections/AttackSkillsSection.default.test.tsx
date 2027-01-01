/**
 * Every built-in skill starts off in a new project (U2, §12, R-240, AC-46 for CVE (MSF)),
 * and a project that saved one on keeps it on. The form's fallback, the Prisma default and
 * the agent's default say the same (agentic/tests/test_prisma_default_parity.py holds the
 * agent side).
 */
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'

vi.mock('@/providers/ProjectProvider', () => ({ useProject: () => ({ userId: 'user-1' }) }))
vi.mock('@/components/ui/AlertModal', () => ({ useAlertModal: () => ({ alert: vi.fn(), alertError: vi.fn() }) }))

import { AttackSkillsSection } from './AttackSkillsSection'

type FormData = React.ComponentProps<typeof AttackSkillsSection>['data']

function draw(over: Partial<FormData> = {}) {
  render(<AttackSkillsSection data={{ hydraEnabled: false, ...over } as FormData} updateField={vi.fn()} />)
}

const cveSwitch = async () => screen.findByRole('switch', { name: 'CVE (MSF)' })

const BUILT_IN_NAMES = [
  'CVE (MSF)', 'CI/CD and Supply Chain', 'SQL Injection', 'ORM / NoSQL Injection', 'Cross-Site Scripting', 'Client-Side DOM Attacks', 'Cross-Origin Attacks', 'Server-Side Request Forgery',
  'Remote Code Execution', 'Insecure Deserialization', 'Template Injection', 'Path Traversal / LFI / RFI',
  'Race Conditions', 'Business Logic', 'API Protocol Attacks', 'Parser Differentials', 'Broken Access Control', 'OAuth / OIDC / SAML', 'Account Takeover', 'Web Cache Poisoning', 'HTTP Request Smuggling / Desync', 'XML External Entity',
  'Cryptographic Attacks', 'Credential Testing', 'Social Engineering Simulation', 'Availability Testing',
  'AI Feature Attacks', 'Cloud IAM',
]

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify([]), { status: 200 })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('built-in skill defaults', () => {
  test('new_project_shows_every_builtin_off: no saved config falls back to off', async () => {
    draw({ attackSkillConfig: undefined as unknown as FormData['attackSkillConfig'] })
    expect(await cveSwitch()).toHaveAttribute('aria-checked', 'false')
    for (const name of BUILT_IN_NAMES) {
      expect(screen.getByRole('switch', { name }), name).toHaveAttribute('aria-checked', 'false')
    }
  })

  test('a saved config without the key shows off, as the agent reads a missing key', async () => {
    draw({ attackSkillConfig: { builtIn: { sql_injection: true }, user: {} } as unknown as FormData['attackSkillConfig'] })
    expect(await cveSwitch()).toHaveAttribute('aria-checked', 'false')
  })

  test('saved_config_with_cve_on_stays_on', async () => {
    draw({ attackSkillConfig: { builtIn: { cve_exploit: true }, user: {} } as unknown as FormData['attackSkillConfig'] })
    expect(await cveSwitch()).toHaveAttribute('aria-checked', 'true')
  })

  test('the Prisma default for new rows has every built-in skill off', () => {
    const schema = readFileSync(path.resolve(__dirname, '../../../../../prisma/schema.prisma'), 'utf8')
    const line = schema.split('\n').find(l => /^\s*attackSkillConfig\s+Json\s+@default\(/.test(l))!
    const raw = line.match(/@default\("((?:[^"\\]|\\.)*)"\)/)![1].replace(/\\"/g, '"')
    const builtIn = JSON.parse(raw).builtIn
    expect(Object.keys(builtIn).length).toBeGreaterThan(0)
    expect(Object.entries(builtIn).filter(([, on]) => on !== false)).toEqual([])
  })
})
