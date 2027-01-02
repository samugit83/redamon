/**
 * InjectionPointScanSection: the main switch, the text that says it sends nothing, and
 * the two alerts for a section that looks on but has nothing to do or nobody to prove
 * what it writes.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/InjectionPointScanSection.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { InjectionPointScanSection } from './InjectionPointScanSection'

vi.mock('../NodeInfoTooltip', () => ({ NodeInfoTooltip: () => null }))
vi.mock('@/components/ui', () => ({
  WikiInfoButton: ({ target }: { target: string }) => <a data-testid="wiki" data-target={target} />,
  Toggle: ({ checked, onChange, ...rest }: { checked: boolean; onChange: (v: boolean) => void }) => (
    <button role="switch" aria-checked={checked} aria-label={(rest as Record<string, string>)['aria-label']}
            onClick={() => onChange(!checked)} />
  ),
}))

afterEach(cleanup)

// Labels only: the tests are on by default, and then more skills have to be on.
const READY = {
  injectionPointScanEnabled: true, injectionPointScanProbeUrlFields: false, injectionPointScanProbeBodyFields: false,
  scanModules: ['http_probe', 'resource_enum'], katanaEnabled: true,
  attackSkillConfig: { builtIn: { ssrf: true } },
}
const NO_SOURCE = /Nothing finds input fields for this scan\. Turn on a crawler\./

function renderSection(data: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  render(
    <QueryClientProvider client={new QueryClient()}>
      <InjectionPointScanSection data={data as never} updateField={updateField as never} {...extra} />
    </QueryClientProvider>)
  return { updateField }
}

describe('InjectionPointScanSection', () => {
  test('the main switch writes its field and says that nothing is sent', () => {
    const { updateField } = renderSection({ ...READY, injectionPointScanEnabled: false })
    expect(screen.getByText(/Labels the input fields recon found .* Sends no request\./)).toBeTruthy()
    fireEvent.click(screen.getByRole('switch', { name: 'Enable Injection Point Scan' }))
    expect(updateField).toHaveBeenCalledWith('injectionPointScanEnabled', true)
  })

  test('a project saved before the field existed reads off', () => {
    renderSection({})
    expect(screen.getByRole('switch').getAttribute('aria-checked')).toBe('false')
    expect(screen.queryAllByRole('alert')).toHaveLength(0)
  })

  test('the wiki button points at its page', () => {
    renderSection(READY)
    expect(screen.getByTestId('wiki').getAttribute('data-target')).toBe('InjectionPointScan')
  })

  test('a section that is ready shows no alert', () => {
    renderSection(READY)
    expect(screen.queryAllByRole('alert')).toHaveLength(0)
  })

  test.each([
    ['Resource Enumeration is off in Scan Modules', { scanModules: ['http_probe'] }, true],
    ['every source is off', { katanaEnabled: false }, true],
    ['only path finders are on', { katanaEnabled: false, ffufEnabled: true, kiterunnerEnabled: true }, true],
    ['only OpenAPI is on', { katanaEnabled: false, openapiEnabled: true }, false],
    ['only JS Recon is on', { katanaEnabled: false, jsReconEnabled: true }, false],
    ['no scan module is stored', { scanModules: null }, true],
  ])('no source of fields: %s', (_name, over, shown) => {
    renderSection({ ...READY, ...over })
    expect(!!screen.queryByText(NO_SOURCE)).toBe(shown)
  })

  test('with SSRF off nobody proves the leads, and the alert opens Agent Skills', () => {
    const onOpenAgentSkills = vi.fn()
    renderSection({ ...READY, attackSkillConfig: { builtIn: { ssrf: false } } }, { onOpenAgentSkills })
    expect(screen.getByRole('alert').textContent).toMatch(/Half a cycle\..*turn on SSRF in/)
    fireEvent.click(screen.getByRole('button', { name: 'AI Agent > Agent Skills' }))
    expect(onOpenAgentSkills).toHaveBeenCalled()
  })

  test('a project without a skill map shows the alert as plain text where the form cannot switch tabs', () => {
    renderSection({ ...READY, attackSkillConfig: null })
    expect(screen.getByRole('alert').textContent).toContain('AI Agent > Agent Skills')
    expect(screen.queryByRole('button', { name: 'AI Agent > Agent Skills' })).toBeNull()
  })

  test('Run partial recon shows only while the module is on', () => {
    const onRun = vi.fn()
    renderSection(READY, { onRun })
    fireEvent.click(screen.getByRole('button', { name: /Run partial recon/ }))
    expect(onRun).toHaveBeenCalledTimes(1)
    cleanup()
    renderSection({ ...READY, injectionPointScanEnabled: false }, { onRun })
    expect(screen.queryByRole('button', { name: /Run partial recon/ })).toBeNull()
  })
})
