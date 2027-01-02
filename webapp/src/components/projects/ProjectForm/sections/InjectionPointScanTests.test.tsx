/**
 * InjectionPointScanSection with a test switch: what each switch writes, what is off while
 * no test runs, who must prove the leads, the login hints and the time estimate.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sections/InjectionPointScanTests.test.tsx
 */
import { describe, test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, cleanup, fireEvent, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { JevSelectionProvider } from '@/hooks/useHasJevProvider'
import { InjectionPointScanSection, timeEstimate } from './InjectionPointScanSection'

vi.mock('../NodeInfoTooltip', () => ({ NodeInfoTooltip: () => null }))
vi.mock('@/components/ui', () => ({
  WikiInfoButton: () => null,
  Toggle: ({ checked, onChange, disabled, ...rest }: { checked: boolean; disabled?: boolean; onChange: (v: boolean) => void }) => (
    <button role="switch" aria-checked={checked} disabled={disabled}
            aria-label={(rest as Record<string, string>)['aria-label']} onClick={() => onChange(!checked)} />
  ),
}))

const SKILLS = { ssrf: true, sql_injection: true, rce: true }
const TESTING = {
  injectionPointScanEnabled: true, scanModules: ['resource_enum'], katanaEnabled: true,
  injectionPointScanMaxRps: 5, injectionPointScanWorkers: 4, injectionPointScanTimeout: 10,
  injectionPointScanMaxFieldsPerHost: 200, injectionPointScanMaxRequestsPerField: 120, injectionPointScanMaxRequestsTotal: 10000,
  attackSkillConfig: { builtIn: SKILLS },
}
const NO_TESTS = { injectionPointScanProbeUrlFields: false, injectionPointScanProbeBodyFields: false }
const NO_LOGIN = /No login is set up, so pages behind a login are not tested/

const fetchMock = vi.fn()
function profileIs(profile: unknown, ok = true) {
  fetchMock.mockResolvedValue({ ok, json: async () => ({ authProfile: profile }) })
}

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock)
  profileIs({ hasValue: true, reconEnabled: true })
})
afterEach(() => { cleanup(); fetchMock.mockReset(); vi.unstubAllGlobals() })

function renderSection(over: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) {
  const updateField = vi.fn()
  render(
    <QueryClientProvider client={new QueryClient()}>
      <InjectionPointScanSection data={{ ...TESTING, ...over } as never} updateField={updateField as never}
                                 projectId="p1" mode="edit" {...extra} />
    </QueryClientProvider>)
  return { updateField }
}
const sw = (name: string) => screen.getByRole('switch', { name }) as HTMLButtonElement

describe('the switches', () => {
  test.each([
    ['Test URL fields', 'injectionPointScanProbeUrlFields', true],
    ['Test form and JSON fields', 'injectionPointScanProbeBodyFields', true],
    ['SQL and XPath injection', 'injectionPointScanQuery', true],
    ['LDAP injection', 'injectionPointScanLdap', true],
    ['Template injection', 'injectionPointScanTemplate', true],
    ['NoSQL injection', 'injectionPointScanNosql', true],
    ['Open redirect', 'injectionPointScanRedirect', true],
    ['SOAP services', 'injectionPointScanSoap', true],
    ['Test field names too', 'injectionPointScanProbeNames', true],
    ['Test while logged in', 'injectionPointScanUseLogin', true],
  ])('%s writes %s', (label, key, shown) => {
    const { updateField } = renderSection()
    expect(sw(label).getAttribute('aria-checked')).toBe(String(shown))
    fireEvent.click(sw(label))
    expect(updateField).toHaveBeenCalledWith(key, !shown)
  })

  test('without Manage, form tests can be turned off and not on, and the reason is shown', () => {
    // The form's own check: only a loosened gate is refused.
    const changeRefusal = vi.fn((changes: Record<string, unknown>) =>
      changes.injectionPointScanProbeBodyFields === true ? { text: 'needs Manage' } : null)
    renderSection({ injectionPointScanProbeBodyFields: false }, { changeRefusal })
    expect(sw('Test form and JSON fields').disabled).toBe(true)
    expect(sw('Test URL fields').disabled).toBe(false)
    expect(screen.getByText('needs Manage')).toBeTruthy()
    cleanup()
    const { updateField } = renderSection({ injectionPointScanProbeBodyFields: true }, { changeRefusal })
    expect(sw('Test form and JSON fields').disabled).toBe(false)
    expect(screen.queryByText('needs Manage')).toBeNull()
    fireEvent.click(sw('Test form and JSON fields'))
    expect(updateField).toHaveBeenCalledWith('injectionPointScanProbeBodyFields', false)
  })

  test('what to look for waits for a test switch', () => {
    renderSection(NO_TESTS)
    for (const name of ['SQL and XPath injection', 'LDAP injection', 'Template injection', 'NoSQL injection',
                        'Open redirect', 'SOAP services', 'Test field names too', 'Test while logged in']) {
      expect(sw(name).disabled, name).toBe(true)
    }
    expect(sw('Test URL fields').disabled).toBe(false)
    expect(sw('Test form and JSON fields').disabled).toBe(false)
    // One line for what to look for, one for each of the two Jev rows that read a test's answer.
    expect(screen.getAllByText('Needs a test switch.')).toHaveLength(3)
  })

  test('URL tests alone are tests too', () => {
    renderSection({ injectionPointScanProbeBodyFields: false })
    expect(sw('SQL and XPath injection').disabled).toBe(false)
    expect(sw('SOAP services').disabled).toBe(false)
    expect(screen.getByText('Active')).toBeTruthy()
  })

  test('form tests alone are tests too, and say what they can do to the target', () => {
    renderSection({ injectionPointScanProbeUrlFields: false, injectionPointScanProbeBodyFields: true })
    expect(sw('SQL and XPath injection').disabled).toBe(false)
    expect(sw('Open redirect').disabled).toBe(false)
    // A description is asked for with GET.
    expect(sw('SOAP services').disabled).toBe(true)
    expect(screen.getByText('Active')).toBeTruthy()
    expect(screen.getByText(/^Sends POST requests\. This can create records or trigger emails on the target\./)).toBeTruthy()
  })

  test('the badge says whether anything is sent', () => {
    renderSection()
    expect(screen.getByText('Active')).toBeTruthy()
    cleanup()
    renderSection(NO_TESTS)
    expect(screen.getByText('Passive')).toBeTruthy()
  })

  test('every number has the name the plan gives it, and an emptied one takes its default', () => {
    const { updateField } = renderSection()
    for (const name of ['Requests per second', 'Parallel workers', 'Timeout (seconds)', 'Max fields per host',
                        'Max requests per field', 'Max requests in total']) {
      expect(screen.getByLabelText(name)).toBeTruthy()
    }
    const rps = screen.getByLabelText('Requests per second') as HTMLInputElement
    expect([rps.min, rps.max]).toEqual(['1', '50'])
    fireEvent.change(rps, { target: { value: '' } })
    fireEvent.blur(rps)
    expect(updateField).toHaveBeenCalledWith('injectionPointScanMaxRps', 5)
  })
})

describe('who proves the leads', () => {
  test.each([
    [{ ssrf: true, sql_injection: false, rce: true }, 'SQL Injection'],
    [{ ssrf: true, sql_injection: true, rce: false }, 'Template Injection'],
    [{ ssrf: false, sql_injection: false, rce: true }, 'SSRF and SQL Injection'],
  ])('%j asks for %s', (builtIn, names) => {
    const onOpenAgentSkills = vi.fn()
    renderSection({ attackSkillConfig: { builtIn } }, { onOpenAgentSkills })
    expect(screen.getByRole('alert').textContent).toContain(`nothing confirms some of them: turn on ${names} in`)
    fireEvent.click(screen.getByRole('button', { name: 'AI Agent > Agent Skills' }))
    expect(onOpenAgentSkills).toHaveBeenCalled()
  })

  test('either owner of a class is enough, and a class that is off asks for nobody', () => {
    renderSection({ attackSkillConfig: { builtIn: { ssrf: true, sql_injection: true, template_injection: true } } })
    expect(screen.queryAllByRole('alert')).toHaveLength(0)
    cleanup()
    renderSection({ injectionPointScanTemplate: false, attackSkillConfig: { builtIn: { ssrf: true, sql_injection: true } } })
    expect(screen.queryAllByRole('alert')).toHaveLength(0)
  })
})

describe('the login hints', () => {
  test.each([
    ['no profile', null], ['a profile without a value', { hasValue: false, reconEnabled: true }],
    ['a profile recon may not use', { hasValue: true, reconEnabled: false }],
  ])('%s: the alert opens Target & Modules', async (_name, profile) => {
    profileIs(profile)
    const onOpenAuth = vi.fn()
    renderSection({}, { onOpenAuth })
    expect(await screen.findByText(NO_LOGIN)).toBeTruthy()
    expect(fetchMock).toHaveBeenCalledWith('/api/projects/p1/auth-profile', expect.anything())
    fireEvent.click(screen.getByRole('button', { name: /Authenticated Session/ }))
    expect(onOpenAuth).toHaveBeenCalled()
  })

  test('a login recon can use, or a person who may not read it: nothing is said', async () => {
    renderSection()
    await waitFor(() => expect(fetchMock).toHaveBeenCalled())
    await Promise.resolve()
    expect(screen.queryByText(NO_LOGIN)).toBeNull()
    cleanup()
    profileIs(null, false)
    renderSection()
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2))
    expect(screen.queryByText(NO_LOGIN)).toBeNull()
  })

  test.each([[NO_TESTS], [{ injectionPointScanUseLogin: false }],
             [{ injectionPointScanEnabled: false }]])('with %j nobody is asked', over => {
    renderSection(over)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  test('a new project shows the plain note and asks nothing', () => {
    renderSection({}, { mode: 'create' })
    expect(screen.getByText(/Pages behind a login are tested only with a login set in/)).toBeTruthy()
    expect(screen.queryByText(NO_LOGIN)).toBeNull()
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('the time estimate', () => {
  const of = (over: Record<string, unknown> = {}) => timeEstimate({ ...TESTING, ...over } as never)

  test('200 quiet fields at 5 per second take about 10 minutes, half without names', () => {
    expect(of()).toContain('At 5 requests per second, 200 fields that do not react take about 9 minutes.')
    expect(of()).toContain('The whole limit of 10,000 requests takes about 33 minutes.')
    expect(of({ injectionPointScanProbeNames: false })).toContain('take about 5 minutes')
  })

  test('the slower of the two rates counts, and 0 is no ceiling', () => {
    expect(of({ roeGlobalMaxRps: 2 })).toMatch(/^At 2 requests per second.*about 83 minutes\. Under a rate ceiling/)
    expect(of({ roeGlobalMaxRps: 0 })).toMatch(/^At 5 requests/)
    expect(of({ roeGlobalMaxRps: 30 })).toMatch(/^At 5 requests/)
  })

  test('a Domain batch pays it for each group', () => {
    expect(of({ domainBatchMode: true })).toContain('33 minutes for each domain group.')
  })
})

describe('the Jev decisions', () => {
  const FIELDS = ['injectionPointScanJevRank', 'injectionPointScanJevErrors', 'injectionPointScanJevSsrf']

  function renderWithProvider(over: Record<string, unknown>) {
    fetchMock.mockImplementation(async (url: string) => ({
      ok: true, status: 200,
      json: async () => String(url).includes('llm-providers')
        ? [{ id: 'j', name: 'Synthetic Jev', providerType: 'jev', apiKey: '••••c0de', modelIdentifier: 'jev-1.13.0' }]
        : { authProfile: { hasValue: true, reconEnabled: true } },
    }))
    const updateField = vi.fn()
    render(
      <QueryClientProvider client={new QueryClient()}>
        <JevSelectionProvider ownerUserId="u1" selectedProviderId="j">
          <InjectionPointScanSection data={{ ...TESTING, ...over } as never} updateField={updateField as never} projectId="p1" />
        </JevSelectionProvider>
      </QueryClientProvider>)
    return { updateField, jev: () => screen.getAllByRole('group', { name: 'Jev hook' })
      .map(group => within(group).getByRole('button', { name: 'Jev' })) }
  }

  test('each control writes its own field', async () => {
    const { updateField, jev } = renderWithProvider({ aiInPipeline: true })
    expect(jev()).toHaveLength(3)
    for (const [i, field] of FIELDS.entries()) {
      await waitFor(() => expect(jev()[i]).toBeEnabled())
      fireEvent.click(jev()[i])
      expect(updateField).toHaveBeenLastCalledWith(field, true)
    }
  })

  test('they are off limits without AI in Pipeline, and say so', async () => {
    const { jev } = renderWithProvider({ aiInPipeline: false })
    for (const button of jev()) {
      expect(button).toBeDisabled()
      expect(button).toHaveAttribute('title', 'Enable "AI in Pipeline" in the Target tab to turn this on.')
    }
  })

  test('without a test switch the first two say that they need one, like the tests above them', () => {
    renderWithProvider({ aiInPipeline: true, ...NO_TESTS })
    expect(screen.getAllByText('Needs a test switch.')).toHaveLength(3)
    cleanup()
    renderWithProvider({ aiInPipeline: true })
    expect(screen.queryByText('Needs a test switch.')).toBeNull()
  })
})
