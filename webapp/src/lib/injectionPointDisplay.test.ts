import { describe, it, expect } from 'vitest'
import { readFileSync } from 'fs'
import { join } from 'path'
import {
  INJECTION_CLASS, INJECTION_PROOF, injectionPointDisplayFields, isInjectionPointFinding, parameterInjectionFields,
} from './injectionPointDisplay'

const lead = {
  source: 'injection_point_scan', injection_class: 'query_injection', needs_agent_confirmation: true,
  injection_field: 'q', injection_position: 'query', injection_where: 'value', injection_proof: 'boolean',
  injection_engine: '', injection_payload: "<random>' and '1'='1", injection_subtype: '', confidence: 0.7,
  http_method: 'GET', path: '/shop/search', evidence_snippet: 'the page showed no results',
}
const asMap = (fields: { label: string; value: string }[]) => Object.fromEntries(fields.map(f => [f.label, f.value]))

describe('injectionPointDisplayFields', () => {
  it('labels the codes the node stores and drops what is empty', () => {
    const f = asMap(injectionPointDisplayFields(lead, false))
    expect(f['Class']).toBe('Query injection (engine unknown)')
    expect(f['Status']).toMatch(/^Lead: waiting for the agent/)
    expect(f['Field']).toBe('q (query)')
    expect(f['Page']).toBe('GET /shop/search')
    expect(f['Rests on']).toMatch(/opposite answers/)
    expect(f['Confidence']).toBe('70%')
    expect(f['Engine']).toBeUndefined()
    expect(f['Server probably uses it for']).toBeUndefined()
  })

  it('says where the lead stands with the agent, and what recon proved itself', () => {
    expect(asMap(injectionPointDisplayFields(lead, true))['Status']).toBe('Confirmed by the agent')
    expect(asMap(injectionPointDisplayFields(lead))['Status']).toMatch(/^Lead: the agent proves it/)
    expect(asMap(injectionPointDisplayFields({ injection_class: 'open_redirect', needs_agent_confirmation: false }))['Status'])
      .toBe('Finding: proven by recon')
  })

  it('says when the name of the field reacted, and an SSRF lead\'s use', () => {
    expect(asMap(injectionPointDisplayFields({ ...lead, injection_where: 'name' }))['Field'])
      .toBe('q (query), the name itself reacted')
    expect(asMap(injectionPointDisplayFields({ injection_subtype: 'webhook' }))['Server probably uses it for']).toBe('webhook')
  })

  it('keeps an unknown code readable', () => {
    const f = asMap(injectionPointDisplayFields({ injection_class: 'new_class', injection_proof: 'new_proof' }))
    expect(f['Class']).toBe('new_class')
    expect(f['Rests on']).toBe('new_proof')
  })

  it('only this source has a block', () => {
    expect(isInjectionPointFinding('Vulnerability', lead)).toBe(true)
    expect(isInjectionPointFinding('Vulnerability', { source: 'nuclei' })).toBe(false)
    expect(isInjectionPointFinding('Parameter', lead)).toBe(false)
  })
})

describe('parameterInjectionFields', () => {
  it('shows the probable use, the reasons and the last test', () => {
    const f = asMap(parameterInjectionFields({
      injection_hints: ['url_fetch', 'redirect'], injection_hint_reasons: ['name', 'route'],
      injection_result: 'reacted', injection_reason: 'unexplained_break', form_hidden: true,
    }))
    expect(f['Probably']).toBe('an address the server may open; an address the browser is sent to')
    expect(f['Because of']).toBe('its name; the page it belongs to')
    expect(f['Last test']).toBe('reacted to test values: a test value broke the page and nothing explains it')
    expect(f['Form field']).toMatch(/^hidden/)
  })

  it('a parameter no scan looked at has nothing to show', () => {
    expect(parameterInjectionFields({ name: 'q', position: 'query' })).toEqual([])
  })
})

describe('the labels cover every value the mute catalog knows', () => {
  const catalog = JSON.parse(readFileSync(join(__dirname, 'nodeFilters/catalog.json'), 'utf8'))
  const kind = catalog.kinds['vuln.injection_point_scan']
    ?? Object.values(catalog.kinds as Record<string, { id?: string }>).find(k => k.id === 'vuln.injection_point_scan')

  it.each([['injection_class', INJECTION_CLASS], ['injection_proof', INJECTION_PROOF]] as const)('%s', (field, labels) => {
    expect(Object.keys(labels).sort()).toEqual([...kind.fields[field].values].sort())
  })
})
