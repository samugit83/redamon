/**
 * Wiring of the Injection Point Scan in the project form and the workflow graph: group 6,
 * input/output/enrich maps on existing node types only, the partial-recon tool id, the
 * graph-inputs query, the input-logic tooltip and the presets that turn it on.
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'fs'
import { join } from 'path'
import { SECTION_INPUT_MAP, SECTION_NODE_MAP, SECTION_ENRICH_MAP } from './nodeMapping'
import { WORKFLOW_TOOLS } from './WorkflowView/workflowDefinition'
import { INPUT_LOGIC_TOOLTIPS } from './WorkflowView/inputLogicTooltips'
import { PARTIAL_RECON_SUPPORTED_TOOLS } from '@/lib/recon-types'
import { RECON_PRESETS } from '@/lib/recon-presets'

const SRC = join(__dirname, '../../..')
const read = (...parts: string[]) => readFileSync(join(...parts), 'utf8')

describe('Injection Point Scan wiring', () => {
  test('sits in group 6 under its own name and Prisma field', () => {
    expect(WORKFLOW_TOOLS.find(t => t.id === 'InjectionPointScan')).toMatchObject({
      label: 'Injection Point Scan', enabledField: 'injectionPointScanEnabled', group: 6, badge: 'both' })
  })

  test('reads fields, writes findings and enriches the fields', () => {
    expect(SECTION_INPUT_MAP.InjectionPointScan).toEqual(['BaseURL', 'Endpoint', 'Parameter', 'Technology'])
    expect(SECTION_NODE_MAP.InjectionPointScan).toEqual(['Vulnerability'])
    expect(SECTION_ENRICH_MAP.InjectionPointScan).toEqual(['Parameter', 'Endpoint'])
  })

  test('partial recon is supported and the graph-inputs route counts its inputs', () => {
    expect(PARTIAL_RECON_SUPPORTED_TOOLS.has('InjectionPointScan')).toBe(true)
    expect(read(SRC, 'app/api/recon/[projectId]/graph-inputs/[toolId]/route.ts')).toMatch(/InjectionPointScan: JS_TOOL,/)
  })

  test('the input-logic tooltip exists and names what the scan writes', () => {
    expect(INPUT_LOGIC_TOOLTIPS.InjectionPointScan).toBeDefined()
    const source = read(__dirname, 'WorkflowView/inputLogicTooltips.tsx')
    const block = source.slice(source.indexOf('const InjectionPointScan = ('), source.indexOf('const JsRecon = ('))
    for (const name of ['Parameter', 'Endpoint', 'Vulnerability', 'HAS_VULNERABILITY', 'AFFECTS_PARAMETER',
                        'injection_hints', 'form_hidden', 'holds no form value']) {
      expect(block.replace(/\s+/g, ' ')).toContain(name)
    }
    expect(block).not.toContain('—')
  })

  test('the node modal and the form both mount the section', () => {
    expect(read(__dirname, 'WorkflowView/WorkflowNodeModal.tsx'))
      .toContain("case 'InjectionPointScan': return <InjectionPointScanSection {...extendedProps} />")
    const form = read(__dirname, 'ProjectForm.tsx')
    expect(form).toContain("onRun={runPartial('InjectionPointScan')} onOpenAuth={openTargetTab} onOpenAgentSkills={openAttackTab}")
    expect(form).toContain('injectionPointTests={{ urlFields: formData.injectionPointScanProbeUrlFields ?? true, bodyFields: formData.injectionPointScanProbeBodyFields ?? true }}')
  })

  test('the partial modal disables Run with graph targets off and no URL', () => {
    const modal = read(__dirname, 'WorkflowView/PartialReconModal.tsx')
    expect(modal).toContain('const injectionPointNoUrls = isInjectionPointScan && !includeGraphTargets && !customUrls.trim()')
    expect(modal.match(/const runDisabled = [^\n]*/)?.[0]).toContain('injectionPointNoUrls')
  })

  test('exactly six presets turn the main switch on', () => {
    const on = RECON_PRESETS.filter(p => (p.parameters as Record<string, unknown>).injectionPointScanEnabled === true)
    expect(on.map(p => p.id).sort()).toEqual(['api-security', 'bug-bounty-deep', 'full-active-scan',
      'full-maximum-scan', 'parameter-injection', 'web-app-pentester'])
  })

  test('three of them also test URL fields, and none tests a form body', () => {
    const named = (key: string) => RECON_PRESETS.filter(p => (p.parameters as Record<string, unknown>)[key] === true).map(p => p.id).sort()
    expect(named('injectionPointScanProbeUrlFields')).toEqual(['full-active-scan', 'full-maximum-scan', 'parameter-injection'])
    expect(named('injectionPointScanProbeBodyFields')).toEqual([])
  })
})
