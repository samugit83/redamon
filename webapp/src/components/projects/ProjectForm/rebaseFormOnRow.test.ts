/**
 * The settings form's rebase onto a newer server row (PROJ-2), the pure part: what is taken, what is
 * kept, and what counts as a conflict. The form's wiring is in the settings page's projectRow test.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectForm/rebaseFormOnRow.test.ts
 */
import { describe, test, expect } from 'vitest'
import { rebaseFormOnRow } from './ProjectForm'

const BASE = { nmapEnabled: true, naabuRateLimit: 10, roeRawText: 'old rules', httpxCustomHeaders: ['X-A: 1'] }

describe('rebaseFormOnRow', () => {
  test('nothing edited: the form and its baseline are the row', () => {
    const row = { nmapEnabled: false, naabuRateLimit: 99, roeRawText: 'old rules', httpxCustomHeaders: ['X-A: 1'] }
    const out = rebaseFormOnRow(BASE, BASE, row)
    expect(out.form).toEqual(row)
    expect(out.baseline).toEqual(row)
    expect(out.edited).toEqual([])
    expect(out.conflicts).toEqual([])
  })

  test('an edit the server did not touch is kept, still unsaved; the rest is taken', () => {
    const form = { ...BASE, naabuRateLimit: 50 }
    const out = rebaseFormOnRow(form, BASE, { ...BASE, nmapEnabled: false })
    expect(out.form).toEqual({ ...BASE, nmapEnabled: false, naabuRateLimit: 50 })
    expect(out.baseline).toEqual({ ...BASE, nmapEnabled: false })
    expect(out.edited).toEqual(['naabuRateLimit'])
    expect(out.conflicts).toEqual([])
  })

  test('an unsaved RoE text is kept, unlike mergeServerRow, which forces the RoE artefacts', () => {
    const form = { ...BASE, roeRawText: 'my new rules' }
    const out = rebaseFormOnRow(form, BASE, { ...BASE, nmapEnabled: false })
    expect(out.form.roeRawText).toBe('my new rules')
    expect(out.conflicts).toEqual([])
  })

  test('an edit of a field the server changed too is a conflict, and the edit is kept', () => {
    const form = { ...BASE, naabuRateLimit: 50 }
    const out = rebaseFormOnRow(form, BASE, { ...BASE, naabuRateLimit: 99 })
    expect(out.form.naabuRateLimit).toBe(50)
    expect(out.baseline.naabuRateLimit).toBe(99)
    expect(out.conflicts).toEqual(['naabuRateLimit'])
  })

  test('the server made the same change: no conflict, and the field is no longer unsaved', () => {
    const form = { ...BASE, httpxCustomHeaders: ['X-A: 1', 'X-B: 2'] }
    const out = rebaseFormOnRow(form, BASE, { ...BASE, httpxCustomHeaders: ['X-A: 1', 'X-B: 2'] })
    expect(out.conflicts).toEqual([])
    expect(out.form).toEqual(out.baseline)
  })

  test('a field the row does not carry (a collaborator\'s read leaves out the owner\'s secrets) keeps the form\'s', () => {
    const form = { ...BASE, shodanKey: '' }
    const out = rebaseFormOnRow(form, { ...BASE, shodanKey: '' }, { ...BASE, nmapEnabled: false })
    expect(out.form.shodanKey).toBe('')
    expect(out.conflicts).toEqual([])
  })
})
