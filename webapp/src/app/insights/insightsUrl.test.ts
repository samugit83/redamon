/** @vitest-environment node */
/**
 * Insights' URL state: a link reproduces the page, an unknown value is dropped
 * rather than becoming a filter that matches nothing, and an old `?view=charts`
 * link lands on the Overview.
 */
import { describe, test, expect } from 'vitest'
import { applyPatch, drillPatch, insightsHref, insightsSearch, parseInsightsUrl } from './insightsUrl'

const parse = (qs: string) => parseInsightsUrl(new URLSearchParams(qs))

describe('parseInsightsUrl', () => {
  test('defaults: the Overview, page 1, no filter', () => {
    const s = parse('')
    expect(s.view).toBe('overview')
    expect(s.page).toBe(1)
    expect(s.disp).toBeNull()
    expect(s.portfolio).toBe(false)
  })

  test('an old ?view=charts link lands on the Overview', () => {
    expect(parse('view=charts').view).toBe('overview')
    expect(parse('project=p1&view=charts').project).toBe('p1')
  })

  test('every enum is validated', () => {
    const s = parse('view=findings&disp=reportable&tier=T1&label=Secret&decided=review&mode=groups&leads=1')
    expect(s).toMatchObject({ view: 'findings', disp: 'reportable', tier: 'T1', label: 'Secret', decided: 'review', mode: 'groups', leads: true })
    const bad = parse('view=admin&disp=all&tier=T9&label=Domain&decided=me&mode=table&leads=yes&page=-3')
    expect(bad).toMatchObject({ view: 'overview', disp: null, tier: null, label: null, decided: null, mode: null, leads: false, page: 1 })
  })

  test('free text is trimmed and capped', () => {
    const s = parse(`q=${encodeURIComponent('  admin  ')}&host=${'h'.repeat(500)}`)
    expect(s.q).toBe('admin')
    expect(s.host).toHaveLength(200)
  })

  test('the portfolio scope and its project list, de-duplicated', () => {
    const s = parse('scope=portfolio&projects=a,b,,a')
    expect(s.portfolio).toBe(true)
    expect(s.projects).toEqual(['a', 'b'])
  })
})

describe('insightsSearch / insightsHref', () => {
  test('round trip', () => {
    const qs = 'project=p1&view=findings&disp=candidate&blocker=reachable+now+unknown&leads=1&page=3&finding=f-1'
    expect(parseInsightsUrl(new URLSearchParams(insightsSearch(parse(qs))))).toEqual(parse(qs))
  })

  test('defaults are left out', () => {
    expect(insightsHref('/insights', parse('view=overview&page=1'))).toBe('/insights')
    expect(insightsHref('/insights', parse('project=p1'))).toBe('/insights?project=p1')
  })

  test('the portfolio link keeps only its own keys', () => {
    expect(insightsSearch(parse('scope=portfolio&view=findings&disp=info&projects=a'))).toBe('scope=portfolio&projects=a')
  })
})

describe('drillPatch', () => {
  test("a chart's filters replace every other filter and reset the page, mode and open finding", () => {
    const cur = parse('project=p1&view=findings&disp=info&host=h&q=x&page=4&mode=groups&finding=f&leads=1')
    const next = applyPatch(cur, drillPatch({ tier: 'T1', disp: 'candidate' }))
    expect(next).toMatchObject({ project: 'p1', view: 'findings', tier: 'T1', disp: 'candidate', host: null, q: null, page: 1, mode: null, finding: null, leads: false })
  })

  test('an agent-lead drill turns the leads on', () => {
    expect(applyPatch(parse('view=findings'), drillPatch({ label: 'Vulnerability', leads: true })).leads).toBe(true)
  })
})

describe('the "Found by" filter', () => {
  test('agent or scanners, an unknown value dropped, and it survives the round trip', () => {
    expect(parse('found=agent').found).toBe('agent')
    expect(parse('found=scanners').found).toBe('scanners')
    expect(parse('found=me').found).toBeNull()
    const qs = 'project=p1&view=findings&found=agent'
    expect(insightsSearch(parse(qs))).toBe(qs)
  })

  test('a chart drill clears it like every other filter', () => {
    const next = applyPatch(parse('view=findings&found=agent'), drillPatch({ tier: 'T1' }))
    expect(next.found).toBeNull()
  })
})
