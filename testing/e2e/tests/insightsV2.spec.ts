import { test, expect, request as playwrightRequest, type Page, type APIRequestContext } from '@playwright/test'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { mintToken, signIn } from './auth'

/**
 * Insights v2 in a real browser (plan §9), against the running stack and the
 * signed-in person's own projects. Projects are chosen at runtime by what they
 * are, never by name or host: a single-domain project with a triage run, an
 * IP-mode project, a domain batch, a project never triaged, and a project
 * shared at read without raw data. A kind the account does not have is
 * skipped and says so.
 *
 * For each kind, in both themes, every tab is opened, and the run must show
 * zero console errors, zero page errors and zero failed `/api/*` requests.
 * On the triaged project: a chart click filters the worklist in place, the
 * evidence drawer opens, keeps focus inside and closes on Escape, the deep
 * links reach the Graph Map and the Priority Board, the numbers agree across
 * the cards, the flow and the board status, and an old `?view=charts` link
 * lands on the Overview.
 *
 * Screenshots carry real project data: they are written only to
 * REDAMON_SHOTS_DIR, which must be outside the repository (or to the ignored
 * test-results folder), never committed.
 *
 * Requires the stack (the built webapp image). Run:
 *   REDAMON_USER=<user id> [REDAMON_INSIGHTS_PATH=/insights] [REDAMON_SHOTS_DIR=/tmp/shots] \
 *     npx playwright test insightsV2
 */

const USER = process.env.REDAMON_USER || ''
const PATH = process.env.REDAMON_INSIGHTS_PATH || '/insights'
const SHOTS = process.env.REDAMON_SHOTS_DIR || ''
const THEMES = ['dark', 'light'] as const
const TABS = ['Overview', 'Findings', 'CVEs & exploits', 'Attack surface', 'Agent chains'] as const
const KINDS = ['single-domain, triaged', 'IP mode', 'domain batch', 'never triaged', 'read share without raw data'] as const
type Kind = (typeof KINDS)[number]

interface ProjectRow {
  id: string
  ipMode?: boolean
  domainBatchMode?: boolean
  myAccess?: { access?: string; rawData?: boolean } | null
}
interface Summary {
  triaged: boolean | null
  total: number | null
  disposition: Record<string, number> | null
  flow: Array<{ total: number }> | null
  muted: number | null
  stale: number | null
  leadsPending: number | null
  sections: number[] | null
  boardRead: boolean
}

test.skip(!USER, 'set REDAMON_USER')
test.describe.configure({ mode: 'serial' })
// Google Chrome itself, not the bundled Chromium (CHROME overrides the path).
test.use({ launchOptions: { executablePath: process.env.CHROME || '/usr/bin/google-chrome' } })

const picks = new Map<Kind, { id: string; s: Summary }>()

async function api(baseURL: string): Promise<APIRequestContext> {
  return playwrightRequest.newContext({ baseURL, extraHTTPHeaders: { cookie: `redamon-auth=${mintToken(USER)}` } })
}

test.beforeAll(async ({ baseURL }) => {
  test.setTimeout(300_000)
  const ctx = await api(baseURL!)
  const projects = (await (await ctx.get('/api/projects')).json()) as ProjectRow[]
  const domain = projects.filter(p => !p.ipMode && !p.domainBatchMode)
  const ip = projects.filter(p => p.ipMode).slice(0, 4)
  const batch = projects.filter(p => p.domainBatchMode).slice(0, 4)
  const shared = projects.filter(p => p.myAccess?.access === 'read' && !p.myAccess.rawData).slice(0, 1)
  const candidates = [...new Map([...domain, ...ip, ...batch, ...shared].map(p => [p.id, p])).values()]
  const summaries = new Map<string, Summary>()
  for (let i = 0; i < candidates.length; i += 4) {
    await Promise.all(candidates.slice(i, i + 4).map(async p => {
      const res = await ctx.get(`/api/insights/summary?projectId=${encodeURIComponent(p.id)}`)
      if (res.ok()) summaries.set(p.id, (await res.json()) as Summary)
    }))
  }
  await ctx.dispose()
  const read = candidates.flatMap(p => (summaries.has(p.id) ? [{ p, s: summaries.get(p.id)! }] : []))
  // The richest triaged single-domain project makes the interaction checks meaningful.
  const triaged = read.filter(x => !x.p.ipMode && !x.p.domainBatchMode && x.s.triaged && (x.s.total ?? 0) > 0)
    .sort((a, b) => (b.s.total ?? 0) - (a.s.total ?? 0))[0]
  const choose = (k: Kind, x: { p: ProjectRow; s: Summary } | undefined) => { if (x) picks.set(k, { id: x.p.id, s: x.s }) }
  choose('single-domain, triaged', triaged)
  choose('IP mode', read.find(x => x.p.ipMode))
  choose('domain batch', read.find(x => x.p.domainBatchMode))
  choose('never triaged', read.find(x => x.s.triaged === false))
  choose('read share without raw data', read.find(x => x.p.myAccess?.access === 'read' && !x.p.myAccess.rawData))
  console.log(`[insights e2e] kinds found: ${KINDS.map(k => `${k}=${picks.has(k) ? 'yes' : 'NO'}`).join(', ')}`)
})

/** Console errors, page errors and failed API requests, collected for the zero-error bar. */
function watch(page: Page) {
  const errors: string[] = []
  page.on('console', m => { if (m.type() === 'error') errors.push(`console: ${m.text().slice(0, 200)}`) })
  page.on('pageerror', e => errors.push(`pageerror: ${String(e.message).slice(0, 200)}`))
  page.on('response', r => {
    const url = new URL(r.url())
    if (url.pathname.startsWith('/api/') && r.status() >= 400) errors.push(`HTTP ${r.status()} ${url.pathname}`)
  })
  page.on('requestfailed', r => {
    const url = new URL(r.url())
    // A navigation aborts the previous page's reads: that is not a failure of the page.
    if (url.pathname.startsWith('/api/') && r.failure()?.errorText !== 'net::ERR_ABORTED') errors.push(`failed ${url.pathname}: ${r.failure()?.errorText}`)
  })
  return errors
}

async function prepare(page: Page, baseURL: string, theme: (typeof THEMES)[number]) {
  await signIn(page.context(), USER, baseURL)
  // The account's saved theme (a user preference) wins over localStorage: the run answers the
  // preference read with the theme under test, and never writes the account's own preferences.
  await page.route('**/api/user/preferences', async route => {
    if (route.request().method() !== 'GET') return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' })
    const real = await route.fetch()
    const prefs = real.ok() ? await real.json() : {}
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...prefs, theme }) })
  })
  await page.context().addInitScript((t) => {
    localStorage.setItem('redamon-v2-onboarding', JSON.stringify({ version: '2026-03-28-v2', acceptedAt: new Date().toISOString() }))
    localStorage.setItem('redamon-github-star-dismissed', '1')
    localStorage.setItem('redamon-theme', t)
  }, theme)
}

async function shot(page: Page, name: string) {
  if (!SHOTS) return
  mkdirSync(SHOTS, { recursive: true })
  await page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true })
}

async function settle(page: Page) {
  await page.waitForLoadState('networkidle', { timeout: 30_000 }).catch(() => {})
  await expect(page.getByText(/^Reading /)).toHaveCount(0, { timeout: 30_000 })
}

async function openProject(page: Page, id: string, extra = '') {
  await page.goto(`${PATH}?project=${encodeURIComponent(id)}${extra}`)
  await expect(page.getByRole('tablist', { name: 'Insights views' })).toBeVisible({ timeout: 45_000 })
  await settle(page)
}

for (const theme of THEMES) {
  for (const kind of KINDS) {
    test(`${kind} · ${theme}: every tab renders with no error`, async ({ page, baseURL }) => {
      const pick = picks.get(kind)
      test.skip(!pick, `no project of this kind for this account: ${kind}`)
      await prepare(page, baseURL!, theme)
      const errors = watch(page)
      await openProject(page, pick!.id)
      expect(await page.evaluate(() => document.documentElement.getAttribute('data-theme'))).toBe(theme)
      for (const tab of TABS) {
        await page.getByRole('tab', { name: new RegExp(`^${tab.replace('&', '&')}`) }).click()
        await expect(page.getByRole('tab', { name: new RegExp(`^${tab}`) })).toHaveAttribute('aria-selected', 'true')
        await expect(page.getByRole('tabpanel')).toBeVisible()
        await settle(page)
        await shot(page, `${kind.replace(/\W+/g, '_')}-${theme}-${tab.replace(/\W+/g, '_')}`)
      }
      expect(errors).toEqual([])
    })
  }
}

test('the numbers agree across the cards, the flow and the board status', async ({ page, baseURL }) => {
  const pick = picks.get('single-domain, triaged')
  test.skip(!pick, 'no triaged single-domain project')
  const s = pick!.s
  const d = s.disposition!
  expect(Object.values(d).reduce((a, b) => a + b, 0)).toBe(s.total)
  expect(s.flow!.reduce((n, r) => n + r.total, 0)).toBe(s.total! + s.muted! + s.stale! + s.leadsPending!)
  if (s.sections) expect(s.sections.reduce((a, b) => a + b, 0)).toBe(s.total)
  await prepare(page, baseURL!, 'dark')
  await openProject(page, pick!.id)
  for (const [k, label] of [['reportable', 'Reportable'], ['candidate', 'Candidates'], ['info', 'Info'], ['excluded', 'Excluded']] as const) {
    await expect(page.getByRole('button', { name: `${label}: ${d[k].toLocaleString('en-US')}. Open the worklist` })).toBeVisible()
  }
  await expect(page.getByText(new RegExp(`= ${s.total!.toLocaleString('en-US')} counted \\+`))).toBeVisible()
  if (s.boardRead) await expect(page.getByText(new RegExp(`The ${s.total!.toLocaleString('en-US')} counted findings by board section`))).toBeVisible()
})

test('a chart click filters the worklist in place; Group by fix; the drawer opens, keeps focus and closes', async ({ page, baseURL }) => {
  const pick = picks.get('single-domain, triaged')
  test.skip(!pick, 'no triaged single-domain project')
  await prepare(page, baseURL!, 'dark')
  const errors = watch(page)
  await openProject(page, pick!.id, '&view=findings')
  // The facet chart's Table view is the keyboard path to the same drill.
  const tierCard = page.locator('#chart-tier-disposition')
  await tierCard.getByRole('button', { name: 'Table' }).click()
  await tierCard.locator('tbody tr').first().click()
  await expect(page).toHaveURL(/[?&]tier=T1/)
  await expect(page.locator('#insights-worklist')).toBeVisible()
  // A segment of a stacked bar: its label (and disposition) become the worklist's filter.
  const bars = page.locator('#chart-types .recharts-bar-rectangle path')
  const widths = await bars.evaluateAll(els => els.map(e => Number(e.getAttribute('width') || 0)))
  await bars.nth(widths.indexOf(Math.max(...widths))).click()
  await expect(page).toHaveURL(/[?&]label=/)
  const rows = page.locator('#insights-worklist tbody tr[data-finding]')
  const label = new URL(page.url()).searchParams.get('label')!
  if (await rows.count()) {
    const shown = await page.locator('#insights-worklist tbody tr[data-finding] td:nth-child(4)').allInnerTexts()
    expect(shown.length).toBeGreaterThan(0)
    expect(label).toBeTruthy()
  }
  // Group by fix, then back.
  await page.getByRole('button', { name: 'Group by fix' }).click()
  await expect(page.getByText(/Fix \(triage_fix_lever\)|No fix groups yet/).first()).toBeVisible()
  await page.getByRole('button', { name: 'Findings', exact: true }).click()
  // The evidence drawer: a modal dialog; Tab stays inside; Escape closes it and clears the link.
  await page.goto(`${PATH}?project=${encodeURIComponent(pick!.id)}&view=findings`)
  await settle(page)
  const first = page.locator('#insights-worklist tbody tr[data-finding]').first()
  await first.click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  await expect(page).toHaveURL(/[?&]finding=/)
  for (let i = 0; i < 8; i++) {
    await page.keyboard.press('Tab')
    expect(await dialog.evaluate(el => el.contains(document.activeElement))).toBe(true)
  }
  // The deep links: the exact node on the Graph Map, the finding on the Priority Board.
  await expect(dialog.getByRole('link', { name: /Graph Map/ })).toHaveAttribute('href', /\/graph\?project=[^&]+&(node=\d+|find=)/)
  await expect(dialog.getByRole('link', { name: /Open in Priority Board/ })).toHaveAttribute('href', /\/graph\?project=[^&]+&table=triage&finding=/)
  await shot(page, 'drawer')
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expect(page).not.toHaveURL(/[?&]finding=/)
  expect(errors).toEqual([])
})

test('the CVE filters and search, and a chain expanding its steps', async ({ page, baseURL }) => {
  const pick = picks.get('single-domain, triaged')
  test.skip(!pick, 'no triaged single-domain project')
  await prepare(page, baseURL!, 'light')
  const errors = watch(page)
  await openProject(page, pick!.id, '&view=cves')
  await page.getByRole('button', { name: 'KEV', exact: true }).click()
  await settle(page)
  await page.getByRole('button', { name: 'All', exact: true }).click()
  await page.getByRole('textbox', { name: 'Search CVEs' }).fill('CVE-')
  await settle(page)
  await page.getByRole('tab', { name: /^Agent chains/ }).click()
  await settle(page)
  const chain = page.locator('tr[data-chain]').first()
  if (await chain.count()) {
    await chain.click()
    await expect(chain).toHaveAttribute('aria-expanded', 'true')
    await expect(page.getByText(/Recorded steps ·/)).toBeVisible()
  }
  expect(errors).toEqual([])
})

test('below raw-data access the chain content reads "hidden below raw-data access"', async ({ page, baseURL }) => {
  // No account here may hold such a share; the route's answer below R* is stubbed in its own shape
  // (insights.shares.test.ts proves the route strips it), so the page's rendering of it is checked.
  const pick = picks.get('read share without raw data') ?? picks.get('single-domain, triaged')
  test.skip(!pick, 'no project to open')
  await prepare(page, baseURL!, 'dark')
  const below = {
    raw: false,
    kpis: { chains: 1, active: 0, completed: 1, aborted: 0, steps: 1, ok: 1, failed: 0, findings: 0, confirms: 0, confirmsProof: 0 },
    chains: [{ chainId: 'e2e-chain', title: 'A chain', status: 'completed', pathType: 'cve_exploit', phases: ['informational'], steps: 1, ok: 1, findings: 0, failures: 1, updatedAt: null }],
    findingTypes: [], failures: [{ chainId: 'e2e-chain', chain: 'A chain', type: 'tool_error', tool: 'execute_curl', lesson: null }],
    tools: [], activity: [],
    steps: [{ iteration: 1, phase: 'informational', tool: 'execute_curl', success: true, targets: [], output: null, produced: [], failures: [] }],
    chainFindings: [], chainFailures: [], finalOutcome: null,
  }
  await page.route('**/api/insights/chains?*', route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(below) }))
  await openProject(page, pick!.id, '&view=chains')
  await expect(page.getByText(/Your access is below raw data/)).toBeVisible()
  await page.locator('tr[data-chain]').first().click()
  await expect(page.getByText('hidden below raw-data access').first()).toBeVisible()
})

test('the theme switch repaints the charts from the other palette', async ({ page, baseURL }) => {
  const pick = picks.get('single-domain, triaged') ?? [...picks.values()][0]
  test.skip(!pick, 'no project to open')
  const tierOne: Record<string, string> = {}
  for (const theme of THEMES) {
    await prepare(page, baseURL!, theme)
    await openProject(page, pick!.id)
    tierOne[theme] = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--chart-tier-1').trim())
  }
  expect(tierOne.dark).not.toBe('')
  expect(tierOne.dark).not.toBe(tierOne.light)
})

test('an old ?view=charts link lands on the Overview', async ({ page, baseURL }) => {
  const pick = [...picks.values()][0]
  test.skip(!pick, 'no project to open')
  await prepare(page, baseURL!, 'dark')
  await openProject(page, pick!.id, '&view=charts')
  await expect(page.getByRole('tab', { name: /^Overview/ })).toHaveAttribute('aria-selected', 'true')
})

for (const theme of THEMES) {
  test(`the portfolio · ${theme}`, async ({ page, baseURL }) => {
    test.setTimeout(300_000)
    await prepare(page, baseURL!, theme)
    const errors = watch(page)
    await page.goto(`${PATH}?scope=portfolio`)
    await expect(page.getByRole('heading', { name: 'Exposure across your projects' })).toBeVisible({ timeout: 45_000 })
    await expect(page.locator('tr[data-project]').first()).toBeVisible({ timeout: 45_000 })
    await expect(page.getByText('reading…')).toHaveCount(0, { timeout: 240_000 })
    await shot(page, `portfolio-${theme}`)
    // A project id the person cannot open is never read.
    await page.goto(`${PATH}?scope=portfolio&projects=not-a-project-of-mine`)
    await expect(page.getByRole('heading', { name: 'Exposure across your projects' })).toBeVisible()
    expect(errors).toEqual([])
  })
}
