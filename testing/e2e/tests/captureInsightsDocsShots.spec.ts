import { test, expect, type APIRequestContext, type Locator, type Page } from '@playwright/test'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { mintToken, signIn } from './auth'

/**
 * Regenerates the wiki screenshots of Insights (redamon.wiki/Insights-Dashboard.md):
 * the top of the page, every Overview card, the Findings tab (charts, worklist,
 * Group by fix, the evidence drawer), Attack surface, Agent chains (with one
 * chain open) and the portfolio. Not an assertion suite: run it when those
 * surfaces change. A card the project has no data for is skipped. CVEs &
 * exploits has no shot until a project carries a CVE on a detected technology.
 *
 *   INSIGHTS_DOCS_PROJECT=<id> [INSIGHTS_DOCS_SURFACE_PROJECT=<id>] \
 *   [INSIGHTS_DOCS_CHAINS_PROJECT=<id>] [INSIGHTS_DOCS_PORTFOLIO=<id,id,...>] \
 *   [INSIGHTS_DOCS_OUT=/tmp/preview] \
 *     npx playwright test tests/captureInsightsDocsShots.spec.ts
 *
 * The shots show the project's hostnames, addresses and findings: use a lab
 * project on reserved .test names unless the project's owner has agreed to
 * publish its data. The portfolio lists only the projects named. The shots crop
 * out the top bar, which names the signed-in person. INSIGHTS_DOCS_OUT writes the
 * shots somewhere to look at first; the default is redamon.wiki/images.
 *
 * INSIGHTS_DOCS_TRIAGE=1 first ranks a never-triaged project with a rules-only
 * run: the project's review budget is set to 0 for the run, so no model is
 * called, and put back afterwards.
 */

const USER = process.env.REDAMON_USER || 'cmrzlj3xk0000ob3vo67o3igg'
const PROJECT = process.env.INSIGHTS_DOCS_PROJECT || ''
const SURFACE_PROJECT = process.env.INSIGHTS_DOCS_SURFACE_PROJECT || PROJECT
const CHAINS_PROJECT = process.env.INSIGHTS_DOCS_CHAINS_PROJECT || PROJECT
const PORTFOLIO = process.env.INSIGHTS_DOCS_PORTFOLIO || ''
const TRIAGE = process.env.INSIGHTS_DOCS_TRIAGE === '1'
const OUT = process.env.INSIGHTS_DOCS_OUT || join(__dirname, '..', '..', '..', 'redamon.wiki', 'images')
const VIEWPORT = { width: 1440, height: 900 }
// Element shots are taken in a tall window: an element taller than the window comes back clipped.
const TALL = { width: 1440, height: 2600 }

test.skip(!PROJECT, 'set INSIGHTS_DOCS_PROJECT')
test.describe.configure({ mode: 'serial' })
test.use({ launchOptions: { executablePath: process.env.CHROME || '/usr/bin/google-chrome' } })

let api: APIRequestContext

test.beforeAll(async ({ playwright, baseURL }) => {
  mkdirSync(OUT, { recursive: true })
  api = await playwright.request.newContext({
    baseURL, extraHTTPHeaders: { cookie: `redamon-auth=${mintToken(USER)}` },
  })
})

test.afterAll(async () => { await api.dispose() })

test.beforeEach(async ({ page, baseURL }) => {
  await signIn(page.context(), USER, baseURL!)
  // The account's saved theme wins over localStorage: answer the preference read
  // with dark, the wiki's theme, and never write the account's preferences.
  await page.route('**/api/user/preferences', async route => {
    if (route.request().method() !== 'GET') return route.fulfill({ status: 200, contentType: 'application/json', body: '{}' })
    const real = await route.fetch()
    const prefs = real.ok() ? await real.json() : {}
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...prefs, theme: 'dark' }) })
  })
  await page.context().addInitScript(() => {
    localStorage.setItem('redamon-v2-onboarding', JSON.stringify({ version: '2026-03-28-v2', acceptedAt: new Date().toISOString() }))
    localStorage.setItem('redamon-github-star-dismissed', '1')
    localStorage.setItem('redamon-theme', 'dark')
  })
  await page.setViewportSize(VIEWPORT)
})

async function settle(page: Page) {
  await page.waitForLoadState('networkidle', { timeout: 30_000 }).catch(() => {})
  await expect(page.getByText(/^Reading /)).toHaveCount(0, { timeout: 90_000 })
  await page.addStyleTag({ content: '* { animation: none !important; transition: none !important; caret-color: transparent !important; }' })
  // The app's own footer (host load, version) and the AI Navigator button are not Insights.
  await page.evaluate(() => {
    document.querySelectorAll('footer').forEach(f => { if (!f.closest('main')) (f as HTMLElement).style.display = 'none' })
    document.querySelectorAll('button[aria-label="AI Navigator"]').forEach(b => { (b as HTMLElement).style.display = 'none' })
  })
  // The pointer rests in the top bar (cropped out), or a chart under it shows its tooltip.
  await page.mouse.move(2, 2)
  await page.waitForTimeout(800)
}

async function openInsights(page: Page, project = PROJECT, extra = '') {
  await page.goto(`/insights?project=${encodeURIComponent(project)}${extra}`)
  await expect(page.getByRole('tablist', { name: 'Insights views' })).toBeVisible({ timeout: 45_000 })
  await settle(page)
}

async function openTab(page: Page, name: string) {
  // A tab's name carries its count ("Findings 56"), so match its start.
  const tab = page.getByRole('tab', { name: new RegExp(`^${name}`) })
  await tab.click()
  await expect(tab).toHaveAttribute('aria-selected', 'true')
  await settle(page)
}

/** The tab's content from the tab bar down, one window high. */
async function shootTab(page: Page, name: string) {
  await page.getByRole('tablist', { name: 'Insights views' }).evaluate(el => el.scrollIntoView({ block: 'start' }))
  await page.mouse.move(2, 2)
  await page.waitForTimeout(300)
  await shootWindow(page, name)
}

/** The page below the top bar, one window high: the top bar names the signed-in person. */
async function shootWindow(page: Page, name: string) {
  const main = await page.locator('main').first().boundingBox()
  const top = Math.ceil(main?.y ?? 0)
  await page.screenshot({ path: join(OUT, name), clip: { x: 0, y: top, width: VIEWPORT.width, height: VIEWPORT.height - top } })
}

/** One element, whole: taken in the tall window. Skipped when the page does not draw it. */
async function shoot(page: Page, target: Locator, name: string, maxHeight?: number) {
  if (await target.count() === 0) { console.log(`skip ${name}: not on the page`); return }
  await page.setViewportSize(TALL)
  await page.waitForTimeout(400)
  await target.scrollIntoViewIfNeeded()
  await page.mouse.move(2, 2)
  await page.waitForTimeout(300)
  const box = await target.boundingBox()
  if (box && maxHeight && box.height > maxHeight) {
    await page.screenshot({ path: join(OUT, name), clip: { x: box.x, y: box.y, width: box.width, height: maxHeight } })
  } else {
    await target.screenshot({ path: join(OUT, name) })
  }
  await page.setViewportSize(VIEWPORT)
}

const card = (page: Page, title: string) =>
  page.locator('section', { has: page.getByRole('heading', { name: title, exact: true }) }).first()
const group = (page: Page, label: string) => page.locator(`section[aria-label="${label}"]`).first()

test('a rules-only triage run on a never-triaged project', async ({ page }) => {
  test.skip(!TRIAGE, 'set INSIGHTS_DOCS_TRIAGE=1')
  test.setTimeout(600_000)
  const summary = await (await api.get(`/api/insights/summary?projectId=${PROJECT}`)).json()
  test.skip(summary.triaged === true, 'already triaged')
  const before = await (await api.get(`/api/projects/${PROJECT}`)).json()
  const budget = before.triageReviewBudget
  const set = await api.put(`/api/projects/${PROJECT}`, { data: { triageReviewBudget: 0 } })
  expect(set.ok(), `set the review budget to 0: ${set.status()}`).toBeTruthy()
  try {
    await page.goto(`/graph?project=${encodeURIComponent(PROJECT)}&table=triage`)
    await page.getByRole('button', { name: 'Start Triage' }).click({ timeout: 60_000 })
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByText('Off for this project')).toBeVisible({ timeout: 30_000 })
    await dialog.getByRole('button', { name: 'Start triage' }).click()
    await expect.poll(async () => {
      const s = await (await api.get(`/api/insights/summary?projectId=${PROJECT}`)).json()
      const pre = await (await api.get(`/api/triage/preflight?projectId=${PROJECT}`)).json()
      return s.triaged === true && !pre.liveRun
    }, { timeout: 540_000, intervals: [5_000] }).toBe(true)
  } finally {
    const back = await api.put(`/api/projects/${PROJECT}`, { data: { triageReviewBudget: budget } })
    expect(back.ok(), `restore the review budget: ${back.status()}`).toBeTruthy()
  }
})

test('the top of the page and every Overview card', async ({ page }) => {
  test.setTimeout(180_000)
  await openInsights(page)
  await shootWindow(page, 'insights-dashboard.png')
  await page.locator('[aria-label="Decision brief"] details summary').click()
  await shoot(page, page.locator('[aria-label="Decision brief"]'), 'insights-brief.png')
  await shoot(page, card(page, 'Act on these first'), 'insights-ov-act-first.png', 900)
  await shoot(page, card(page, 'High-signal targets'), 'insights-ov-high-signal.png', 900)
  await shoot(page, card(page, 'Attack surface at a glance'), 'insights-ov-surface.png')
  await shoot(page, card(page, 'Every finding, from where it was found to what was decided'), 'insights-finding-flow.png')
  await shoot(page, card(page, 'Priority Board status'), 'insights-ov-board-status.png')
  await shoot(page, card(page, 'Validation blockers'), 'insights-ov-blockers.png')
  await shoot(page, card(page, 'CVEs & exploit evidence'), 'insights-ov-cves.png')
  await shoot(page, card(page, 'Collection & coverage'), 'insights-ov-coverage.png')
})

test('the Findings tab: charts, worklist, Group by fix and the evidence drawer', async ({ page }) => {
  test.setTimeout(180_000)
  await openInsights(page)
  await openTab(page, 'Findings')
  await shootTab(page, 'insights-findings.png')
  await shoot(page, page.locator('#insights-worklist'), 'insights-worklist.png', 760)
  await shoot(page, group(page, 'How the board scored them'), 'insights-findings-scored.png')
  await shoot(page, group(page, 'Where they come from'), 'insights-findings-sources.png')
  await shoot(page, group(page, 'What to fix first'), 'insights-findings-fixes.png')
  await page.getByRole('button', { name: 'Group by fix' }).click()
  await settle(page)
  await shoot(page, page.locator('#insights-worklist'), 'insights-worklist-groups.png', 620)
  await page.getByRole('button', { name: 'Findings', exact: true }).click()
  await settle(page)
  await page.locator('#insights-worklist tbody tr[data-finding]').first().click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  await settle(page)
  // The drawer is as tall as the window: a window about as tall as its content leaves no empty strip.
  await page.setViewportSize({ width: VIEWPORT.width, height: 1150 })
  await page.waitForTimeout(500)
  await dialog.screenshot({ path: join(OUT, 'insights-evidence-drawer.png') })
})

test('Attack surface', async ({ page }) => {
  test.setTimeout(180_000)
  await openInsights(page, SURFACE_PROJECT)
  await openTab(page, 'Attack surface')
  await shootTab(page, 'insights-attack-surface.png')
})

test('Agent chains', async ({ page }) => {
  test.setTimeout(180_000)
  await openInsights(page, CHAINS_PROJECT)
  await openTab(page, 'Agent chains')
  await shootTab(page, 'insights-agent-chains.png')
  const chains = card(page, 'Attack chains')
  // A completed chain shows the whole story; a row opens on a click.
  const done = chains.locator('tr[data-chain]', { hasText: 'completed' }).first()
  await ((await done.count()) ? done : chains.locator('tr[data-chain]').first()).click()
  await settle(page)
  await shoot(page, chains, 'insights-chain-steps.png', 1000)
})

test('the portfolio, over the projects named', async ({ page }) => {
  test.skip(!PORTFOLIO, 'set INSIGHTS_DOCS_PORTFOLIO to project ids')
  test.setTimeout(300_000)
  await page.goto(`/insights?project=${encodeURIComponent(PROJECT)}&scope=portfolio&projects=${encodeURIComponent(PORTFOLIO)}`)
  await expect(page.getByRole('heading', { name: 'Exposure across your projects' })).toBeVisible({ timeout: 45_000 })
  await expect(page.locator('tr[data-project]').first()).toBeVisible({ timeout: 45_000 })
  await expect(page.getByText('reading…')).toHaveCount(0, { timeout: 240_000 })
  await settle(page)
  await shootWindow(page, 'insights-portfolio.png')
})
