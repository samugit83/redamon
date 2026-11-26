import { test, expect, type Page } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { mintToken, signIn } from './auth'

/**
 * What the Priority Board set aside, on the two deliverable surfaces.
 *
 * A finding a person marked False positive, and one the board resolved, leave
 * the severity counts; one only an AI review flagged stays in them. Each
 * surface says how many of each, on its own line, hides a zero line, and shows
 * nothing at all when the board's state could not be read.
 *
 * Insights is served its summary by the test, so every case renders whatever
 * the project holds. The report is rendered on the server, so stubbing
 * a browser request could not exercise it: the test opens REDAMON_REPORT_HTML
 * when set (a report rendered from the project with gatherReportData and
 * generateReportHtml, as the report route does), else the project's newest
 * stored report. Set REDAMON_EXPECT_PERSON_FP to the number of findings a
 * person marked False positive when that report was rendered.
 *
 * Requires the stack (the built webapp image). Run:
 *   REDAMON_PROJECT=<id> REDAMON_USER=<owner id> npx playwright test reportJudgedCounts
 */

const PROJECT = process.env.REDAMON_PROJECT || ''
const USER = process.env.REDAMON_USER || ''
const EXPECT_PERSON_FP = process.env.REDAMON_EXPECT_PERSON_FP
const REPORT_HTML = process.env.REDAMON_REPORT_HTML

/** An Insights summary in the route's own shape, with the judged counts under test. */
function summaryWith(judged: unknown) {
  return {
    run: { id: 'run-e2e', status: 'completed', startedAt: '2026-11-01T00:00:00Z', finishedAt: '2026-11-01T00:10:00Z', scoreModelVersion: 'v3.12.0' },
    liveRun: null, triaged: true, total: 10,
    disposition: { reportable: 1, candidate: 6, info: 0, excluded: 3 },
    blockers: [{ blocker: 'reachable now unknown', count: 6 }], judged,
    infoSplit: { publicKeys: 0 }, sections: [7, 0, 0, 3], tiers: { T1: 1, T2: 2, T3: 3, T4: 1 },
    reportableTiers: { T1: 1, T2: 0, T3: 0, T4: 0 }, decidedBy: { rules: 9, review: 0, person: 1 },
    leadsPending: 0, stale: 0, muted: 0, flow: [], cveSignals: null, coverage: null, reconGaps: null, chains: 0,
    boardRead: true, access: { level: 'owner', raw: true },
  }
}

test.skip(!PROJECT || !USER, 'set REDAMON_PROJECT and REDAMON_USER')

test.beforeEach(async ({ context, baseURL }) => {
  await signIn(context, USER, baseURL!)
  await context.addInitScript(() => {
    localStorage.setItem('redamon-v2-onboarding', JSON.stringify({
      version: '2026-03-28-v2', acceptedAt: new Date().toISOString(),
    }))
    localStorage.setItem('redamon-github-star-dismissed', '1')
  })
})

async function openInsights(page: Page, judged: unknown) {
  await page.route('**/api/insights/summary*', route =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(summaryWith(judged)) }),
  )
  await page.goto(`/insights?project=${PROJECT}`)
  await expect(page.getByRole('region', { name: 'Decision brief' })).toBeVisible()
}

const excluded = (page: Page) => page.getByRole('button', { name: /^Excluded:/ })

test('Insights: the Excluded card says who set them aside; an AI flag stays counted', async ({ page }) => {
  await openInsights(page, { personFalsePositive: 1, resolved: 2, aiFlagged: 3 })
  await expect(excluded(page)).toContainText('1 false positive (a person) · 2 resolved')
  await expect(page.getByRole('region', { name: 'Decision brief' }))
    .toContainText('An AI review called 3 of the candidates a false positive; they stay counted until a person decides.')
})

test('Insights: no AI flag says nothing, and an unreadable count reads unknown', async ({ page }) => {
  await openInsights(page, { personFalsePositive: 0, resolved: 2, aiFlagged: 0 })
  await expect(page.getByRole('region', { name: 'Decision brief' })).not.toContainText('An AI review called')

  await page.unrouteAll()
  await openInsights(page, null)
  await expect(excluded(page)).toContainText('breakdown unknown')
})

test('Insights: at 390 px the Excluded card stays inside the screen', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await openInsights(page, { personFalsePositive: 1, resolved: 2, aiFlagged: 3 })
  const card = excluded(page)
  await card.scrollIntoViewIfNeeded()
  const box = await card.boundingBox()
  expect(box).not.toBeNull()
  expect(box!.x).toBeGreaterThanOrEqual(0)
  expect(box!.x + box!.width).toBeLessThanOrEqual(390)
})

test('Report: the board lines are printed in the scope table', async ({ page, playwright, baseURL }) => {
  if (REPORT_HTML) {
    await page.setContent(readFileSync(REPORT_HTML, 'utf8'))
  } else {
    const api = await playwright.request.newContext({
      baseURL, extraHTTPHeaders: { cookie: `redamon-auth=${mintToken(USER)}` },
    })
    const reports = await (await api.get(`/api/projects/${PROJECT}/reports`)).json() as { id: string }[]
    await api.dispose()
    test.skip(!Array.isArray(reports) || reports.length === 0, 'no report generated for this project yet')
    await page.goto(`/api/projects/${PROJECT}/reports/${reports[0].id}`)
  }
  const scope = page.locator('#scope')
  await expect(scope).toBeVisible()
  const row = scope.locator('tr', { hasText: 'Judged false positive by a person' })
  if (EXPECT_PERSON_FP && Number(EXPECT_PERSON_FP) > 0) {
    await expect(row).toHaveText(
      new RegExp(`Judged false positive by a person\\s*${EXPECT_PERSON_FP} finding\\(s\\) excluded from this report`))
  } else if (EXPECT_PERSON_FP === '0') {
    await expect(row).toHaveCount(0)
  }
  // An AI-only false positive is never worded as excluded.
  const ai = scope.locator('tr', { hasText: 'Flagged as likely false positive by AI review' })
  if (await ai.count()) await expect(ai).toContainText('still counted in this report')

  await page.setViewportSize({ width: 390, height: 844 })
  const table = scope.locator('table', { hasText: 'Total Graph Nodes' })
  expect(await table.evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0)
  if (await row.count()) {
    const box = await row.boundingBox()
    expect(box!.x + box!.width).toBeLessThanOrEqual(390)
  }
})
