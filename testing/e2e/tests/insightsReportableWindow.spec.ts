import { test, expect, type APIRequestContext, type Page } from '@playwright/test'
import { execFileSync } from 'node:child_process'
import { mintToken, signIn } from './auth'
import { envValue } from './uiLogin'

/**
 * A person's Real on a finding past the Priority Board's row cap reaches every Insights list.
 *
 * The board answers its first 2,000 rows, ranked ones first. A finding no triage run has scored
 * sits in "Not triaged yet", after every ranked row, so on a project with more than 2,000 ranked
 * findings a person's Real on one of the RedAmon agent's own findings never came back to Insights:
 * the Reportable card counted it ("4 found by the RedAmon agent"), and no list could show it.
 *
 * A throwaway project on .test hosts: 2,100 ranked candidates and 9 ranked findings a person
 * confirmed over MCP (synthetic graph rows), and 6 agent findings no run has scored. Four of the six
 * are marked Real through the board's own verdict route, as a person does on the board. Then, in a
 * real browser: the card counts 13 reportable and 4 found by the agent; "Act on these first" says it
 * shows 7 of the 13 and opens all of them; the Findings tab lists all 13 under Reportable, the four
 * agent findings included, and says what the board loaded; High-signal targets names the host only
 * an agent finding carries; an agent finding's drawer opens. No console error and no failed API call.
 *
 * The graph rows are written and removed with cypher-shell in the Neo4j container; afterAll deletes
 * the graph rows and the project. Requires the stack (the built webapp image). Run:
 *   REDAMON_USER=<user id> [REDAMON_NEO4J_CONTAINER=redamon-neo4j] [REDAMON_NEO4J_PASSWORD=...] \
 *     npx playwright test insightsReportableWindow
 * The Neo4j password defaults to the repository .env's NEO4J_PASSWORD.
 */

const USER = process.env.REDAMON_USER || ''
const NEO4J_CONTAINER = process.env.REDAMON_NEO4J_CONTAINER || 'redamon-neo4j'
const NEO4J_PASSWORD = process.env.REDAMON_NEO4J_PASSWORD || envValue('NEO4J_PASSWORD')
const PROJECT_NAME = 'insights-reportable-window-e2e'
const RANKED = 2100
const CONFIRMED_RANKED = 9
const AGENT = 6
const AGENT_REAL = 4
/** Ids go into the Cypher text, so only these characters are let through. */
const SAFE_ID = /^[A-Za-z0-9_-]{1,64}$/

test.skip(!USER, 'set REDAMON_USER')
test.describe.configure({ mode: 'serial' })
test.use({ launchOptions: { executablePath: process.env.CHROME || '/usr/bin/google-chrome' } })

let api: APIRequestContext
let projectId = ''

/** cypher-shell in the Neo4j container; the password travels in the environment, never in argv. */
function cypher(query: string): string {
  return execFileSync('docker', ['exec', '-e', 'NEO4J_USERNAME', '-e', 'NEO4J_PASSWORD', NEO4J_CONTAINER,
    'cypher-shell', '--format', 'plain', query], {
    env: { ...process.env, NEO4J_USERNAME: 'neo4j', NEO4J_PASSWORD },
    encoding: 'utf8', timeout: 120_000,
  })
}

function tenant(): string {
  if (!SAFE_ID.test(USER) || !SAFE_ID.test(projectId)) throw new Error('unexpected user or project id format')
  return `user_id: '${USER}', project_id: '${projectId}'`
}

function agentId(i: number): string { return `${projectId}-agent-${i}` }

function seed() {
  const t = tenant()
  // Ranked candidates below the confirmed rows' score, so those fill the board's first rows. A
  // ranked row's board host is the one its run stored (`triage_host`); an unscored agent finding's
  // is its own `host`.
  cypher(`UNWIND range(1, ${RANKED}) AS i
    CREATE (:Vulnerability {${t}, id: '${projectId}-cand-' + i, name: 'Synthetic candidate ' + i,
      severity: 'medium', source: 'nuclei', triage_host: 'h' + (i % 40) + '.example.test',
      triage_run_id: 'run-insights-window', triage_state: 'open', triage_status: 'unreviewed',
      triage_priority_score: 50.0 - i / 100.0, triage_tier: 'T3',
      triage_tier_rule: 'credible, with impact worth planning for', triage_disposition: 'candidate',
      triage_blocker: 'shared edge', triage_decided_by: 'rules', updated_at: datetime()})`)
  cypher(`UNWIND range(1, ${CONFIRMED_RANKED}) AS i
    CREATE (:Vulnerability {${t}, id: '${projectId}-confirmed-' + i, name: 'Synthetic token leak ' + i,
      severity: 'high', source: 'urlscan', triage_host: 'app.example.test',
      triage_run_id: 'run-insights-window', triage_state: 'open', triage_status: 'confirmed',
      triage_source: 'human', triage_verdict_channel: 'mcp', triage_priority_score: 59.7, triage_tier: 'T2',
      triage_tier_rule: 'credible, with impact worth planning for', triage_disposition: 'reportable',
      triage_decided_by: 'person', updated_at: datetime()})`)
  // The agent's own findings, never scored: one on a host no other finding names.
  cypher(`UNWIND range(1, ${AGENT}) AS i
    CREATE (:Vulnerability {${t}, id: '${projectId}-agent-' + i, name: 'Agent finding ' + i,
      severity: 'high', source: 'agent', host: CASE WHEN i = 4 THEN 'cdn.example.test' ELSE 'app.example.test' END,
      updated_at: datetime()})`)
}

function projectGraphRows(): number {
  const out = cypher(`MATCH (n) WHERE n.user_id = '${USER}' AND n.project_id = '${projectId}' RETURN count(n) AS c`)
  return Number(out.trim().split('\n').pop())
}

/** Every node of the project: the seeded rows and whatever creating the project wrote. */
function removeGraphRows(): number {
  cypher(`MATCH (n) WHERE n.user_id = '${USER}' AND n.project_id = '${projectId}' DETACH DELETE n`)
  return projectGraphRows()
}

test.beforeAll(async ({ playwright, baseURL }) => {
  test.setTimeout(300_000)
  api = await playwright.request.newContext({
    baseURL, extraHTTPHeaders: { cookie: `redamon-auth=${mintToken(USER)}` },
  })
  const res = await api.post('/api/projects', { data: { name: PROJECT_NAME, targetDomain: 'example.test' } })
  expect(res.ok(), `create project: ${res.status()}`).toBeTruthy()
  projectId = (await res.json()).id
  seed()
  // The person's Real, through the route the board's Real button calls.
  for (let i = 1; i <= AGENT_REAL; i++) {
    const v = await api.post('/api/triage/verdict', { data: { projectId, nodeId: agentId(i), status: 'confirmed' } })
    expect(v.ok(), `verdict on agent finding ${i}: ${v.status()} ${await v.text()}`).toBeTruthy()
  }
})

test.afterAll(async () => {
  if (projectId) {
    const left = removeGraphRows()
    const res = await api.delete(`/api/projects/${projectId}`)
    expect(left, 'graph rows of the throwaway project left').toBe(0)
    expect(res.ok(), `delete the throwaway project: ${res.status()}`).toBeTruthy()
  }
  await api?.dispose()
})

/** Console errors, page errors and failed API requests. */
function watch(page: Page) {
  const errors: string[] = []
  page.on('console', m => { if (m.type() === 'error') errors.push(`console: ${m.text().slice(0, 200)}`) })
  page.on('pageerror', e => errors.push(`pageerror: ${String(e.message).slice(0, 200)}`))
  page.on('response', r => {
    const url = new URL(r.url())
    if (url.pathname.startsWith('/api/') && r.status() >= 400) errors.push(`HTTP ${r.status()} ${url.pathname}`)
  })
  return errors
}

async function open(page: Page, baseURL: string, extra = '') {
  await signIn(page.context(), USER, baseURL)
  await page.context().addInitScript(() => {
    localStorage.setItem('redamon-v2-onboarding', JSON.stringify({ version: '2026-03-28-v2', acceptedAt: new Date().toISOString() }))
    localStorage.setItem('redamon-github-star-dismissed', '1')
  })
  await page.goto(`/insights?project=${encodeURIComponent(projectId)}${extra}`)
  await expect(page.getByRole('tablist', { name: 'Insights views' })).toBeVisible({ timeout: 45_000 })
  await page.waitForLoadState('networkidle', { timeout: 30_000 }).catch(() => {})
  await expect(page.getByText(/^Reading /)).toHaveCount(0, { timeout: 30_000 })
}

const reportable = CONFIRMED_RANKED + AGENT_REAL

test('the board itself leaves the agent findings past its first 2,000 rows', async () => {
  const all = await api.get(`/api/triage/findings?projectId=${projectId}&facets=0`)
  expect(all.ok()).toBeTruthy()
  const body = await all.json() as { findings: Array<{ id: string }>; total: number }
  expect(body.total).toBe(RANKED + CONFIRMED_RANKED + AGENT)
  expect(body.findings).toHaveLength(2000)
  expect(body.findings.some(f => f.id.includes('-agent-'))).toBe(false)
})

test('Overview: the card counts them, and Act on these first says how many it left out and opens them', async ({ page, baseURL }) => {
  const errors = watch(page)
  await open(page, baseURL!)
  await expect(page.getByRole('button', { name: `Reportable: ${reportable}. Open the worklist` })).toBeVisible()
  await expect(page.getByTestId('reportable-by-agent')).toHaveText(`${AGENT_REAL} found by the RedAmon agent`)
  await expect(page.getByTestId('act-now-more')).toHaveText(`Showing 7 of ${reportable} reportable findings.`)
  await expect(page.getByRole('button', { name: 'cdn.example.test: open its findings' })).toContainText('1 reportable')
  await expect(page.getByRole('button', { name: 'app.example.test: open its findings' }))
    .toContainText(`${CONFIRMED_RANKED + AGENT_REAL - 1} reportable`)

  await page.getByRole('button', { name: `All ${reportable} reportable` }).click()
  await expect(page).toHaveURL(/[?&]view=findings/)
  await expect(page).toHaveURL(/[?&]disp=reportable/)
  const worklist = page.locator('#insights-worklist')
  await expect(worklist.locator('tbody tr[data-finding]')).toHaveCount(reportable)
  for (let i = 1; i <= AGENT_REAL; i++) {
    await expect(worklist.locator(`tr[data-finding="${agentId(i)}"]`)).toContainText(`Agent finding ${i}`)
  }
  // The two agent findings nobody decided stay past the cap, and the footer says what was loaded.
  await expect(worklist.locator(`tr[data-finding="${agentId(5)}"]`)).toHaveCount(0)
  await expect(worklist).toContainText(
    `the board loaded 2,004 of ${(RANKED + CONFIRMED_RANKED + AGENT).toLocaleString('en-US')} rows: its first 2,000, then 4 more that a person decided`)
  expect(errors).toEqual([])
})

test("Findings: Found by the RedAmon agent lists the agent's reportable findings, and one opens", async ({ page, baseURL }) => {
  const errors = watch(page)
  await open(page, baseURL!, '&view=findings&found=agent')
  const worklist = page.locator('#insights-worklist')
  await expect(worklist.locator('tbody tr[data-finding]')).toHaveCount(AGENT_REAL)
  await worklist.locator(`tr[data-finding="${agentId(4)}"]`).click()
  await expect(page).toHaveURL(new RegExp(`[?&]finding=${agentId(4)}`))
  await expect(page.getByRole('dialog')).toContainText('Agent finding 4')
  expect(errors).toEqual([])
})
