import { createHmac } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, expect, type BrowserContext, type Page } from '@playwright/test'
import { authSecret, signIn } from './auth'

/**
 * EvoGraph cross-session memory, driven through the real chat drawer: a chat
 * (a new one, or an existing one reopened from Session history) receives each
 * message in PRIOR_MESSAGES in turn, and every answer is saved with a
 * screenshot. Whether the prior sessions were loaded is read afterwards from
 * the agent's log and Neo4j, which this spec does not touch.
 *
 * It spends model credits on the project's agent model, so it runs only with
 * PRIOR_E2E=1:
 *   cd testing/e2e && PRIOR_E2E=1 PRIOR_PROJECT=<project id> \
 *     PRIOR_MESSAGES='["Without using any tool: what do you know about previous sessions on this project?"]' \
 *     npx playwright test evographPriorSessions
 *
 * PRIOR_SESSION=<session id> reopens that chat instead of starting one; with no
 * PRIOR_MESSAGES it only answers the decision the chat is paused on and waits.
 * PRIOR_APPROVE=1 approves every phase transition, PRIOR_ALLOW=1 allows every
 * dangerous tool. PRIOR_OUT names the folder for the answers (default
 * test-results/evograph/<label>), PRIOR_LABEL that label. PRIOR_USER signs in as
 * another account (a collaborator), PRIOR_SV with its session version.
 * PRIOR_RUN_MIN bounds each run (default 40 minutes).
 */

const USER = process.env.PRIOR_USER || process.env.REDAMON_USER || 'cmrzlj3xk0000ob3vo67o3igg'
const PROJECT = process.env.PRIOR_PROJECT || ''
const SESSION = process.env.PRIOR_SESSION || ''
const LABEL = process.env.PRIOR_LABEL || 'run'
const OUT = process.env.PRIOR_OUT || join(__dirname, '..', 'test-results', 'evograph', LABEL)
const INPUT = 'Ask a question or type /skill...'

function messages(): string[] {
  try {
    const parsed = JSON.parse(process.env.PRIOR_MESSAGES || '[]')
    return Array.isArray(parsed) ? parsed.filter((m): m is string => typeof m === 'string' && !!m.trim()) : []
  } catch {
    return []
  }
}

test.skip(process.env.PRIOR_E2E !== '1', 'spends model credits: set PRIOR_E2E=1')
test.skip(!PROJECT || (messages().length === 0 && !SESSION), 'set PRIOR_PROJECT and PRIOR_MESSAGES')

/**
 * signIn's token carries no `sv`, i.e. session version 0: an account signed out everywhere
 * since (a collaborator test account, often) refuses it. PRIOR_SV names the account's
 * current `users.session_version`.
 */
async function signInAt(context: BrowserContext, baseURL: string, sv: number) {
  const b64 = (s: string | Buffer) => Buffer.from(s).toString('base64url')
  const now = Math.floor(Date.now() / 1000)
  const data = `${b64(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${b64(JSON.stringify({
    sub: USER, role: 'admin', sv, iat: now, exp: now + 4 * 3600 }))}`
  const token = `${data}.${b64(createHmac('sha256', authSecret()).update(data).digest())}`
  await context.addCookies([{ name: 'redamon-auth', value: token, domain: new URL(baseURL).hostname,
    path: '/', httpOnly: true, sameSite: 'Lax' }])
}

test.beforeEach(async ({ context, baseURL }) => {
  if (process.env.PRIOR_SV) await signInAt(context, baseURL!, Number(process.env.PRIOR_SV))
  else await signIn(context, USER, baseURL!, 4 * 3600)
  await context.addInitScript(() => {
    localStorage.setItem('redamon-v2-onboarding', JSON.stringify({
      version: '2026-03-28-v2', acceptedAt: new Date().toISOString(),
    }))
    localStorage.setItem('redamon-github-star-dismissed', '1')
  })
})

async function openDrawer(page: Page) {
  await page.goto(`/graph?project=${PROJECT}`)
  await page.waitForFunction(() => document.documentElement.style.getPropertyValue('--drawer-bottom') !== '',
    undefined, { timeout: 60_000 })
  const fresh = page.getByRole('button', { name: 'Start new session' })
  await expect(async () => {
    if (!(await fresh.isVisible())) await page.getByRole('button', { name: 'Toggle AI Agent' }).click()
    await expect(fresh).toBeVisible({ timeout: 3_000 })
    await page.waitForTimeout(500)
    await expect(fresh).toBeVisible()
  }).toPass({ timeout: 60_000 })
  if (SESSION) {
    await page.getByRole('button', { name: 'Session history' }).click()
    // The row's session id sits in the title of its short-id badge.
    await page.locator(`span[title="${SESSION}"]`).first().click()
    // The reopened history is replayed into the drawer; a send before it settles is dropped.
    await page.waitForTimeout(5_000)
  } else {
    await fresh.click()
  }
  await expect(page.getByPlaceholder(INPUT)).toBeEnabled({ timeout: 60_000 })
}

/** Until the run is over: no Stop control and no decision waiting, for three polls in a row. */
async function waitForTheRun(page: Page, deadlineMs: number) {
  const stop = page.getByRole('button', { name: 'Stop agent' })
  const approve = page.getByRole('button', { name: 'Approve', exact: true })
  const allow = page.getByRole('button', { name: 'Allow', exact: true })
  // A Fireteam member's Allow sits inside its card, collapsed until its header is clicked.
  const waitingMember = page.getByRole('button').filter({ hasText: 'needs_confirmation' })
  await stop.waitFor({ state: 'visible', timeout: 30_000 }).catch(() => {})
  let quiet = 0
  const end = Date.now() + deadlineMs
  // isVisible() answers at once; isEnabled() waits for the element, with no limit here.
  const shown = async (button: typeof approve) => button.isVisible().catch(() => false)
  while (Date.now() < end) {
    if (process.env.PRIOR_APPROVE === '1' && await shown(approve) && await approve.isEnabled()) {
      await approve.click()
      quiet = 0
    } else if (process.env.PRIOR_ALLOW === '1' && await shown(allow.first())) {
      await allow.first().click()
      quiet = 0
    } else if (process.env.PRIOR_ALLOW === '1' && await shown(waitingMember.first())) {
      await waitingMember.first().click()
      quiet = 0
    } else if ((await stop.count()) === 0 && !(await shown(approve)) && !(await shown(allow.first()))) {
      quiet += 1
      if (quiet >= 3) return
    } else {
      quiet = 0
    }
    await page.waitForTimeout(2_000)
  }
  throw new Error('the run did not finish in time')
}

test('each message gets an answer in the chat', async ({ page }) => {
  test.setTimeout(60 * 60_000)
  mkdirSync(OUT, { recursive: true })
  const runMs = Number(process.env.PRIOR_RUN_MIN || 40) * 60_000
  await openDrawer(page).catch(async (e) => {
    await page.screenshot({ path: join(OUT, 'open-failed.png'), fullPage: true })
    throw e
  })
  const answers: Array<{ message: string, text: string }> = []
  if (messages().length === 0) {
    // A reopened chat paused on a decision: answer it and let the run end.
    await waitForTheRun(page, runMs)
    answers.push({ message: '', text: await page.locator('body').innerText() })
    await page.screenshot({ path: join(OUT, 'resumed.png'), fullPage: true })
  }
  for (const [i, message] of messages().entries()) {
    const input = page.getByPlaceholder(INPUT)
    await input.fill(message)
    await page.getByRole('button', { name: 'Send message' }).click()
    // A sent message leaves the box; one still there was never sent, and a run that never
    // started would otherwise read as a finished one.
    if (await input.inputValue() !== '') {
      await page.waitForTimeout(3_000)
      if (await input.inputValue() !== '') await input.press('Enter')
    }
    await expect(input, 'the message was not sent').toHaveValue('', { timeout: 15_000 })
    await waitForTheRun(page, runMs).catch(async (e) => {
      await page.screenshot({ path: join(OUT, `message-${i + 1}-unfinished.png`), fullPage: true })
      throw e
    })
    const text = await page.locator('body').innerText()
    answers.push({ message, text })
    await page.screenshot({ path: join(OUT, `message-${i + 1}.png`), fullPage: true })
  }
  writeFileSync(join(OUT, 'answers.json'), JSON.stringify({ project: PROJECT, session: SESSION || null, answers }, null, 2))
  expect(answers.length).toBe(Math.max(messages().length, 1))
})
