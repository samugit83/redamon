import { test, expect, type Page, type APIRequestContext, type BrowserContext } from '@playwright/test'
import { readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { envValue } from './uiLogin'
import { Driver, mcpCall, newSession, sessionIds } from './aitlDriver'

/**
 * Each chat keeps its own model, end to end.
 *
 * One project whose model for new chats is a provider model. Chat A is switched to
 * Agent in the Loop in the drawer and run by the scripted driver; chat B, opened
 * afterwards, starts on the provider model and runs on it. Neither pick reaches the
 * other chat or the project, the history list shows each chat's model, and both
 * survive a reload. Changing the project's model then reaches only a new chat.
 *
 * The provider is an OpenAI-compatible endpoint that logs the model of every call
 * (REDAMON_E2E_MOCK_LLM_URL as the agent reaches it, REDAMON_E2E_MOCK_LLM_LOG as
 * this host reads its log): no real provider and no key. Skips without them, and
 * when Agent in the Loop or the MCP server is off. Signs in through the form with
 * REDAMON_E2E_USERNAME / REDAMON_E2E_PASSWORD, else UI_LOGIN_USERNAME /
 * UI_LOGIN_PASSWORD from .env, and removes its project, provider and token.
 */

const USER = process.env.REDAMON_E2E_USERNAME || envValue('UI_LOGIN_USERNAME')
const PASSWORD = process.env.REDAMON_E2E_PASSWORD || envValue('UI_LOGIN_PASSWORD')
const MOCK_URL = process.env.REDAMON_E2E_MOCK_LLM_URL || ''
const MOCK_LOG = process.env.REDAMON_E2E_MOCK_LLM_LOG || ''
const MOCK_MODEL = 'mock-model'
const LOOP_LABEL = 'Agent in the Loop'
// TEST-NET-1 (RFC 5737): never a real host, and neither run reaches a tool.
const TARGET_IP = '192.0.2.10'
const STATE_PATH = join(tmpdir(), `redamon-e2e-chat-model-${process.pid}.json`)

test.use({ trace: 'retain-on-failure', storageState: async ({}, use) => use(STATE_PATH) })
test.describe.configure({ mode: 'serial' })
test.setTimeout(300_000)
test.skip(!USER || !PASSWORD, 'no e2e login: set REDAMON_E2E_USERNAME / REDAMON_E2E_PASSWORD')
test.skip(!MOCK_URL || !MOCK_LOG, 'no mock provider: set REDAMON_E2E_MOCK_LLM_URL / REDAMON_E2E_MOCK_LLM_LOG')

let api: APIRequestContext
let userId = ''
let projectId = ''
let providerId = ''
let tokenId = ''
let driveToken = ''
let providerModel = ''
const sessions: Record<'A' | 'B' | 'C', string> = { A: '', B: '', C: '' }

// --- the mock provider's log ---------------------------------------------------------

function mockCalls(): { model: string }[] {
  return readFileSync(MOCK_LOG, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l))
}

// --- the UI ---------------------------------------------------------------------------

async function acceptOverlays(context: BrowserContext) {
  await context.addInitScript(() => {
    localStorage.setItem('redamon-v2-onboarding', JSON.stringify({
      version: '2026-03-28-v2', acceptedAt: new Date().toISOString(),
    }))
    localStorage.setItem('redamon-github-star-dismissed', '1')
  })
}

const input = (page: Page) => page.getByPlaceholder('Ask a question or type /skill...')
/** The drawer header's model chip: a button whose title is the model it shows. */
const chip = (page: Page) => page.locator('button[class*="modelBadge"]')

async function openDrawer(page: Page) {
  await page.goto(`/graph?project=${projectId}`)
  await page.waitForFunction(() => document.documentElement.style.getPropertyValue('--drawer-bottom') !== '')
  const fresh = page.getByRole('button', { name: 'Start new session' })
  await expect(async () => {
    if (!(await fresh.isVisible())) await page.getByRole('button', { name: 'Toggle AI Agent' }).click()
    await expect(fresh).toBeVisible({ timeout: 3_000 })
    await page.waitForTimeout(500)
    await expect(fresh).toBeVisible()
  }).toPass({ timeout: 90_000 })
}

async function newChat(page: Page) {
  await page.getByRole('button', { name: 'Start new session' }).click()
  await expect(input(page)).toBeEnabled({ timeout: 30_000 })
}

async function send(page: Page, text: string): Promise<string> {
  const before = await sessionIds(api, projectId)
  await input(page).fill(text)
  await page.getByRole('button', { name: 'Send message' }).click()
  return newSession(api, projectId, before)
}

async function pickModel(page: Page, search: string, option: string) {
  await chip(page).click()
  await expect(page.getByRole('heading', { name: 'Change Model (this chat only)' })).toBeVisible()
  await page.getByPlaceholder('Search models...').fill(search)
  await page.locator('[class*="modelListOptionName"]', { hasText: option }).first().click()
  await expect(page.getByRole('heading', { name: 'Change Model (this chat only)' })).toHaveCount(0)
}

/** The history row of a chat: its session id is the title of the short id it shows. */
function historyRow(page: Page, sessionId: string) {
  return page.locator('[class*="ConversationHistory-module"][class*="item"]', {
    has: page.locator(`[title="${sessionId}"]`),
  })
}

async function openFromHistory(page: Page, sessionId: string) {
  await page.getByRole('button', { name: 'Session history' }).click()
  await historyRow(page, sessionId).click()
  await expect(input(page)).toBeVisible({ timeout: 30_000 })
}

async function projectModel(): Promise<string> {
  const res = await api.get(`/api/projects/${projectId}`)
  expect(res.ok(), await res.text()).toBeTruthy()
  return (await res.json()).agentOpenaiModel
}

async function storedChatModel(sessionId: string): Promise<string | null> {
  const res = await api.get(`/api/conversations?projectId=${projectId}&sessionId=${sessionId}`)
  expect(res.ok(), await res.text()).toBeTruthy()
  const body = await res.json()
  const row = Array.isArray(body) ? body.find((c: { sessionId: string }) => c.sessionId === sessionId) : body
  return row?.agentModel ?? null
}

// --- lifecycle ---------------------------------------------------------------------------

test.beforeAll(async ({ browser }) => {
  const context = await browser.newContext({ storageState: undefined })
  await acceptOverlays(context)
  const page = await context.newPage()
  await page.goto('/login')
  await page.locator('#email').fill(USER)
  await page.locator('#password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Sign In' }).click()
  await expect(page).not.toHaveURL(/\/login(\?|$)/, { timeout: 60_000 })
  await context.storageState({ path: STATE_PATH })
  api = context.request
  userId = (await (await api.get('/api/auth/me')).json()).id

  const minted = await api.post(`/api/users/${userId}/mcp-tokens`, {
    data: { name: 'chat model e2e driver', scopes: ['recon:read', 'agent:loop'], profile: 'agent_in_the_loop',
            expiresInDays: 30, password: PASSWORD },
  })
  expect(minted.status(), await minted.text()).toBe(201)
  const mintedBody = await minted.json()
  tokenId = mintedBody.token.id
  driveToken = mintedBody.plaintext
  const tools = await mcpCall(api, driveToken, 'loop_wait_step', { waitSeconds: 1 })
  test.skip(tools.isError, `Agent in the Loop is off on this deployment: ${tools.text.slice(0, 120)}`)

  const provider = await api.post(`/api/users/${userId}/llm-providers`, {
    data: { providerType: 'openai_compatible', name: 'E2E mock provider', baseUrl: MOCK_URL,
            modelIdentifier: MOCK_MODEL, apiKey: 'e2e-mock-key' },
  })
  expect(provider.ok(), await provider.text()).toBeTruthy()
  providerId = (await provider.json()).id
  providerModel = `custom/${providerId}`

  const project = await api.post('/api/projects', {
    data: { name: `e2e chat model ${Date.now()}`, ipMode: true, targetIps: [TARGET_IP],
            agentOpenaiModel: providerModel, targetGuardrailEnabled: false },
  })
  expect(project.ok(), await project.text()).toBeTruthy()
  projectId = (await project.json()).id
  await context.close()
})

test.afterAll(async () => {
  if (projectId) await api?.delete(`/api/projects/${projectId}`)
  if (providerId) await api?.delete(`/api/users/${userId}/llm-providers/${providerId}`)
  if (tokenId) await api?.delete(`/api/users/${userId}/mcp-tokens/${tokenId}`)
  rmSync(STATE_PATH, { force: true })
})

test.beforeEach(async ({ context }) => {
  await acceptOverlays(context)
})

// --- scenarios ------------------------------------------------------------------------------

test('1. a chat switched to Agent in the Loop runs on the loop, and only that chat changes', async ({ page }) => {
  await openDrawer(page)
  await newChat(page)
  await expect(chip(page)).toHaveText(providerModel)

  // Picked before the chat's first message: the chat is created on it.
  await pickModel(page, 'loop', LOOP_LABEL)
  await expect(chip(page)).toHaveText(LOOP_LABEL)

  const callsBefore = mockCalls().length
  const d = new Driver(api, driveToken)
  sessions.A = await send(page, 'Chat A: runs on Agent in the Loop')
  d.session = sessions.A
  expect(await storedChatModel(sessions.A)).toBe('loop/mcp')

  await d.firstThink().then(think => d.submit(think.stepId, JSON.stringify({
    thought: 'CHAT-A done', reasoning: 'the e2e only checks which model answers', action: 'complete',
    completion_reason: 'chat A complete', updated_todo_list: [],
  })))
  await d.finish()
  await expect(page.getByText('This report was written by the e2e driver.')).toBeVisible({ timeout: 90_000 })

  // Every model call of chat A was a loop step: none reached the provider.
  expect(mockCalls().length).toBe(callsBefore)
  // The pick changed this chat, never the project.
  expect(await projectModel()).toBe(providerModel)
})

test('2. a new chat starts on the project model and runs on its provider, not the loop', async ({ page }) => {
  await openDrawer(page)
  await newChat(page)
  await expect(chip(page)).toHaveText(providerModel)

  const callsBefore = mockCalls().length
  sessions.B = await send(page, 'Chat B: runs on the provider')
  expect(await storedChatModel(sessions.B)).toBe(providerModel)

  await expect(page.getByText('Written by the e2e mock provider.')).toBeVisible({ timeout: 120_000 })
  const calls = mockCalls().slice(callsBefore)
  expect(calls.length).toBeGreaterThan(0)
  expect(new Set(calls.map(c => c.model))).toEqual(new Set([MOCK_MODEL]))

  // No step of chat B ever waited for a driver.
  const d = new Driver(api, driveToken)
  const waited = await d.wait(2, sessions.B)
  expect(waited.step).toBeNull()
  expect((waited.sessions ?? []).map((s: { sessionId?: string }) => s.sessionId)).not.toContain(sessions.B)

  // Chat A kept its own model.
  expect(await storedChatModel(sessions.A)).toBe('loop/mcp')
})

test('3. the history list shows each chat\'s model, and both survive a reload', async ({ page }) => {
  await openDrawer(page)
  await page.getByRole('button', { name: 'Session history' }).click()
  await expect(historyRow(page, sessions.A).locator('[class*="modelBadge"]')).toHaveText(LOOP_LABEL)
  await expect(historyRow(page, sessions.B).locator('[class*="modelBadge"]')).toHaveText(providerModel)
  await expect(historyRow(page, sessions.A).locator('[class*="modelBadgeLoop"]')).toHaveCount(1)
  await expect(historyRow(page, sessions.B).locator('[class*="modelBadgeLoop"]')).toHaveCount(0)

  await historyRow(page, sessions.A).click()
  await expect(chip(page)).toHaveText(LOOP_LABEL)
  await openFromHistory(page, sessions.B)
  await expect(chip(page)).toHaveText(providerModel)

  await page.reload()
  await openDrawer(page)
  await openFromHistory(page, sessions.A)
  await expect(chip(page)).toHaveText(LOOP_LABEL)
})

test('4. a pick on an existing chat changes that chat only', async ({ page }) => {
  await openDrawer(page)
  await openFromHistory(page, sessions.B)
  await pickModel(page, 'loop', LOOP_LABEL)
  await expect(chip(page)).toHaveText(LOOP_LABEL)
  await expect.poll(() => storedChatModel(sessions.B)).toBe('loop/mcp')

  await openFromHistory(page, sessions.A)
  await expect(chip(page)).toHaveText(LOOP_LABEL)
  // And back: B returns to the provider, A stays on the loop.
  await openFromHistory(page, sessions.B)
  await pickModel(page, 'E2E mock', 'E2E mock provider')
  await expect(chip(page)).toHaveText(providerModel)
  await expect.poll(() => storedChatModel(sessions.B)).toBe(providerModel)
  expect(await storedChatModel(sessions.A)).toBe('loop/mcp')
  expect(await projectModel()).toBe(providerModel)
})

test('5. the project\'s model for new chats reaches only chats created afterwards', async ({ page }) => {
  const saved = await api.put(`/api/projects/${projectId}`, { data: { agentOpenaiModel: 'loop/mcp' } })
  expect(saved.ok(), await saved.text()).toBeTruthy()

  await page.goto(`/projects/${projectId}/settings`)
  await expect(page.getByText('LLM Model for new chats').first()).toBeVisible({ timeout: 60_000 })

  await openDrawer(page)
  await openFromHistory(page, sessions.B)
  await expect(chip(page)).toHaveText(providerModel)

  await newChat(page)
  await expect(chip(page)).toHaveText(LOOP_LABEL)
  sessions.C = await send(page, 'Chat C: starts on the new project model')
  expect(await storedChatModel(sessions.C)).toBe('loop/mcp')
  expect(await storedChatModel(sessions.B)).toBe(providerModel)
  expect(await storedChatModel(sessions.A)).toBe('loop/mcp')

  // Stop chat C's run so it leaves nothing waiting for a driver.
  await page.getByRole('button', { name: 'Stop agent' }).click({ timeout: 30_000 })
  await expect(page.getByRole('button', { name: 'Resume agent' })).toBeVisible({ timeout: 60_000 })
})
