import { execFileSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'
import { loginThroughUi, envValue } from './uiLogin'
import { skipFirstRunScreens } from './rbacUsers'

/**
 * White-box mode in the real UI, against the running stack:
 *
 *  1. Project Settings > AI Agent > Source Code attaches a workspace folder (the white-box lab's WB1
 *     app, copied into a throwaway project's workspace) and shows the snapshot become ready.
 *  2. The Tool Matrix shows the code_analyst row with its note.
 *  3. In the agent drawer the chip reads Black-box, its menu offers White-box with the snapshot, the
 *     switch asks for confirmation, and then the chip reads White-box; going back is disabled.
 *
 * Screenshots go to test-results/white-box/. The project is deleted at the end. Needs the stack up,
 * UI_LOGIN_USERNAME / UI_LOGIN_PASSWORD in .env and the agent container (docker cp of the source).
 */

const SHOTS = join(__dirname, '..', 'test-results', 'white-box')
const LAB = join(__dirname, '..', '..', 'guinea_pigs', 'wb_code_lab', 'hidden_admin')

test.describe.configure({ mode: 'serial', timeout: 300_000 })

test('white-box: attach source, Tool Matrix row, drawer chip', async ({ page }) => {
  test.skip(!envValue('UI_LOGIN_USERNAME') || !envValue('UI_LOGIN_PASSWORD'), 'UI login missing from .env')
  mkdirSync(SHOTS, { recursive: true })
  await skipFirstRunScreens(page.context())
  await loginThroughUi(page)

  const created = await page.request.post('/api/projects', {
    data: { name: `wb-ui-${Date.now()}`, ipMode: true, targetIps: ['172.28.0.250'], targetGuardrailEnabled: false,
            agentOpenaiModel: 'deepseek/deepseek-v4-pro' },
  })
  expect(created.ok()).toBeTruthy()
  const projectId = (await created.json()).id as string
  try {
    // The person's own upload, as the Workspace drawer would place it.
    execFileSync('docker', ['exec', 'redamon-agent', 'mkdir', '-p', `/workspace/${projectId}/app-src`])
    execFileSync('docker', ['cp', `${LAB}/.`, `redamon-agent:/workspace/${projectId}/app-src`])

    await page.goto(`/projects/${projectId}/settings?tab=sourcecode`)
    const section = page.getByTestId('source-code-section')
    await expect(section).toBeVisible()
    await expect(page.getByTestId('sc-consent')).toContainText('deepseek/deepseek-v4-pro')
    await page.screenshot({ path: join(SHOTS, '01-source-code-empty.png'), fullPage: true })

    await page.getByTestId('sc-path').fill('app-src')
    await page.getByTestId('sc-attach').click()
    await page.getByRole('button', { name: /Attach and snapshot/ }).click()
    await expect(page.getByTestId('sc-current')).toContainText('workspace:app-src@', { timeout: 120_000 })
    await expect(page.getByTestId('sc-current')).toContainText('ready')
    await page.screenshot({ path: join(SHOTS, '02-source-code-ready.png'), fullPage: true })

    await page.getByTestId('sc-view-brief').click()
    await expect(page.getByTestId('sc-brief')).toContainText('/ops/v2/maint-9c41/export', { timeout: 30_000 })
    await page.screenshot({ path: join(SHOTS, '03-brief-or-index.png'), fullPage: true })

    await page.goto(`/projects/${projectId}/settings?tab=toolmatrix`)
    const note = page.getByTestId('tool-row-note-code_analyst')
    await note.scrollIntoViewIfNeeded()
    await expect(note).toContainText('White-box only')
    await page.screenshot({ path: join(SHOTS, '04-tool-matrix.png'), fullPage: true })

    await page.goto(`/graph?project=${projectId}`)
    const opener = page.getByRole('button', { name: /AI Agent|Agent|Assistant/i }).first()
    const chip = page.getByTestId('testing-mode-chip')
    if (!(await chip.isVisible().catch(() => false))) await opener.click().catch(() => {})
    await expect(chip).toBeVisible({ timeout: 30_000 })
    await expect(chip).toContainText('Black-box')
    await chip.click()
    await expect(page.getByTestId('testing-mode-white')).toBeEnabled({ timeout: 30_000 })
    await page.screenshot({ path: join(SHOTS, '05-chip-menu-black.png') })
    await page.getByTestId('testing-mode-white').click()
    await page.getByRole('button', { name: 'Switch to white-box' }).click()
    await expect(chip).toContainText('White-box', { timeout: 30_000 })
    await chip.click()
    await expect(page.getByRole('menuitem', { name: /Black-box/ })).toBeDisabled()
    await page.screenshot({ path: join(SHOTS, '06-chip-white.png') })
  } finally {
    await page.request.delete(`/api/projects/${projectId}`)
  }
})
