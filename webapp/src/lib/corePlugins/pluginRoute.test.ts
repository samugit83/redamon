import { NextRequest, NextResponse } from 'next/server'
import { beforeEach, expect, test, vi } from 'vitest'

const { coreAccessResponse } = vi.hoisted(() => ({ coreAccessResponse: vi.fn() }))
vi.mock('./requireCoreAccess', () => ({ coreAccessResponse }))
import { pluginRoute } from './pluginRoute'

const request = new NextRequest('http://localhost/api/x', { method: 'POST' })
const handler = vi.fn(async (_request: NextRequest, context: { params: Promise<{ id: string }> }) => NextResponse.json(await context.params))
const context = { params: Promise.resolve({ id: '1' }) }
beforeEach(() => { vi.clearAllMocks() })

test('the plugin answers while its access allows the action', async () => {
  coreAccessResponse.mockResolvedValue(null)
  const response = await pluginRoute('example', 'change', handler)(request, context)
  expect(await response.json()).toEqual({ id: '1' })
  expect(coreAccessResponse).toHaveBeenCalledWith('example', 'change')
})

test('an ended access answers in its place', async () => {
  coreAccessResponse.mockResolvedValue(NextResponse.json({ code: 'core_access_locked' }, { status: 403 }))
  const response = await pluginRoute('example', 'change', handler)(request, context)
  expect(response.status).toBe(403)
  expect(handler).not.toHaveBeenCalled()
})
