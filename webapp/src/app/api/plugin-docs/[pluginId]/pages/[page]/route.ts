import { NextResponse } from 'next/server'
import { docsRoute, PRIVATE } from '@/lib/corePlugins/docs/route'
import { docsStore } from '@/lib/corePlugins/docs/store'

/** GET /api/plugin-docs/<plugin>/pages/<Page>: one page, as Markdown nobody has cleaned. */
export const GET = docsRoute<{ pluginId: string; page: string }>(async ({ pluginId, page }) => {
  const found = await docsStore.page(pluginId, page)
  return found && NextResponse.json(found, { headers: PRIVATE })
})
