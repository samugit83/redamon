import { NextResponse } from 'next/server'
import { docsRoute, PRIVATE } from '@/lib/corePlugins/docs/route'
import { docsStore } from '@/lib/corePlugins/docs/store'

/** GET /api/plugin-docs/<plugin>: the pages of an installed Core plugin's docs. */
export const GET = docsRoute<{ pluginId: string }>(async ({ pluginId }) => {
  const listing = await docsStore.listing(pluginId)
  return listing && NextResponse.json(listing, { headers: PRIVATE })
})
