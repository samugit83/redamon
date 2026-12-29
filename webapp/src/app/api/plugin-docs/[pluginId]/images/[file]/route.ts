import { docsRoute } from '@/lib/corePlugins/docs/route'
import { docsStore } from '@/lib/corePlugins/docs/store'

/** GET /api/plugin-docs/<plugin>/images/<file> */
export const GET = docsRoute<{ pluginId: string; file: string }>(async ({ pluginId, file }) => {
  const image = await docsStore.image(pluginId, file)
  return image && new Response(new Uint8Array(image.bytes), {
    headers: {
      'Content-Type': image.type,
      'X-Content-Type-Options': 'nosniff',
      // Opened by itself it is still only a picture.
      'Content-Security-Policy': "default-src 'none'",
      'Cache-Control': 'private, max-age=300',
      Vary: 'Cookie',
    },
  })
})
