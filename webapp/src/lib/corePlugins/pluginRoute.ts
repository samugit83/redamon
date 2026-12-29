import type { NextRequest } from 'next/server'
import { coreAccessResponse } from './requireCoreAccess'

/**
 * A Core plugin's API route as the image build places it (scripts/place-core-plugins.mjs): the
 * plugin's own handler, asked only when its access allows `action`. Who may call it, and for
 * which project, is the handler's to check, as in every route of the core.
 */
export function pluginRoute<Context>(
  pluginId: string,
  action: string,
  handler: (request: NextRequest, context: Context) => Response | Promise<Response>,
): (request: NextRequest, context: Context) => Promise<Response> {
  return async (request, context) => (await coreAccessResponse(pluginId, action)) ?? handler(request, context)
}
