import type { NextRequest } from 'next/server'
import { coreOperationResponse } from './maintenance'
import { coreAccessResponse } from './requireCoreAccess'

/**
 * A Core plugin's API route as the image build places it (scripts/place-core-plugins.mjs): the
 * plugin's own handler, asked only when its access allows `action`. Who may call it, and for
 * which project, is the handler's to check, as in every route of the core.
 *
 * While a Core operation is under way only a read is answered: the plugin may be the one that is
 * leaving, and what it wrote now would outlive the deletion of its data.
 */
export function pluginRoute<Context>(
  pluginId: string,
  action: string,
  handler: (request: NextRequest, context: Context) => Response | Promise<Response>,
): (request: NextRequest, context: Context) => Promise<Response> {
  return async (request, context) => {
    const reads = request.method === 'GET' || request.method === 'HEAD'
    return (await coreAccessResponse(pluginId, action)) ?? (reads ? null : await coreOperationResponse()) ?? handler(request, context)
  }
}
