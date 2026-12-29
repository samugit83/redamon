import { z } from 'zod'
import { addFromRepository, addWithKey } from '@/lib/corePlugins/addPlugin'
import { coreOperation } from '@/lib/corePlugins/routeGuard'
import { distSource } from '@/lib/plugins/schemas/listing'

/**
 * POST /api/core-plugins/add `{accessKey}` or `{repository}` (Root, with its password): stores the key when
 * there is one, and answers the plugins it opens with their versions. Installs nothing.
 */
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const body = z.union([z.strictObject({ accessKey: z.string().max(10_000) }), z.strictObject({ repository: distSource })])

export const POST = coreOperation('add the plugin', body, ({ proof, body: sent }) => (
  'accessKey' in sent ? addWithKey({ proof, ...sent }) : addFromRepository({ proof, ...sent })))
