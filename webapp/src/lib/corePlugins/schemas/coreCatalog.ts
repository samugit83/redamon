import { z } from 'zod'
import { parseWith } from '@/lib/plugins/schemas/common'
import { accessHelp, distSource, pluginAccess } from '@/lib/plugins/schemas/listing'
import { corePluginId, range, sha256, version } from './fields'

/**
 * `catalog.json` of a Core plugin's dist repository, signed by the Core key. One plugin, every
 * published version. It has its own schema because a Core key's catalog may list only Core
 * plugins: a Sandboxed entry has none of these fields, so it refuses the whole catalog.
 *
 * Objects are not strict, as in the Sandboxed catalog: a field added later must not make every
 * older RedAmon refuse it.
 */
const release = z.object({
  version,
  coreHooks: range,
  // On the release, not on the plugin: the update check looks for the newest version that
  // supports a given RedAmon, before it downloads anything.
  redamon: range,
  sha256,
  size: z.number().int().min(1),
})

export const coreCatalogSchema = z
  .object({
    catalogVersion: z.literal(1),
    serial: z.number().int().min(1),
    /** Checked against the repository the bytes came from: a signature covers bytes, not places. */
    source: distSource,
    pluginId: corePluginId,
    plugins: z
      .array(
        z
          .object({
            id: corePluginId,
            displayName: z.string().min(1).max(60),
            description: z.string().min(1).max(500),
            runtime: z.literal('core', { error: 'this catalog may list only Core plugins' }),
            access: pluginAccess,
            accessHelp: accessHelp.optional(),
            releases: z.array(release).min(1).max(200),
          })
          .refine((p) => new Set(p.releases.map((r) => r.version)).size === p.releases.length, {
            message: 'lists a release version twice',
            path: ['releases'],
          }),
      )
      .length(1),
    revoked: z
      .array(z.object({ id: corePluginId, version, reason: z.string().min(1).max(500) }))
      .max(1000)
      .default([]),
  })
  .refine((c) => c.plugins.every((p) => p.id === c.pluginId), {
    message: 'lists another plugin than its own',
    path: ['plugins'],
  })
  .refine((c) => c.revoked.every((r) => r.id === c.pluginId), {
    message: 'revokes another plugin than its own',
    path: ['revoked'],
  })
  .refine((c) => c.source.endsWith(`/redamon-dist-${c.pluginId}`), {
    message: 'is not the repository of its plugin',
    path: ['source'],
  })

export type CoreCatalog = z.infer<typeof coreCatalogSchema>
export type CoreCatalogRelease = z.infer<typeof release>

export function parseCoreCatalog(input: unknown) {
  return parseWith(coreCatalogSchema, input)
}
