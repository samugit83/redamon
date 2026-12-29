import { z } from 'zod'
import { parseWith } from '@/lib/plugins/schemas/common'
import { corePluginId, name, range, relativePath, uniqueList, version } from './fields'

/**
 * `core-plugin.json`: what a Core plugin brings, where each part goes and what it owns. Another
 * file name than `plugin.json`, so no Sandboxed parser ever reads it. Strict at every level: a
 * key this contract version does not know is refused, never ignored.
 *
 * Shape only. Whether a page exists, whether an owned model is really the plugin's and whether
 * the overlay is safe are checked where the files are.
 */

/** A page name by AI Navigator's rule (agentic/navigator/wiki_index.py). */
const pageName = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,120}$/, 'must be a page name')

/** The Linux capabilities a plugin's container may ask for, each with its reason. */
export const CORE_PLUGIN_CAPABILITIES = ['NET_ADMIN', 'NET_RAW'] as const

const prismaName = z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/, 'must be a Prisma name')

/** What "Remove plugin and delete its data" deletes. Everything else stays. */
const owns = z.strictObject({
  models: uniqueList(z.string().regex(/^[A-Z][A-Za-z0-9]{0,63}$/, 'must be a Prisma model'), 50).optional(),
  columnResets: uniqueList(z.strictObject({ model: prismaName, column: prismaName }), 50).optional(),
  // `{project}` is one whole segment, so a pattern always stays under one project's own folders.
  paths: uniqueList(
    z
      .string()
      .max(200)
      .regex(
        /^[a-z][a-z0-9_-]*(\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*\/\{project\}(\/[A-Za-z0-9_][A-Za-z0-9_.-]*)+\/?$/,
        'must be a path under a project folder, with {project}',
      ),
    50,
  ).optional(),
  graphLabels: uniqueList(z.string().regex(/^[A-Z][A-Za-z0-9]{0,63}$/, 'must be a graph label'), 100).optional(),
  volumes: uniqueList(z.string().regex(/^[a-z][a-z0-9-]{1,100}$/, 'must be a volume name'), 20).optional(),
  logGroups: uniqueList(name, 20).optional(),
})

export const coreManifestSchema = z.strictObject({
  id: corePluginId,
  version,
  displayName: z.string().min(1).max(60),
  /** The Core contract versions it works with (CORE_HOOKS_VERSION). */
  coreHooks: range,
  /** The RedAmon versions it was tested with. */
  redamon: range,
  features: uniqueList(name, 20).optional(),
  services: z
    .strictObject({
      agent: relativePath.optional(),
      recon: relativePath.optional(),
      orchestrator: relativePath.optional(),
      graph_db: relativePath.optional(),
    })
    .optional(),
  webapp: relativePath.optional(),
  images: uniqueList(relativePath.regex(/^images\/[a-z0-9][a-z0-9-]{0,39}$/, 'must be images/<name>'), 10).optional(),
  compose: relativePath.optional(),
  /** Capabilities its overlay adds; the updater refuses one that is not listed here. */
  capabilities: uniqueList(
    z.strictObject({
      service: z.string().regex(/^[a-z][a-z0-9-]{1,100}$/, 'must be a compose service'),
      capability: z.enum(CORE_PLUGIN_CAPABILITIES),
      reason: z.string().min(10).max(200),
    }),
    10,
  ).optional(),
  /** Files unpacked as 0755. Every other file is 0644, whatever the archive says. */
  executables: uniqueList(relativePath, 100).optional(),
  generatorInputs: z
    .strictObject({
      recon_settings: relativePath.optional(),
      node_filters: relativePath.optional(),
      permissions: relativePath.optional(),
      schema_catalog: relativePath.optional(),
    })
    .optional(),
  /** Both lists only add to the core's own (safetyFloor.ts); neither can shorten them. */
  alwaysAvailable: uniqueList(name, 50).optional(),
  removalRefusedWhile: uniqueList(name, 50).optional(),
  owns: owns.optional(),
  docs: z.strictObject({ path: relativePath, home: pageName, gettingStarted: pageName.optional() }).optional(),
  tests: z
    .strictObject({
      agent: relativePath.optional(),
      recon: relativePath.optional(),
      orchestrator: relativePath.optional(),
      graph_db: relativePath.optional(),
      webapp: relativePath.optional(),
    })
    .optional(),
})

export type CoreManifest = z.infer<typeof coreManifestSchema>

export function parseCoreManifest(input: unknown) {
  return parseWith(coreManifestSchema, input)
}
