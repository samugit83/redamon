import { z } from 'zod'
import { distSource } from '@/lib/plugins/schemas/listing'
import { corePluginId, parseStrict, sha256, version } from './fields'

/**
 * `core-plugins/installed.json`, the build record: which Core plugins are installed, and the
 * hash of what is on disk. Only the updater writes it. A folder it does not name is never
 * built, imported or read, so it is what separates an install from files someone dropped there.
 *
 * `treeSha256` is the SHA-256 of one line per regular file, `<path>\t<sha256 of the file>\n`,
 * sorted by path as bytes. A tree has no hash, and is refused, when it holds a link, a special
 * file, or a file or folder name with anything but printable ASCII, a space or a backslash
 * included: a tab or a newline in a name would let two trees share one hash.
 */
export const buildRecordSchema = z
  .strictObject({
    recordVersion: z.literal(1),
    /** The generated files built with the plugins' inputs, or null when no plugin has any. */
    edition: z.strictObject({ sha256 }).nullable(),
    plugins: z
      .array(
        z.strictObject({
          id: corePluginId,
          version,
          archiveSha256: sha256,
          signer: z.string().regex(/^(core|dev:[A-Za-z0-9._-]{1,64})$/, 'must be core or dev:<key id>'),
          treeSha256: sha256,
          /** The dist repository it came from; null for a build made on this machine. */
          source: distSource.nullable(),
        }),
      )
      .max(50),
  })
  .refine((r) => new Set(r.plugins.map((p) => p.id)).size === r.plugins.length, {
    message: 'lists a plugin twice',
    path: ['plugins'],
  })

export type BuildRecord = z.infer<typeof buildRecordSchema>

export function parseBuildRecord(input: unknown) {
  return parseStrict(buildRecordSchema, input)
}
