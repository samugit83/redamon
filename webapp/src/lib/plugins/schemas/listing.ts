import { z } from 'zod'

/**
 * The fields a catalog may carry about where a plugin comes from and how to get access to it,
 * shared by the Sandboxed catalog (catalog.ts) and the Core one (corePlugins/schemas).
 */

/** `<owner>/redamon-dist-<plugin id>`: the only shape of repository a private plugin comes from. */
export const DIST_SOURCE_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/redamon-dist-[a-z][a-z0-9-]{1,39}$/
export const distSource = z.string().regex(DIST_SOURCE_RE, 'must be <owner>/redamon-dist-<plugin id>')

export const ACCESS_HELP_MAX = 500
// Anything that reads as `scheme:something`; a colon followed by a space is prose.
const LINK_RE = /\b[a-z][a-z0-9+.-]*:(?=\S)/gi

/** Shown as text with its one link clickable, so any other scheme is refused, not just ignored. */
export const accessHelp = z
  .string()
  .min(1)
  .max(ACCESS_HELP_MAX)
  .refine((s) => (s.match(LINK_RE) ?? []).every((m) => /^(https|mailto):$/i.test(m)), {
    message: 'may link only to https: or mailto:',
  })
  .refine((s) => (s.match(LINK_RE) ?? []).length <= 1, { message: 'may hold one link at most' })

export const pluginAccess = z.enum(['public', 'private'])
