import { z } from 'zod'

/**
 * The fields a catalog may carry about where a plugin comes from and how to get access to it,
 * shared by the Sandboxed catalog (catalog.ts) and the Core one (corePlugins/schemas).
 */

/** `<owner>/redamon-dist-<plugin id>`: the only shape of repository a private plugin comes from. */
export const DIST_SOURCE_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/redamon-dist-[a-z][a-z0-9-]{1,39}$/
export const distSource = z.string().regex(DIST_SOURCE_RE, 'must be <owner>/redamon-dist-<plugin id>')

export const ACCESS_HELP_MAX = 500
// The scheme a word opens with, behind any punctuation: `scheme:something`. A colon before a space
// is prose, and one further into the word (a port, a query) belongs to the link.
const SCHEME_RE = /^[^a-z]*([a-z][a-z0-9+.-]*):./i
const schemes = (text: string) => text.split(/\s+/).flatMap((word) => SCHEME_RE.exec(word)?.[1].toLowerCase() ?? [])

/** Shown as text with its one link clickable, so any other scheme is refused, not just ignored. */
export const accessHelp = z
  .string()
  .min(1)
  .max(ACCESS_HELP_MAX)
  .refine((s) => schemes(s).every((m) => m === 'https' || m === 'mailto'), {
    message: 'may link only to https: or mailto:',
  })
  .refine((s) => schemes(s).length <= 1, { message: 'may hold one link at most' })

export const pluginAccess = z.enum(['public', 'private'])
