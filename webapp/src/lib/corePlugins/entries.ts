import type { ServerHooks } from '@/lib/coreHooks/server'
import type { WebappHooks } from '@/lib/coreHooks/webapp'
import type { Owns } from './owns'

/** What the browser may know of an installed Core plugin. */
export interface InstalledPlugin {
  id: string
  version: string
  displayName: string
  /** Absent when it has no docs. */
  docs?: { home: string; gettingStarted?: string }
}

/** The build record this webapp was built from (core-plugins/installed.json). Server only. */
export interface CoreRecord {
  sha256: string
  plugins: readonly {
    id: string
    version: string
    archiveSha256: string
    treeSha256: string
    /** `core`, or `dev:<key id>`. */
    signer: string
    /** The dist repository it came from; null for a build made on this machine. */
    source: string | null
    /** The versions of the plugin interface and of RedAmon that it says it works with. */
    coreHooks: string
    redamon: string
    features: readonly string[]
    /** The manifest's, added to the core's own list (safetyFloor.ts). */
    alwaysAvailable: readonly string[]
    /** What "Remove plugin and delete its data" deletes. Kept in the row too, for after a removal. */
    owns: Owns
  }[]
}

export interface WebappEntry {
  id: string
  register: (hooks: WebappHooks) => void
}

export interface ServerEntry {
  id: string
  register: (hooks: ServerHooks) => void
}
