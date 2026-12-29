// Generated from versions/core_keys.json by tooling/scripts/gen_core_keyrings.py. Do not edit by hand.
import type { TrustedKey } from '@/lib/plugins/keyring'

/** The keys that sign a Core plugin's catalog. While it is empty, every Core plugin is refused. */
export const CORE_KEYS: readonly TrustedKey[] = [
  { keyId: "32382f843589e3f5", publicKey: "bXVjJ+4yUMCaCsjumwPagVuxO411kbE0snOtS1Yn6r0=", trust: "core" },
]

/** Test keys whose private halves are public: refused by every production key source. */
export const FIXTURE_KEY_IDS: readonly string[] = [
  "d3e9477bfc0c8a8f",
  "c39a501dfa3ff378",
]

/** The GitHub accounts whose `redamon-dist-<id>` repositories a private plugin may come from. */
export const DIST_OWNERS: readonly string[] = ["redamon-dist"]

export const CORE_KEYRING_NOT_SET = 'Core keyring not set'
