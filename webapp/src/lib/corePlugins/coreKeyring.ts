// Generated from versions/core_keys.json by tooling/scripts/gen_core_keyrings.py. Do not edit by hand.
import type { TrustedKey } from '@/lib/plugins/keyring'

/** The keys that sign a Core plugin's catalog. Empty: every Core plugin is refused. */
export const CORE_KEYS: readonly TrustedKey[] = []

/** Test keys whose private halves are public: refused by every production key source. */
export const FIXTURE_KEY_IDS: readonly string[] = [
  "d3e9477bfc0c8a8f",
  "c39a501dfa3ff378",
]

export const CORE_KEYRING_NOT_SET = 'Core keyring not set'
