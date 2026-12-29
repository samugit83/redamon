/**
 * The version of the Core plugin contract: the hooks a Core plugin may use. A plugin's
 * `coreHooks` range must hold it, or the plugin is not loaded.
 *
 * Held equal to core_hooks/version.py and to CORE_HOOKS_VERSION in redamon.sh by
 * version.parity.test.ts. Adding a hook or an optional field is a minor bump; changing or
 * removing one is a major bump. Two changes that bump at once: the later one to be committed
 * bumps again and regenerates core_hooks/contract.snapshot.json, never merging it by hand.
 */
export const CORE_HOOKS_VERSION = '1.0.0'
