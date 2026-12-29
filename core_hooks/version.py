"""The version of the Core plugin contract: the hooks a Core plugin may use.

Held equal to webapp/src/lib/coreHooks/version.ts and to CORE_HOOKS_VERSION in redamon.sh by
webapp/src/lib/coreHooks/version.parity.test.ts. Adding a hook or an optional field is a minor
bump; changing or removing one is a major bump. Two changes that bump at once: the later one
to be committed bumps again and regenerates contract.snapshot.json, never merging it by hand.
"""

CORE_HOOKS_VERSION = "1.0.0"
