"""Size limits of a Core package. webapp/src/lib/corePlugins/caps.ts holds the same numbers,
and coreVerify.parity.test.ts compares them."""

ARCHIVE_MAX_ENTRIES = 20_000
ARCHIVE_MAX_UNPACKED_BYTES = 200 * 1024 * 1024
ARCHIVE_MAX_BYTES = 100 * 1024 * 1024
CATALOG_MAX_BYTES = 1024 * 1024
SIGNATURE_MAX_BYTES = 4 * 1024
REQUEST_MAX_BYTES = 1024
