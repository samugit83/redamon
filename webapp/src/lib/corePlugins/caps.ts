/**
 * Size limits of a Core package. services/core_updater/core_updater/caps.py holds the same
 * numbers, and coreVerify.parity.test.ts compares them.
 */
export const ARCHIVE_MAX_ENTRIES = 20_000
export const ARCHIVE_MAX_UNPACKED_BYTES = 200 * 1024 * 1024
export const ARCHIVE_MAX_BYTES = 100 * 1024 * 1024
export const CATALOG_MAX_BYTES = 1024 * 1024
export const SIGNATURE_MAX_BYTES = 4 * 1024
export const REQUEST_MAX_BYTES = 1024
