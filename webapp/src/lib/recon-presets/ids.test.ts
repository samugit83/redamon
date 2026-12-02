/**
 * The id list the project form reads on its first paint is the catalog's, in its order.
 *
 * Run: npx vitest run src/lib/recon-presets/ids.test.ts
 * @vitest-environment node
 */
import { describe, expect, test } from 'vitest'
import { BUILTIN_PRESET_IDS } from './ids'
import { RECON_PRESETS } from './index'

describe('BUILTIN_PRESET_IDS', () => {
  test('is every built-in preset id, in the catalog order', () => {
    expect([...BUILTIN_PRESET_IDS]).toEqual(RECON_PRESETS.map(p => p.id))
  })
})
