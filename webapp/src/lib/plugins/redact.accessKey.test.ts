/**
 * The webapp's half of agentic/tests/test_access_key_redaction.py: one fixture for every place
 * that masks an access key.
 *
 * @vitest-environment node
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import keys from './__fixtures__/access_keys.json'
import { redactSecretShapes } from './redact'

const FIXTURE = join(__dirname, '../../../../agentic/tests/fixtures/access_key_redaction_vectors.json')
const VECTORS: { name: string; input: string; gone: string[]; kept: string[] }[] = JSON.parse(readFileSync(FIXTURE, 'utf8')).vectors

describe('an access key is masked', () => {
  test.each(VECTORS.map((v) => [v.name, v] as const))('%s', (_name, v) => {
    const out = redactSecretShapes(v.input)
    for (const secret of v.gone) expect(out).not.toContain(secret)
    for (const text of v.kept) expect(out).toContain(text)
    expect(redactSecretShapes(out)).toBe(out)
  })

  test.each(keys.valid.map((v) => [v.name, v] as const))('every key the parser accepts: %s', (_name, v) => {
    expect(redactSecretShapes(`key ${v.key} end`)).toBe(`key rdmk[REDACTED ${v.key.length} chars] end`)
  })
})
