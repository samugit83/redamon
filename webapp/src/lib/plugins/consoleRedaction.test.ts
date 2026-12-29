/**
 * What the webapp prints holds no credential, whichever argument carried it.
 *
 * @vitest-environment node
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createAuditLogRow } from '@/lib/auditForward'
import { redactConsole } from './consoleRedaction'

const TOKEN = `github_pat_${'A1b2C3d4E5'.repeat(4)}`
const KEY = `rdmk1.eyJyIjpbInJlZGFtb24tZGlzdC9yZWRhbW9uLWRpc3QtZXhhbXBsZSJdfQ.${TOKEN}`

function wrapped() {
  const prints = { log: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() }
  const target = { ...prints }
  redactConsole(target as never)
  return { prints, target: target as unknown as Console }
}

const METHODS = ['log', 'info', 'warn', 'error', 'debug'] as const

describe('the console of the webapp', () => {
  it.each(METHODS)('%s masks a key in a string, an object and an error', (method) => {
    const { prints, target } = wrapped()
    target[method]('stored', KEY)
    target[method]({ headers: { note: TOKEN } })
    target[method]('failed:', new Error(`bad key ${KEY}`))
    const printed = prints[method].mock.calls.map((c) => c.join(' '))
    expect(printed).toHaveLength(3)
    for (const line of printed) {
      expect(line).toContain('[REDACTED')
      expect(line).not.toContain(TOKEN.slice(11))
    }
  })

  it('masks a token that a format string puts together', () => {
    const { prints, target } = wrapped()
    target.log('Authorization: Bearer %s', TOKEN)
    expect(prints.log.mock.calls[0][0]).not.toContain(TOKEN.slice(11))
  })

  it('keeps a line of JSON readable: a name like a password\'s with a harmless value is no secret', () => {
    const { prints, target } = wrapped()
    const line = JSON.stringify({ passwordless: false, passwordRestored: false, token_count: 1234567, apiKey: null })
    target.info(line)
    expect(prints.info).toHaveBeenCalledExactlyOnceWith(line)
  })

  it('leaves every other line as Node prints it', () => {
    const { prints, target } = wrapped()
    target.info('[audit] %s actor=%s 100%', 'plugin.install', 'u1')
    target.log('50% done')
    target.log({ a: 1 }, [2])
    expect(prints.info).toHaveBeenCalledExactlyOnceWith('[audit] plugin.install actor=u1 100%')
    expect(prints.log.mock.calls).toEqual([['50% done'], ['{ a: 1 } [ 2 ]']])
  })

  it('is applied once, however often it is called', () => {
    const { target } = wrapped()
    const { log } = target
    redactConsole(target)
    expect(target.log).toBe(log)
  })
})

describe('the forwarded audit log, printed through it', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
    vi.unstubAllGlobals()
  })

  it('is the stored row as JSON, with a key masked inside its own value', async () => {
    vi.stubEnv('AUDIT_FORWARD', 'stdout')
    const { prints, target } = wrapped()
    vi.stubGlobal('console', { ...console, ...target })
    const after = { passwordless: false, name: '-----BEGIN PRIVATE KEY-----', note: `see ${KEY}`, last: 'kept' }
    await createAuditLogRow({ auditLog: { create: async ({ data }) => data } }, { action: 'user.create', after } as never)
    const [line] = prints.info.mock.calls.map((c) => String(c[0]))
    expect(JSON.parse(line.slice(line.indexOf('{')))).toEqual({
      table: 'audit_log', action: 'user.create',
      after: { passwordless: false, name: '----[REDACTED 27 chars]', note: expect.stringMatching(/^see rdmk\[REDACTED \d+ chars\]$/), last: 'kept' },
    })
  })
})
