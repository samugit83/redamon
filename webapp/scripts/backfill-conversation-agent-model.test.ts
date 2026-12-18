/**
 * The start-up script that gives every chat from before `conversations.agent_model` its project's
 * model, so a later change of the project's model no longer moves it. Here: it fills null rows only,
 * from the chat's own project, changes no schema and deletes nothing; where it runs; and that a
 * failure is logged with its code only and never stops the boot.
 *
 * @vitest-environment node
 */
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { afterEach, describe, expect, test, vi } from 'vitest'
import { backfillConversationAgentModel, main } from './backfill-conversation-agent-model.mjs'

const WEBAPP = path.resolve(__dirname, '..')
const SOURCE = readFileSync(path.join(__dirname, 'backfill-conversation-agent-model.mjs'), 'utf8')
/** The script without its comments, so the rules below read only what it runs. */
const CODE = SOURCE.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')

afterEach(() => { vi.restoreAllMocks() })

/** The SQL text of a tagged-template $executeRaw call. */
const sqlOf = (call: unknown[]) => (call[0] as TemplateStringsArray).join('?').replace(/\s+/g, ' ').trim()

describe('backfill-conversation-agent-model', () => {
  test("it fills a null chat with its own project's model, and nothing else", async () => {
    const executeRaw = vi.fn(async () => 2)
    expect(await backfillConversationAgentModel({ $executeRaw: executeRaw })).toEqual({ conversations: 2 })
    const sql = sqlOf(executeRaw.mock.calls[0])
    expect(sql).toMatch(/^UPDATE conversations AS c SET agent_model = p\.agent_openai_model FROM projects AS p/)
    expect(sql).toMatch(/WHERE c\.project_id = p\.id AND c\.agent_model IS NULL$/)
  })

  test('it changes no schema, deletes nothing, and leaves updated_at alone (the chat list keeps its order)', () => {
    expect(CODE).not.toMatch(/\b(DROP|DELETE|TRUNCATE|ALTER|CREATE|INSERT)\b/)
    expect(CODE).not.toMatch(/accept-data-loss|\.delete(Many)?\(|db push|\$executeRawUnsafe/i)
    expect(CODE.match(/\bUPDATE\s+conversations\b/gi)).toHaveLength(1)
    expect(CODE).not.toMatch(/updated_at/)
  })

  test('the image runs it at every start, after db push and before the server; the dev container too', () => {
    const docker = readFileSync(path.join(WEBAPP, 'Dockerfile'), 'utf8')
    const entry = docker.match(/RUN printf '(#!\/bin\/sh[^']*)'/)?.[1] ?? ''
    const at = entry.indexOf('node scripts/backfill-conversation-agent-model.mjs 2>&1\\n')
    expect(entry.indexOf('db push')).toBeGreaterThan(-1)
    expect(at).toBeGreaterThan(entry.indexOf('db push'))
    expect(at).toBeLessThan(entry.indexOf('exec node scripts/serve.cjs'))
    const dev = readFileSync(path.join(WEBAPP, '..', 'docker-compose.dev.yml'), 'utf8')
    expect(dev).toContain('node scripts/backfill-conversation-agent-model.mjs\n')
  })

  test('a count is logged; nothing filled logs nothing', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {})
    const disconnect = vi.fn(async () => {})
    await main({ $executeRaw: vi.fn(async () => 3), $disconnect: disconnect } as never)
    expect(log).toHaveBeenCalledWith('[agent] conversation_model_filled conversations=3 (each keeps its project\'s model)')
    expect(disconnect).toHaveBeenCalled()
    log.mockClear()
    await main({ $executeRaw: vi.fn(async () => 0), $disconnect: disconnect } as never)
    expect(log).not.toHaveBeenCalled()
  })

  test('a failure logs its code only, never the database message, and never throws', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    const failing = vi.fn(async () => { throw Object.assign(new Error('value "secret-model" broke'), { code: 'P2010' }) })
    await expect(main({ $executeRaw: failing, $disconnect: vi.fn(async () => {}) } as never)).resolves.toBeUndefined()
    expect(error).toHaveBeenCalledWith('[agent] conversation_model_fill_failed code=P2010 (retried next boot)')
    expect(JSON.stringify(error.mock.calls)).not.toContain('secret-model')
  })
})
