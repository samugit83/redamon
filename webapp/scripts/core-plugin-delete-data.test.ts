/**
 * The webapp's half of ./redamon.sh core-plugin remove --delete-data, and of what records the other
 * commands: what each prints, what it sends, and that the key it holds appears nowhere.
 *
 * @vitest-environment node
 */
import { spawn } from 'node:child_process'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import path from 'node:path'
import { afterAll, beforeAll, beforeEach, expect, it } from 'vitest'

const KEY = 'internal-key-of-the-test'
const DATA = {
  pluginId: 'example', version: '1.0.0', removed: false,
  owns: { models: ['ExampleRun'], graphLabels: ['ExampleNode'], columnResets: [{ model: 'Project', column: 'exampleOn' }], paths: [] },
}
let server: Server
let answer: { status: number; body: unknown }
let asked: { method?: string; url?: string; key?: unknown; body: string }[]

beforeAll(async () => {
  server = createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    asked.push({ method: req.method, url: req.url, key: req.headers['x-internal-key'], body })
    res.writeHead(answer.status).end(typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body))
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
})
afterAll(() => { server.close() })
beforeEach(() => { asked = [] })

const run = (args: string[], port = (server.address() as AddressInfo).port, script = 'delete-data') => new Promise<{ code: number | null; out: string; err: string }>((resolve) => {
  const child = spawn('node', [path.join(__dirname, `core-plugin-${script}.mjs`), ...args], { env: { ...process.env, PORT: String(port), INTERNAL_API_KEY: KEY } })
  let [out, err] = ['', '']
  child.stdout.on('data', (d) => { out += d })
  child.stderr.on('data', (d) => { err += d })
  child.on('close', (code) => resolve({ code, out, err }))
})

it('says what would be deleted, and deletes nothing', async () => {
  answer = { status: 200, body: DATA }
  const { code, out } = await run(['example'])
  expect(code).toBe(0)
  expect(out).toContain('example 1.0.0 is installed')
  for (const part of ['every row of ExampleRun', 'every graph node of ExampleNode', 'Project.exampleOn', 'its access key']) expect(out).toContain(part)
  expect(out).not.toMatch(/in every project|volumes/)
  expect(asked).toEqual([{ method: 'GET', url: '/api/internal/core-plugins/delete-data?pluginId=example', key: KEY, body: '' }])
  expect(out).not.toContain(KEY)
})

it('sends the id as it was typed, and says what was deleted', async () => {
  answer = { status: 202, body: { deleted: { rows: 3, graphNodes: 4, savedVersions: 5, paths: 2, logGroups: 1 } } }
  const { code, out } = await run(['example', 'exmple'])
  expect([code, out.trim()]).toEqual([0, 'Deleted: 3 rows, 4 graph nodes (and those in 5 saved scan versions), 2 folders, 1 log folders.'])
  expect(asked[0]).toMatchObject({ method: 'POST', body: JSON.stringify({ pluginId: 'example', typedId: 'exmple' }) })
})

it('looks for the versions an update needs, one line a plugin', async () => {
  answer = { status: 200, body: { plugins: [{ pluginId: 'example', answer: 'covered', version: '1.3.0' }, { pluginId: 'second', answer: 'none' }] } }
  expect(await run(['9.0.0', '1.1.0', 'example', 'second'], undefined, 'update-check')).toEqual({ code: 0, out: 'example covered 1.3.0\nsecond none\n', err: '' })
  expect(asked).toEqual([{ method: 'POST', url: '/api/internal/core-plugins/update-check', key: KEY, body: JSON.stringify({ redamon: '9.0.0', coreHooks: '1.1.0', plugins: ['example', 'second'] }) }])
  answer = { status: 500, body: '' }
  expect(await run(['9.0.0', '1.1.0', 'example'], undefined, 'update-check')).toMatchObject({ code: 1, out: '' })
  expect(await run(['9.0.0', '1.1.0', 'example'], 1, 'update-check')).toMatchObject({ code: 1, out: '' })
})

it('passes on why it was refused', async () => {
  answer = { status: 409, body: { error: 'Type example to confirm. Nothing was deleted.', code: 'wrong_id' } }
  expect(await run(['example', 'x'])).toMatchObject({ code: 1, out: '', err: 'ERROR: Type example to confirm. Nothing was deleted.\n' })
  answer = { status: 502, body: '<html>' }
  expect(await run(['example', 'x'])).toMatchObject({ code: 1, err: 'ERROR: the webapp answered 502\n' })
  expect(await run(['example'], 1)).toMatchObject({ code: 1, err: expect.stringContaining('Is RedAmon running?') })
})

it('asks for the other commands to be recorded', async () => {
  answer = { status: 200, body: { ok: true } }
  expect(await run([], undefined, 'settle')).toEqual({ code: 0, out: '', err: '' })
  expect(asked).toEqual([{ method: 'POST', url: '/api/internal/core-plugins/settle', key: KEY, body: '' }])
  answer = { status: 500, body: 'x' }
  expect(await run([], undefined, 'settle')).toMatchObject({ code: 1, err: 'Not recorded yet: the webapp answered 500\n' })
  expect(await run([], 1, 'settle')).toMatchObject({ code: 1 })
})
