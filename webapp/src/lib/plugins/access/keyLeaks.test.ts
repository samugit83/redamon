/**
 * An access key leaves the database only to be sent to GitHub. These pins are what makes it so: one
 * module touches the table, one module asks it for a plain token, and that module only answers what
 * GitHub said. A new reader fails here and has to be argued for.
 *
 * @vitest-environment node
 */
import { readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const REPO = join(__dirname, '../../../../..')
const SKIPPED = new Set(['node_modules', '.next', '__pycache__', '__testing__', 'tests', 'output', 'data'])
const CODE = /\.(ts|tsx|mjs|cjs|js|py|sh|ya?ml)$/
const TEST = /(\.test\.tsx?|_test\.sh|(^|\/)test_[^/]*\.py)$/

function files(folder: string): string[] {
  return readdirSync(join(REPO, folder), { withFileTypes: true }).flatMap((e) => {
    const path = join(folder, e.name)
    if (e.isDirectory()) return SKIPPED.has(e.name) ? [] : files(path)
    return e.isFile() && CODE.test(e.name) && !TEST.test(path) ? [path] : []
  })
}

const code = ['webapp/src', 'webapp/scripts', 'agentic', 'recon_orchestrator', 'services', 'mcp/servers', 'graph_db'].flatMap(files)
const mentioning = (pattern: RegExp) => code.filter((f) => pattern.test(readFileSync(join(REPO, f), 'utf8'))).map((f) => relative('webapp/src/lib', f)).sort()

describe('who may reach a stored access key', () => {
  it('the scan sees the code it is about', () => {
    expect(code.length).toBeGreaterThan(1500)
    expect(mentioning(/readAccessToken/)).toContain('plugins/access/keyStore.ts')
  })

  it('one module reads and writes the table, and no install is ever read with its key', () => {
    expect(mentioning(/\bpluginAccessKey\b/)).toEqual(['plugins/access/keyStore.ts'])
    expect(mentioning(/\baccessKey\s*:\s*(true|\{)|\bcoreInstalls\b/)).toEqual([])
    // What a downgrade would drop is counted by table, never read.
    expect(mentioning(/\bplugin_access_keys\b/)).toEqual(['../../scripts/rbac-upgrade-preview.mjs'])
  })

  it('one module asks for the plain token: the client that sends it to GitHub', () => {
    expect(mentioning(/\breadAccessToken\b/)).toEqual(['plugins/access/keyStore.ts', 'plugins/distRepo.ts'])
    expect(mentioning(/\b(open|seal)AccessKey\b/)).toEqual(['plugins/access/keyStore.ts', 'vault/instanceSecret.ts'])
  })

  it('one module takes a pasted key apart: the one that stores it', () => {
    expect(mentioning(/\bparseAccessKey\b/)).toEqual(['plugins/access/accessKey.ts', 'plugins/access/pasteKey.ts'])
  })

  it('one route takes the key of a Sandboxed plugin, and two routes of Root take any key', () => {
    expect(mentioning(/\bstoreAccessKey\b/)).toEqual(['corePlugins/addPlugin.ts', 'plugins/access/addKey.ts', 'plugins/access/pasteKey.ts'])
    expect(mentioning(/\baddWithKey\b/)).toEqual([
      '../app/api/core-plugins/[pluginId]/access-key/route.ts', '../app/api/core-plugins/add/route.ts', 'corePlugins/addPlugin.ts',
    ])
  })

  it('one module sends a header of its own through the download function', () => {
    expect(mentioning(/\bfirstHopHeaders\b/)).toEqual(['plugins/distRepo.ts', 'plugins/fetchRemote.ts'])
  })
})
