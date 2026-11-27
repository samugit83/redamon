/**
 * @vitest-environment node
 *
 * The Logs tab's deep link in /graph (LOGS_MANAGEMENT §7.3): `?view=logs&log=<group>/<stem>` opens
 * the Logs view with that id handed to LogsView, which opens the entry (LogsView.test.tsx proves
 * that half). Source-level, like the page's other deep-link wiring tests: mounting /graph needs
 * providers and live data. The parser it uses is behaviour-tested in logsDisplay.test.ts.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LogsView/pageDeepLink.test.ts
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseLogParam } from './logsDisplay'

const page = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')

const EFFECT_START = "const urlProjectId = searchParams.get('project')"
const EFFECT_END = '}, [searchParams, projectId, router])'
const GUARD = 'if (urlProjectId && urlProjectId !== projectId) return'
const BRANCH = "if (searchParams.get('view') === 'logs' && projectId) {"

/**
 * The deep-link effect's body only, from its project read to its own dependency list: a branch moved
 * into another effect (one without the wrong-project guard) is outside it, even when that effect
 * comes later in the file.
 */
function deepLinkEffect(src: string): string {
  const start = src.indexOf(EFFECT_START)
  const end = src.indexOf(EFFECT_END, start)
  expect(start, 'the deep-link effect was not found').toBeGreaterThanOrEqual(0)
  expect(end, 'the deep-link effect has no dependency list').toBeGreaterThan(start)
  return src.slice(start, end)
}

/** Where the logs branch sits after the guard inside the effect, or null when it is not there. */
function guardedLogsBranch(src: string): string | null {
  const effect = deepLinkEffect(src)
  const guard = effect.indexOf(GUARD)
  const branch = effect.indexOf(BRANCH)
  return guard >= 0 && branch > guard ? effect.slice(branch) : null
}

describe('?view=logs&log=', () => {
  test('is read inside the deep-link effect, after the wrong-project early return', () => {
    const branch = guardedLogsBranch(page)
    expect(branch, 'the ?view=logs branch is not inside the guarded deep-link effect').not.toBeNull()
    expect(branch).toContain("setActiveView('logs')")
    expect(branch).toContain("setLogDeepLink({ id: parseLogParam(searchParams.get('log')) })")
    expect(branch).toContain('router.replace(`/graph?project=${projectId}`)')
  })

  // Guards the check, not the app: the branch moved into a later effect of its own, with no
  // wrong-project guard, must fail it.
  test('the check refuses the branch moved into a separate, unguarded effect', () => {
    const start = page.indexOf(BRANCH)
    const end = page.indexOf('\n    }\n', start) + '\n    }\n'.length
    const branch = page.slice(start, end)
    const close = page.indexOf(EFFECT_END, page.indexOf(EFFECT_START)) + EFFECT_END.length
    const moved = `${page.slice(0, start)}${page.slice(end, close)}\n  useEffect(() => {\n    ${branch}  ${EFFECT_END}${page.slice(close)}`
    expect(moved).toContain(BRANCH)
    expect(guardedLogsBranch(moved)).toBeNull()
  })

  test('the logs view renders LogsView with the link, next to the RoE viewer', () => {
    const roe = page.indexOf(": activeView === 'roe' ? (")
    const logs = page.indexOf(": activeView === 'logs' && projectId ? (")
    expect(roe).toBeGreaterThan(0)
    expect(logs).toBeGreaterThan(roe)
    expect(page.slice(logs, logs + 200)).toContain('<LogsView projectId={projectId} initialLog={logDeepLink} />')
  })

  test('the link\'s id reaches LogsView as written, a malformed one as none', () => {
    expect(parseLogParam('recon/20261126T190112Z_run-aaaa1111')).toBe('recon/20261126T190112Z_run-aaaa1111')
    expect(parseLogParam('recon/../../etc/passwd')).toBeNull()
  })
})
