/**
 * The recon autostart and open-logs deep links drop their parameter with the history API (plan
 * review R#18): `router.replace` is a server navigation (an RSC request, a new tree, a new
 * `searchParams`), while `window.history.replaceState` only updates `useSearchParams`, which is all
 * removing a consumed parameter needs. Source-level, like the page's other deep-link wiring tests:
 * mounting /graph needs providers and live data.
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const page = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')
const effect = page.slice(page.indexOf("const urlProjectId = searchParams.get('project')"))

function branch(start: string): string {
  const at = effect.indexOf(start)
  expect(at, start).toBeGreaterThanOrEqual(0)
  return effect.slice(at, effect.indexOf('\n    }\n', at))
}

describe('URL-only syncs after a deep link', () => {
  test.each([
    ["searchParams.get('autostart') === 'true' && projectId", 'setIsReconModalOpen(true)'],
    ['if (openLogs && projectId)', 'setActiveLogsDrawer('],
  ])('%s: acts, then drops the parameter with replaceState, never router.replace', (start, action) => {
    const body = branch(start)
    expect(body).toContain(action)
    expect(body).toContain("window.history.replaceState(null, '', `/graph?project=${projectId}`)")
    expect(body).not.toContain('router.replace(')
  })
})
