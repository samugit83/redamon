/**
 * The /graph page invalidates the cached tables wherever what the table routes answer changes.
 * A cached sheet otherwise keeps showing a muted node, a deleted one, or the previous version's
 * rows until its Heavy staleTime runs out.
 *
 * Source-level, like tableViewWiring.test.ts: mounting /graph needs providers, a router and live
 * data, and none of that is what is checked here. The behaviour behind the wiring (an
 * invalidation refetches the sheet on screen and reaches the others) is in tableCache.test.tsx.
 *
 * Run: npx vitest run src/app/graph/components/RedZoneTables/tableCacheWiring.test.ts
 * @vitest-environment node
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const pageSrc = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')

function body(start: RegExp): string {
  const at = pageSrc.search(start)
  expect(at, `${start} not found in page.tsx`).toBeGreaterThan(-1)
  return pageSrc.slice(at, at + 600)
}

describe('the /graph page invalidates its tables', () => {
  test('on a mute, from any Mute button or Multi mute (the provider calls onGraphChanged)', () => {
    expect(body(/<MuteNodeProvider\b/)).toMatch(/onGraphChanged=\{refetchGraphAndTables\}/)
  })

  test('on a Mute Rules apply, seen by the view or by the status poll', () => {
    expect(body(/<NodeFiltersView\b/)).toMatch(/onGraphChanged=\{refetchGraphAndTables\}/)
    expect(pageSrc).toMatch(/useNodeFilterStatus\(projectId, refetchGraphAndTables\)/)
  })

  // What the hook's two refreshes do is in hooks/useGraphRefresh.test.tsx.
  test('refetchGraphAndTables and the scan refresh come from useGraphRefresh, on the page\'s graph refetch', () => {
    const refresh = body(/\binvalidateTables: invalidateGraphTables,/)
    expect(refresh).toMatch(/^[^}]*refetchGraphAndTables,[^}]*refreshDuringScan: triggerGraphRefetch,\s*\} = useGraphRefresh\(projectId, refetchGraph\)/)
  })

  test('on a scan that ended, with the graph and its delayed second read', () => {
    const completion = body(/const refetchAfterCompletion = useCallback/)
    expect(completion.match(/invalidateGraphTables\(\)/g)).toHaveLength(2)
  })

  test('on a version activation and a deleted node', () => {
    // A stable callback, for the memoized version manager.
    expect(pageSrc).toContain('onActivated={handleVersionActivated}')
    expect(body(/const handleVersionActivated = useCallback\(\(\) => \{/)).toMatch(/^[^}]*invalidateGraphTables\(\)/)
    expect(body(/toast\.success\('Node deleted'\)/)).toMatch(/refetchGraphAndTables\(\)/)
  })
})
