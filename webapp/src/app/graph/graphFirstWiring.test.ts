/**
 * P1-14 on the graph page: the graph read starts from ?project= behind the
 * Render hint, and the reads that nothing on first paint needs wait for its
 * answer. The hooks' behaviour is tested in hooks/useGraphRenderGate.test.tsx
 * and hooks/useAfterGraph.test.tsx; this checks the page uses them.
 *
 * Source-level, like scanErrorWiring.test.ts: rendering /graph needs providers,
 * a router and live scan data, none of which is what is checked.
 *
 * Run: npx vitest run src/app/graph/graphFirstWiring.test.ts
 */
import { describe, test, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const pageSrc = readFileSync(join(process.cwd(), 'src/app/graph/page.tsx'), 'utf8')
// The polls only the toolbar and the tabs show are read in those leaves, gated by what the page hands them.
const toolbarSrc = readFileSync(join(process.cwd(), 'src/app/graph/components/LiveGraphToolbar/LiveGraphToolbar.tsx'), 'utf8')
const tabsSrc = readFileSync(join(process.cwd(), 'src/app/graph/components/LiveViewTabs/LiveViewTabs.tsx'), 'utf8')

/** The page hands both leaves the graph gate. */
function leavesGetTheGate() {
  for (const leaf of ['LiveGraphToolbar', 'LiveViewTabs']) {
    const at = pageSrc.indexOf(`<${leaf}\n`)
    expect(at, `<${leaf}> not found in page.tsx`).toBeGreaterThan(-1)
    expect(pageSrc.slice(at, pageSrc.indexOf('/>', at))).toContain('afterGraphReady={afterGraph.ready}')
  }
}

/** The source of the `useEffect(` block whose body contains `marker`. */
function effectAround(marker: string): string {
  const at = pageSrc.indexOf(marker)
  expect(at, `${marker} not found in page.tsx`).toBeGreaterThan(-1)
  const start = pageSrc.lastIndexOf('useEffect(', at)
  const end = pageSrc.indexOf('\n  }, [', at)
  return pageSrc.slice(start, pageSrc.indexOf('\n', end + 1))
}

describe('the graph read comes first', () => {
  test('it is keyed on the URL project while the provider is still loading', () => {
    expect(pageSrc).toContain("projectId ?? (projectLoading ? searchParams.get('project') : null)")
    // Provisional until the provider holds it: a read refused before act-as was reconciled is asked
    // again (hooks/useGraphData.test.tsx).
    expect(pageSrc).toContain('useGraphData(graphProjectId, selectedVersionId, graphFetchEnabled, { provisional: !projectId })')
  })

  test('the Render preference is read through the hint gate', () => {
    expect(pageSrc).toContain('useGraphViewPrefs(graphProjectId)')
    expect(pageSrc).toMatch(/useGraphRenderGate\(\{\s*projectId: graphProjectId,/)
  })

  test('the GVM availability check waits for the graph', () => {
    expect(pageSrc).toContain('useGvmAvailability(afterGraph.ready)')
  })

  // Its query asks nothing while disabled (hooks/useTunnelStatus.test.tsx).
  test('the tunnel poll waits for the graph', () => {
    leavesGetTheGate()
    expect(toolbarSrc).toContain('useTunnelStatus(userId, afterGraphReady)')
    expect(pageSrc).not.toContain("fetch('/api/agent/tunnel-status'")
    expect(toolbarSrc).not.toContain("fetch('/api/agent/tunnel-status'")
  })

  test.each([
    ['the download probes', 'checkReconData()\n    checkGvmData()'],
    ['the emergency-stop scope', "fetch('/api/agent/emergency-stop-all')"],
  ])('%s waits for the graph', (_name, marker) => {
    const effect = effectAround(marker)
    expect(effect).toContain('if (!afterGraph.ready) return')
    expect(effect).toMatch(/\}, \[afterGraph\.ready/)
  })

  test('the sessions list and the unseen badges wait too', () => {
    leavesGetTheGate()
    expect(tabsSrc).toContain("enabled: afterGraphReady || activeView === 'sessions',")
    expect(toolbarSrc).toContain('useActiveSessions({ enabled: afterGraphReady })')
    expect(tabsSrc).toMatch(/useUnseenCounts\(projectId, [^\n]*, afterGraphReady\)/)
  })

  test('the gate opens on any answer, including "no read will come"', () => {
    expect(pageSrc).toContain(
      'afterGraph.settle(!!data || !!error || (!graphPrefsLoading && !graphFetchEnabled) || (!projectLoading && !graphProjectId))',
    )
  })
})

describe('the completion refetch (GRAPH-5)', () => {
  test('goes through useLiveCompletion, keyed by project, for every scan kind', () => {
    expect(pageSrc).toContain('useLiveCompletion(projectId, scanStatuses, ended => {')
    for (const key of ['recon:', 'gvm:', 'githubHunt:', 'supplyChain:', '`trufflehog:${run.source}`', '`partialRecon:${run.run_id}`']) {
      expect(pageSrc).toContain(key)
    }
  })

  test('no effect refetches on a status that is merely terminal', () => {
    expect(pageSrc).not.toMatch(/status === 'completed' \|\| \w+(\?\.)?status === 'error'\) \{\s*const cleanup = refetchAfterCompletion\(\)/)
  })
})

describe('a project switch (GRAPH-11)', () => {
  test('the JS Recon export only holds the project on screen (TABLE-8)', () => {
    expect(pageSrc).toContain('const jsReconData = jsRecon.projectId === projectId ? jsRecon.data : null')
    expect(pageSrc).toContain('onDataLoaded={handleJsReconLoaded}')
  })

  test('the Data filter selection is held per project', () => {
    expect(pageSrc).toContain('const [selectedFilterId, setSelectedFilterId] = useFilterSelection(projectId)')
  })

  test("the failure toast forgets the previous project's runs and ignores its leftover state", () => {
    const at = pageSrc.indexOf('const seenScanStatusRef')
    const block = pageSrc.slice(at, pageSrc.indexOf('\n  }, [', at))
    expect(block).toContain('if (seenScanStatusRef.current.projectId !== projectId) seenScanStatusRef.current = { projectId, statuses: {} }')
    for (const state of ['gvmState', 'githubHuntState', 'supplyChainState', 'run']) {
      expect(block).toContain(`statusOf(${state}, projectId)`)
    }
  })
})
