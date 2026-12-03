/**
 * Insights' URL state written through `window.history` (INS-1): a tab, a filter or the pager
 * changes the address with no `router.push/replace` (each one is an RSC request on this
 * force-dynamic tree), and the Worklist search box keeps every keystroke, writing the address
 * once per pause.
 *
 * Next (14.1+) syncs `history.pushState/replaceState` into `useSearchParams`; the mock below
 * does the same, and can hold the sync back to stand in for a transition that commits late.
 *
 * Run: npx vitest run --no-file-parallelism src/app/insights/hooks/useInsightsUrl.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import type { InsightsSummary } from '@/lib/insights/types'
import type { TriageFinding } from '@/lib/triage/layers'

const nav = vi.hoisted(() => ({
  listeners: new Set<() => void>(),
  held: false,
  queued: [] as string[],
  shown: '',
  router: { push: vi.fn(), replace: vi.fn(), refresh: vi.fn(), prefetch: vi.fn() },
}))

vi.mock('next/navigation', async () => {
  const React = await import('react')
  return {
    useRouter: () => nav.router,
    usePathname: () => '/insights',
    useSearchParams: () => {
      const search = React.useSyncExternalStore(
        (cb: () => void) => { nav.listeners.add(cb); return () => { nav.listeners.delete(cb) } },
        () => nav.shown,
      )
      return React.useMemo(() => new URLSearchParams(search), [search])
    },
  }
})
vi.mock('next/link', () => ({ default: ({ href, children, ...p }: { href: string; children: ReactNode }) => <a href={href} {...p}>{children}</a> }))

import { useInsightsUrl } from './useInsightsUrl'
import { URL_TEXT_DEBOUNCE_MS } from './useUrlTextDraft'
import { InsightsTabs } from '../components/InsightsTabs'
import { Worklist } from '../components/findings/Worklist'
import { toWorkRow } from '../components/findings/rows'
import { drillPatch } from '../insightsUrl'

const realPush = window.history.pushState.bind(window.history)
const realReplace = window.history.replaceState.bind(window.history)

/** What the page sees of the address: delivered at once, or held back until `deliver()`. */
function sync() {
  const search = window.location.search.replace(/^\?/, '')
  if (nav.held) { nav.queued.push(search); return }
  nav.shown = search
  nav.listeners.forEach(l => l())
}
function deliver() {
  for (const search of nav.queued.splice(0)) {
    nav.shown = search
    nav.listeners.forEach(l => l())
  }
}

function summary(): InsightsSummary {
  return {
    run: null, liveRun: null, triaged: true, total: 2,
    disposition: { reportable: 0, candidate: 2, info: 0, excluded: 0 },
    blockers: [], judged: { personFalsePositive: 0, resolved: 0, aiFlagged: 0 }, infoSplit: { publicKeys: 0 },
    sections: [2, 0, 0, 0], tiers: { T1: 0, T2: 0, T3: 0, T4: 0 }, reportableTiers: { T1: 0, T2: 0, T3: 0, T4: 0 },
    decidedBy: { rules: 2, review: 0, person: 0 }, leadsPending: 0, stale: 0, muted: 0, agentFindings: { total: 0, reportable: 0 }, flow: [],
    cveSignals: { evidence: 0, kev: 0, epss50: 0, corroborated: 0, associationOnly: 0 },
    coverage: {}, reconGaps: null, chains: 0, boardRead: true, access: { level: 'owner', raw: true },
  } as unknown as InsightsSummary
}

const base = { severity: 'high', source: 'nuclei', triage_status: 'unreviewed', triage_confidence: null, triage_reason: null, label: 'Vulnerability', section: 0, triage_run_id: 'r' }
const rows = [
  { ...base, id: 'f1', name: 'nginx banner on app.example.com' },
  { ...base, id: 'f2', name: 'open redirect on www.example.com' },
] as TriageFinding[]

function Page() {
  const [state, set] = useInsightsUrl()
  return (
    <>
      <InsightsTabs view={state.view} total={2} onSelect={v => set({ view: v, finding: null })} />
      <button type="button" onClick={() => set({ view: 'findings', ...drillPatch({ disp: 'candidate' }) })}>Drill</button>
      <output data-testid="url-q">{state.q ?? ''}</output>
      {state.view === 'findings' && (
        <Worklist projectId="p1" rows={rows.map(toWorkRow)} boardTotal={2} showLeadsToggle={false} s={summary()}
          state={state} set={set} onOpen={() => {}} />
      )}
    </>
  )
}

const writes = () => [...vi.mocked(window.history.pushState).mock.calls, ...vi.mocked(window.history.replaceState).mock.calls]
async function wait(ms: number) { await act(async () => { await vi.advanceTimersByTimeAsync(ms) }) }
async function type(text: string, from = '') {
  const box = screen.getByLabelText('Search findings')
  for (let i = 1; i <= text.length; i++) {
    fireEvent.change(box, { target: { value: from + text.slice(0, i) } })
    await wait(40)
  }
}

beforeEach(() => {
  vi.useFakeTimers()
  nav.held = false
  nav.queued = []
  realReplace(null, '', '/insights?project=p1&view=findings')
  nav.shown = 'project=p1&view=findings'
  vi.spyOn(window.history, 'pushState').mockImplementation((data, unused, url) => { realPush(data, unused, url); sync() })
  vi.spyOn(window.history, 'replaceState').mockImplementation((data, unused, url) => { realReplace(data, unused, url); sync() })
  Object.values(nav.router).forEach(fn => fn.mockReset())
})
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.useRealTimers()
})

describe('Insights writes its address through window.history', () => {
  test('a tab click pushes the view (Back returns to it) and asks the router for nothing', async () => {
    render(<Page />)
    fireEvent.click(screen.getByRole('tab', { name: /CVEs/ }))
    expect(window.history.pushState).toHaveBeenCalledTimes(1)
    expect(window.location.search).toBe('?project=p1&view=cves')
    expect(screen.getByRole('tab', { name: /CVEs/ })).toHaveAttribute('aria-selected', 'true')
    expect(nav.router.push).not.toHaveBeenCalled()
    expect(nav.router.replace).not.toHaveBeenCalled()
  })

  test('the pager replaces the address in place', async () => {
    const many = Array.from({ length: 30 }, (_, i) => ({ ...base, id: `f${i}`, name: `finding ${i}` })) as TriageFinding[]
    function Paged() {
      const [state, set] = useInsightsUrl()
      return <Worklist projectId="p1" rows={many.map(toWorkRow)} boardTotal={30} showLeadsToggle={false} s={summary()} state={state} set={set} onOpen={() => {}} />
    }
    render(<Paged />)
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }))
    expect(window.history.replaceState).toHaveBeenLastCalledWith(null, '', '/insights?project=p1&view=findings&page=2')
    expect(window.history.pushState).not.toHaveBeenCalled()
    expect(screen.getByText('Page 2 of 2')).toBeInTheDocument()
    expect(nav.router.replace).not.toHaveBeenCalled()
  })

  test('typing fast keeps every character and writes the address once, after the pause', async () => {
    render(<Page />)
    await type('nginx')
    expect(screen.getByLabelText('Search findings')).toHaveValue('nginx')
    expect(writes()).toHaveLength(0)
    await wait(URL_TEXT_DEBOUNCE_MS)
    expect(writes()).toHaveLength(1)
    expect(window.location.search).toBe('?project=p1&view=findings&q=nginx')
    expect(screen.getByText('nginx banner on app.example.com')).toBeInTheDocument()
    expect(screen.queryByText('open redirect on www.example.com')).toBeNull()
    expect(nav.router.replace).not.toHaveBeenCalled()
  })

  test('its own write landing late does not take back what was typed since', async () => {
    render(<Page />)
    nav.held = true
    await type('ngi')
    await wait(URL_TEXT_DEBOUNCE_MS)
    await type('nx', 'ngi')
    deliver()
    await wait(0)
    expect(screen.getByLabelText('Search findings')).toHaveValue('nginx')
    nav.held = false
    await wait(URL_TEXT_DEBOUNCE_MS)
    expect(screen.getByTestId('url-q')).toHaveTextContent('nginx')
  })

  test('a drill that clears the filters empties the box; trailing spaces are not written again', async () => {
    render(<Page />)
    await type('nginx ')
    await wait(URL_TEXT_DEBOUNCE_MS)
    expect(writes()).toHaveLength(1)
    expect(screen.getByLabelText('Search findings')).toHaveValue('nginx ')
    fireEvent.click(screen.getByRole('button', { name: 'Drill' }))
    await wait(URL_TEXT_DEBOUNCE_MS)
    expect(screen.getByLabelText('Search findings')).toHaveValue('')
    expect(window.location.search).toBe('?project=p1&view=findings&disp=candidate')
  })
})
