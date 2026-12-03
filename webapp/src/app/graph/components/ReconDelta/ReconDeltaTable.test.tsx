/**
 * Scan Timeline — Recon Delta table (Section 6.2/6.3).
 *
 * The behavior that matters beyond rendering: it needs two comparable versions,
 * it surfaces a comparison error instead of silently showing nothing, and — the
 * one that bites in production — a failing overlay fetch must NOT retry forever.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render as rtlRender, screen, fireEvent, cleanup, waitFor, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactElement, ReactNode } from 'react'
import { projectKeys } from '@/lib/queryKeys'

// The force-graph canvas needs a real WebGL/2D context; jsdom has none. The
// overlay's contract here is the payload it hands over, so stand it in with a
// probe that reports what it was given.
vi.mock('../GraphCanvas', () => ({
  AUTO_2D_THRESHOLD: 1500,
  GraphCanvas: ({ data }: { data?: { nodes: unknown[]; links: unknown[] } }) => (
    <div data-testid="canvas" data-nodes={data?.nodes.length ?? 0} data-links={data?.links.length ?? 0} />
  ),
}))

import { ReconDeltaTable } from './ReconDeltaTable'
import type { ScanVersionSummary } from '../../hooks/useScanVersions'

const v = (over: Partial<ScanVersionSummary>): ScanVersionSummary => ({
  id: 'v1', seq: 1, label: 'Scan 1', isCurrent: false, pinned: false,
  nodeCount: 10, linkCount: 5, createdAt: '2026-07-01T10:00:00.000Z',
  snapshotBytes: 2048, activatable: true, ...over,
})

const versions = [
  v({ id: 'v2', seq: 2, label: 'Scan 2', isCurrent: true, snapshotBytes: 0, activatable: false }),
  v({ id: 'v1', seq: 1, label: 'Scan 1' }),
]

const DELTA = {
  from: { versionId: 'v1', label: 'Scan 1' },
  to: { versionId: 'current', label: 'Current' },
  addedNodes: [{ key: 'Port::number=6379', type: 'Port', name: '6379/tcp', properties: { number: 6379 } }],
  removedNodes: [],
  changedNodes: [{
    key: 'Technology::name=nginx', type: 'Technology', name: 'nginx', properties: { version: '1.25' },
    changes: [{ field: 'version', from: '1.20', to: '1.25' }],
  }],
  addedLinks: [], removedLinks: [],
  scorecard: [{ type: 'Port', added: 1, removed: 0, changed: 0, fromCount: 1, toCount: 2 }],
  totals: { fromNodes: 5, toNodes: 6, added: 1, removed: 0, changed: 1, stable: 4, addedLinks: 0, removedLinks: 0 },
  lenses: {
    newlyExposedPorts: [], closedPorts: [], newVulnerabilities: [], resolvedVulnerabilities: [],
    newCves: [], technologyVersionChanges: [], certificateChanges: [], newParameters: [],
  },
}

let fetchMock: ReturnType<typeof vi.fn>

beforeEach(() => {
  vi.clearAllMocks()
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

/** The table reads through React Query; each test gets its own cache. */
function render(ui: ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return rtlRender(ui, { wrapper })
}

const ok = (body: unknown) => ({ ok: true, json: async () => body })
const fail = (status: number, body: unknown) => ({ ok: false, status, json: async () => body })

describe('ReconDeltaTable', () => {
  test('needs two comparable versions before it will compare anything', () => {
    render(<ReconDeltaTable projectId="p1" versions={[versions[0]]} />)
    expect(screen.getByText(/needs at least two versions/i)).toBeTruthy()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  test('compares the newest past version against current by default', async () => {
    fetchMock.mockResolvedValue(ok(DELTA))
    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(fetchMock).toHaveBeenCalled())
    const url = String(fetchMock.mock.calls[0][0])
    expect(url).toContain('from=v1')
    expect(url).toContain('to=current')
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    expect(screen.getByText(/1 changed/)).toBeTruthy()
  })

  test('shows the changed field old to new', async () => {
    fetchMock.mockResolvedValue(ok(DELTA))
    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    fireEvent.click(screen.getByRole('tab', { name: /Changed/ }))
    expect(screen.getByText('version')).toBeTruthy()
    expect(screen.getByText('1.20')).toBeTruthy()
    expect(screen.getByText('1.25')).toBeTruthy()
  })

  test('the Node ID column leads each node table, with "-" where no live node exists', async () => {
    fetchMock.mockResolvedValue(ok({
      ...DELTA,
      addedNodes: [{ ...DELTA.addedNodes[0], nodeId: '4711' }],
      removedNodes: [{ key: 'IP::address=10.0.0.9', type: 'IP', name: '10.0.0.9', properties: {}, nodeId: null }],
      changedNodes: [{
        ...DELTA.changedNodes[0], nodeId: '4712',
        changes: [{ field: 'version', from: '1.20', to: '1.25' }, { field: 'banner', from: 'a', to: 'b' }],
      }],
      totals: { ...DELTA.totals, removed: 1 },
    }))
    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())

    // After the +/- state glyph, ahead of every data column.
    expect(screen.getAllByRole('columnheader')[1].textContent).toBe('Node ID')
    expect(screen.getByRole('button', { name: 'Copy node ID 4711' })).toBeTruthy()

    fireEvent.click(screen.getByRole('tab', { name: /Removed/ }))
    expect(screen.queryByRole('button', { name: /Copy node ID/ })).toBeNull()
    expect(screen.getAllByRole('row')[1].querySelectorAll('td')[1].textContent).toBe('-')

    // One node spans several change rows; only its first carries the id.
    fireEvent.click(screen.getByRole('tab', { name: /Changed/ }))
    expect(screen.getAllByRole('columnheader')[0].textContent).toBe('Node ID')
    expect(screen.getAllByRole('button', { name: 'Copy node ID 4712' })).toHaveLength(1)
  })

  test('surfaces a comparison error instead of rendering an empty diff', async () => {
    fetchMock.mockResolvedValue(fail(409, { error: 'Version "Scan 1" has no stored snapshot' }))
    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText('Version "Scan 1" has no stored snapshot (HTTP 409)')).toBeTruthy())
  })

  test('a proxy error page is reported with its status, not as a JSON parse error', async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 502, text: async () => '<html>Bad Gateway</html>' })
    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText('Failed to compare versions (non_json_response · HTTP 502)')).toBeTruthy())
    expect(screen.queryByText(/SyntaxError/)).toBeNull()
  })

  test('a comparison that got no answer says so', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'))
    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText('Failed to compare versions (network_error)')).toBeTruthy())
  })

  test('a failing overlay fetch does NOT retry forever', async () => {
    // Regression: the overlay effect keyed on `overlay === null`, so an error
    // response (which never sets it) re-triggered the effect on every render —
    // an unbounded request loop against the server.
    fetchMock.mockImplementation(async (url: string) =>
      String(url).includes('overlay=1')
        ? fail(500, { error: 'boom' })
        : ok(DELTA))

    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    fireEvent.click(screen.getByRole('tab', { name: /Graph overlay/ }))

    await waitFor(() =>
      expect(fetchMock.mock.calls.filter(c => String(c[0]).includes('overlay=1')).length)
        .toBeGreaterThan(0))
    // Give any runaway loop several turns to pile up requests.
    for (let i = 0; i < 10; i++) await new Promise(r => setTimeout(r, 5))
    const overlayCalls = fetchMock.mock.calls.filter(c => String(c[0]).includes('overlay=1')).length
    expect(overlayCalls).toBe(1)
  })

  test('the overlay actually renders once it arrives', async () => {
    // Regression: the overlay effect listed its own `overlayLoading` state in its
    // dependency array, so setting it re-ran the effect, whose cleanup cancelled
    // the in-flight request — the response was then always discarded and the
    // overlay never appeared (it just span forever).
    fetchMock.mockImplementation(async (url: string) =>
      String(url).includes('overlay=1')
        ? ok({
            ...DELTA,
            overlay: {
              nodes: [
                { id: 'IP::address=1.1.1.1', name: '1.1.1.1', type: 'IP', properties: {}, deltaState: 'added' },
                { id: 'IP::address=2.2.2.2', name: '2.2.2.2', type: 'IP', properties: {}, deltaState: 'stable' },
              ],
              links: [],
            },
          })
        : ok(DELTA))

    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    fireEvent.click(screen.getByRole('tab', { name: /Graph overlay/ }))

    // The overlay canvas renders once the payload arrives. Counts + the "show
    // unchanged" toggle live on the controls bar now (one bar less).
    await waitFor(() => expect(screen.getByTestId('canvas')).toBeTruthy())
    expect(screen.getByText(/Show unchanged/)).toBeTruthy()

    // "Changes only" is the default, so the unchanged overlay node is filtered out
    // of the render set even though the totals bar still counts the delta's stable
    // nodes (4 unchanged from the fixture).
    expect(screen.getByText(/4 unchanged/)).toBeTruthy()
    expect(screen.getByTestId('canvas').getAttribute('data-nodes')).toBe('1')
    fireEvent.click(screen.getByRole('checkbox'))
    await waitFor(() => expect(screen.getByTestId('canvas').getAttribute('data-nodes')).toBe('2'))
  })

  test('an overlay error is shown to the user, not left spinning', async () => {
    fetchMock.mockImplementation(async (url: string) =>
      String(url).includes('overlay=1') ? fail(500, { error: 'overlay exploded' }) : ok(DELTA))
    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    fireEvent.click(screen.getByRole('tab', { name: /Graph overlay/ }))
    await waitFor(() => expect(screen.getByText('overlay exploded (HTTP 500)')).toBeTruthy())
  })

  test('the overlay is fetched once and only when its tab is opened', async () => {
    fetchMock.mockImplementation(async (url: string) =>
      String(url).includes('overlay=1')
        ? ok({ ...DELTA, overlay: { nodes: [], links: [] } })
        : ok(DELTA))

    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    expect(fetchMock.mock.calls.filter(c => String(c[0]).includes('overlay=1'))).toHaveLength(0)

    fireEvent.click(screen.getByRole('tab', { name: /Graph overlay/ }))
    await waitFor(() =>
      expect(fetchMock.mock.calls.filter(c => String(c[0]).includes('overlay=1'))).toHaveLength(1))

    // Switching away and back must not refetch an overlay we already have.
    fireEvent.click(screen.getByRole('tab', { name: /^New/ }))
    fireEvent.click(screen.getByRole('tab', { name: /Graph overlay/ }))
    for (let i = 0; i < 5; i++) await new Promise(r => setTimeout(r, 5))
    expect(fetchMock.mock.calls.filter(c => String(c[0]).includes('overlay=1'))).toHaveLength(1)
  })
})

/**
 * TABLE-11/12: leaving the overlay sub-tab while it loaded cancelled the request
 * but left the spinner up and the attempt marked done, so coming back spun
 * forever; a comparison replaced by "from = to" left its spinner up too.
 */
describe('ReconDeltaTable never spins forever', () => {
  test('leaving the overlay while it loads and coming back shows it once it arrives', async () => {
    let releaseOverlay: (r: unknown) => void = () => {}
    fetchMock.mockImplementation((url: string) =>
      String(url).includes('overlay=1')
        ? new Promise(r => { releaseOverlay = r })
        : Promise.resolve(ok(DELTA)))
    const { container } = render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())

    fireEvent.click(screen.getByRole('tab', { name: /Graph overlay/ }))
    await waitFor(() => expect(container.querySelector('.overlayLoading')).not.toBeNull())
    fireEvent.click(screen.getByRole('tab', { name: /^New/ }))
    releaseOverlay(ok({ ...DELTA, overlay: { nodes: [{ id: 'IP::address=192.0.2.1', name: '192.0.2.1', type: 'IP', properties: {}, deltaState: 'added' }], links: [] } }))
    fireEvent.click(screen.getByRole('tab', { name: /Graph overlay/ }))

    await waitFor(() => expect(screen.getByTestId('canvas')).toBeTruthy())
    expect(container.querySelector('.overlayLoading')).toBeNull()
    expect(fetchMock.mock.calls.filter(c => String(c[0]).includes('overlay=1'))).toHaveLength(1)
  })

  test('the same version on both sides while a comparison runs clears the spinner', async () => {
    fetchMock.mockImplementation(() => new Promise(() => {}))
    const { container } = render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(container.querySelector('.controls .spinner')).not.toBeNull())

    const [fromSelect] = screen.getAllByRole('combobox')
    fireEvent.change(fromSelect, { target: { value: 'current' } })
    expect(screen.getByText('Pick two different versions to compare.')).toBeTruthy()
    expect(container.querySelector('.controls .spinner')).toBeNull()
  })

  test("a comparison's overlay answer that arrives after the versions changed is dropped", async () => {
    let releaseOverlay: (r: unknown) => void = () => {}
    fetchMock.mockImplementation((url: string) =>
      String(url).includes('overlay=1') && String(url).includes('from=v1')
        ? new Promise(r => { releaseOverlay = r })
        : Promise.resolve(ok({ ...DELTA, overlay: { nodes: [], links: [] } })))
    render(<ReconDeltaTable projectId="p1" versions={versions} />)
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    fireEvent.click(screen.getByRole('tab', { name: /Graph overlay/ }))

    const [fromSelect, toSelect] = screen.getAllByRole('combobox')
    fireEvent.change(toSelect, { target: { value: 'v1' } })
    fireEvent.change(fromSelect, { target: { value: 'current' } })
    await waitFor(() => expect(fetchMock.mock.calls.some(c => String(c[0]).includes('from=current&to=v1&overlay=1'))).toBe(true))
    await waitFor(() => expect(screen.getByTestId('canvas').getAttribute('data-nodes')).toBe('0'))

    releaseOverlay(ok({ ...DELTA, overlay: { nodes: [{ id: 'IP::address=192.0.2.9', name: '192.0.2.9', type: 'IP', properties: {}, deltaState: 'added' }], links: [] } }))
    for (let i = 0; i < 5; i++) await new Promise(r => setTimeout(r, 5))
    expect(screen.getByTestId('canvas').getAttribute('data-nodes')).toBe('0')
  })
})

/**
 * TABLE-11: the diff against the live graph made the server capture the whole graph on every
 * visit. It is cached per project and comparison now; the page's table invalidation refreshes it.
 *
 * Freshness audit: a cached live diff was drawn on a return and never asked again, so a scan that
 * ran meanwhile stayed out of it. The live diff is drawn from the cache and asked again behind it;
 * a diff of two stored versions, which cannot change, is not.
 */
describe('ReconDeltaTable reads from the cache', () => {
  function withClient() {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
    return { client, wrapper }
  }
  const deltaReads = () => fetchMock.mock.calls.filter(c => !String(c[0]).includes('overlay=1')).length

  test('coming back to the tab draws the cached live diff at once and asks again behind it', async () => {
    fetchMock.mockImplementation(async () => ok(DELTA))
    const { wrapper } = withClient()
    const first = rtlRender(<ReconDeltaTable projectId="p1" versions={versions} />, { wrapper })
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    first.unmount()

    let release: (r: unknown) => void = () => {}
    fetchMock.mockImplementation(() => new Promise(r => { release = r }))
    rtlRender(<ReconDeltaTable projectId="p1" versions={versions} />, { wrapper })
    expect(screen.getByText(/1 added/)).toBeTruthy()
    await waitFor(() => expect(deltaReads()).toBe(2))
    expect(screen.getByText(/1 added/)).toBeTruthy()

    await act(async () => { release(ok({ ...DELTA, totals: { ...DELTA.totals, added: 4 } })) })
    await waitFor(() => expect(screen.getByText(/4 added/)).toBeTruthy())
  })

  test('a diff of two stored versions is drawn from the cache and never asked again', async () => {
    const three = [
      v({ id: 'v3', seq: 3, label: 'Scan 3', isCurrent: true, snapshotBytes: 0, activatable: false }),
      v({ id: 'v2', seq: 2, label: 'Scan 2' }),
      v({ id: 'v1', seq: 1, label: 'Scan 1' }),
    ]
    fetchMock.mockImplementation(async () => ok(DELTA))
    const storedReads = () => fetchMock.mock.calls.filter(c => /from=v1&to=v2(?!.*overlay)/.test(String(c[0]))).length
    const compareStored = () => {
      fireEvent.change(screen.getByLabelText('From'), { target: { value: 'v1' } })
      fireEvent.change(screen.getByLabelText('To'), { target: { value: 'v2' } })
    }
    const { wrapper } = withClient()
    const first = rtlRender(<ReconDeltaTable projectId="p1" versions={three} />, { wrapper })
    compareStored()
    await waitFor(() => expect(storedReads()).toBe(1))
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())
    first.unmount()

    rtlRender(<ReconDeltaTable projectId="p1" versions={three} />, { wrapper })
    compareStored()
    expect(screen.getByText(/1 added/)).toBeTruthy()
    for (let i = 0; i < 5; i++) await new Promise(r => setTimeout(r, 5))
    expect(storedReads()).toBe(1)
  })

  test("a project switch never shows the previous project's diff", async () => {
    let releaseB: (r: unknown) => void = () => {}
    fetchMock.mockImplementation((url: string) =>
      String(url).includes('/projects/p2/')
        ? new Promise(r => { releaseB = r })
        : Promise.resolve(ok(DELTA)))
    const { wrapper } = withClient()
    const { rerender } = rtlRender(<ReconDeltaTable projectId="p1" versions={versions} />, { wrapper })
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())

    rerender(<ReconDeltaTable projectId="p2" versions={versions} />)
    expect(screen.queryByText(/1 added/)).toBeNull()

    releaseB(ok({ ...DELTA, totals: { ...DELTA.totals, added: 3 } }))
    await waitFor(() => expect(screen.getByText(/3 added/)).toBeTruthy())
  })

  test("the page's table invalidation (a mute, a scan that ended) reads the live diff again", async () => {
    fetchMock.mockImplementation(async () => ok(DELTA))
    const { client, wrapper } = withClient()
    rtlRender(<ReconDeltaTable projectId="p1" versions={versions} />, { wrapper })
    await waitFor(() => expect(screen.getByText(/1 added/)).toBeTruthy())

    fetchMock.mockImplementation(async () => ok({ ...DELTA, totals: { ...DELTA.totals, added: 0 } }))
    await act(async () => { void client.invalidateQueries({ queryKey: projectKeys.table('p1') }) })
    await waitFor(() => expect(screen.getByText(/0 added/)).toBeTruthy())
    expect(deltaReads()).toBe(2)
  })
})
