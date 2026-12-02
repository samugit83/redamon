/**
 * The Source Code tab's progress panel is drawn from the server's snapshot state, so it is back
 * after the tab is left and reopened, and polling outlives the gap between a snapshot reported
 * ready and its brief reported building.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { screen, cleanup, act, within } from '@testing-library/react'
import { render } from '@/hooks/__testing__/queryRender'

vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ userId: 'user-1' }),
  useOptionalProject: () => ({ userId: 'user-1' }),
}))
vi.mock('@/components/ui/AlertModal', () => ({
  useAlertModal: () => ({ confirm: vi.fn(), dangerConfirm: vi.fn(), alertError: vi.fn() }),
  useOptionalAlertModal: () => null,
}))

import { SourceCodeSection, type SnapshotView, type SourceCodeStatus } from './SourceCodeSection'

type FormData = React.ComponentProps<typeof SourceCodeSection>['data']

function snap(over: Partial<SnapshotView> = {}): SnapshotView {
  return {
    id: 'snap-1', status: 'ready', briefStatus: 'none', commitSha: 'abcdef1234', manifestSha256: '',
    label: 'workspace:app-src', kind: 'workspace', stats: { files: 22, routes: 2 }, error: '', briefModel: '',
    createdAt: new Date().toISOString(), pinnedBy: 0, ...over,
  }
}

function state(over: Partial<SourceCodeStatus> = {}): SourceCodeStatus {
  return {
    enabled: true,
    source: { kind: 'workspace', sourceRef: { path: 'app-src' }, excludes: [], label: 'workspace:app-src' },
    current: null, latest: null, older: [], ...over,
  }
}

/** Each read of the status answers the next state; the last one repeats. */
function serve(...states: SourceCodeStatus[]) {
  let i = 0
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input)
    if (url.includes('/source-code')) {
      const body = states[Math.min(i, states.length - 1)]
      i += 1
      return new Response(JSON.stringify(body), { status: 200 })
    }
    return new Response(JSON.stringify({ entries: [] }), { status: 200 })
  })
  vi.stubGlobal('fetch', fetchMock)
  return () => fetchMock.mock.calls.filter(([u]) => String(u).includes('/source-code')).length
}

function draw() {
  return render(<SourceCodeSection data={{ agentOpenaiModel: 'provider/model' } as FormData} projectId="proj-1" />)
}

const steps = () => within(screen.getByTestId('sc-progress')).getAllByRole('listitem').map((li) => li.getAttribute('data-state'))

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('SourceCodeSection progress', () => {
  test('a snapshot being indexed shows the panel at its step, the header pill, and holds Attach', async () => {
    serve(state({ latest: snap({ status: 'indexing' }) }))
    draw()

    expect(await screen.findByTestId('sc-progress')).toHaveTextContent('Indexing the code')
    expect(steps()).toEqual(['done', 'done', 'active', 'todo'])
    expect(screen.getByTestId('sc-header-busy')).toHaveTextContent('Indexing the code')
    // The panel stands for the in-progress snapshot; its card would say the same twice.
    expect(screen.queryByTestId('sc-latest')).toBeNull()
    expect(screen.getByTestId('sc-attach')).toBeDisabled()
  })

  test('leaving the tab and coming back shows the same job again', async () => {
    serve(state({ latest: snap({ status: 'materializing' }) }))
    const first = draw()
    expect(await screen.findByTestId('sc-progress')).toHaveTextContent('Copying the code')

    first.unmount()
    draw()
    expect(await screen.findByTestId('sc-progress')).toHaveTextContent('Copying the code')
    expect(steps()).toEqual(['done', 'active', 'todo', 'todo'])
  })

  test('a brief building on the current snapshot is the last step, with no timer', async () => {
    serve(state({ current: snap({ briefStatus: 'building' }) }))
    draw()

    const panel = await screen.findByTestId('sc-progress')
    expect(panel).toHaveTextContent('Writing the brief')
    expect(steps()).toEqual(['done', 'done', 'done', 'active'])
    expect(panel).not.toHaveTextContent(/\d+s\b/)
  })

  test('nothing running draws no panel and no pill', async () => {
    serve(state({ current: snap({ briefStatus: 'ready', briefModel: 'provider/model' }) }))
    draw()

    expect(await screen.findByTestId('sc-current')).toHaveTextContent('brief ready')
    expect(screen.queryByTestId('sc-progress')).toBeNull()
    expect(screen.queryByTestId('sc-header-busy')).toBeNull()
  })

  test('polling outlives the gap between ready and the brief building', async () => {
    const reads = serve(
      state({ latest: snap({ status: 'indexing' }) }),
      state({ current: snap({ briefStatus: 'none' }) }),
      state({ current: snap({ briefStatus: 'building' }) }),
    )
    draw()
    expect(await screen.findByTestId('sc-progress')).toHaveTextContent('Indexing the code')

    await act(async () => { vi.advanceTimersByTime(2500) })
    expect(reads()).toBe(2)
    expect(screen.queryByTestId('sc-progress')).toBeNull()

    // Nothing is running in this answer, yet the poll goes on and finds the brief.
    await act(async () => { vi.advanceTimersByTime(1000) })
    expect(reads()).toBe(3)
    expect(await screen.findByTestId('sc-progress')).toHaveTextContent('Writing the brief')
  })
})
