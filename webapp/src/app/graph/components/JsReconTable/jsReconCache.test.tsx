/**
 * TABLE-1 for JS Recon: one cached query per project. A tab switch draws the cached rows at once
 * and asks again behind them (a scan may have written them while the tab was not shown), an
 * invalidation (the page's answer to a mute or a scan's writes) reads past the route's 10 s cache
 * and keeps the rows on screen meanwhile, and a project switch shows none of the previous
 * project's rows.
 *
 * Run: npx vitest run src/app/graph/components/JsReconTable/jsReconCache.test.tsx
 */
import { test, expect, vi, afterEach, beforeEach } from 'vitest'
import { render, screen, cleanup, waitFor, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'

import { projectKeys } from '@/lib/queryKeys'
import { JsReconTable } from './JsReconTable'

const secret = (id: string, host: string) => ({
  nodeId: id, id: `s-${id}`, severity: 'high', name: 'api key', source_url: `https://${host}/app.js`, title: host,
})
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })

let answers: Record<string, Array<() => Response | Promise<Response>>>
let fetchMock: ReturnType<typeof vi.fn>
const reads = () => fetchMock.mock.calls.map(c => String(c[0])).filter(u => u.includes('/api/js-recon/'))

beforeEach(() => {
  answers = {}
  fetchMock = vi.fn(async (url: string | URL | Request) => {
    const m = /\/api\/js-recon\/([^/]+)\/download/.exec(String(url))
    if (!m) return json({})
    const queue = answers[m[1]] ?? []
    const next = queue.length > 1 ? queue.shift()! : queue[0]
    return next ? next() : json({})
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

function setup() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return { client, wrapper }
}
function held() {
  let release: (r: Response) => void = () => {}
  const promise = new Promise<Response>(r => { release = r })
  return { answer: () => promise, release: (r: Response) => release(r) }
}

test('a tab switch inside the Heavy staleTime draws the cached rows at once and asks again behind them', async () => {
  const reread = held()
  answers.p1 = [() => json({ secrets: [secret('1', 'a.example.com')] }), reread.answer]
  const { wrapper } = setup()
  const first = render(<JsReconTable projectId="p1" search="" />, { wrapper })
  expect(await screen.findByText(/a\.example\.com/)).toBeInTheDocument()
  first.unmount()

  render(<JsReconTable projectId="p1" search="" />, { wrapper })
  expect(screen.getByText(/a\.example\.com/)).toBeInTheDocument()
  expect(screen.queryByText(/Loading JS Recon data/)).toBeNull()
  await waitFor(() => expect(reads()).toHaveLength(2))
  expect(screen.getByText(/a\.example\.com/)).toBeInTheDocument()

  await act(async () => { reread.release(json({ secrets: [secret('2', 'b.example.com')] })) })
  expect(await screen.findByText(/b\.example\.com/)).toBeInTheDocument()
  expect(screen.queryByText(/a\.example\.com/)).toBeNull()
})

test('an invalidation reads past the route cache and keeps the rows on screen while it does', async () => {
  const reread = held()
  answers.p1 = [() => json({ secrets: [secret('1', 'a.example.com'), secret('2', 'b.example.com')] }), reread.answer]
  const { client, wrapper } = setup()
  const onDataLoaded = vi.fn()
  render(<JsReconTable projectId="p1" search="" onDataLoaded={onDataLoaded} />, { wrapper })
  expect(await screen.findByText(/a\.example\.com/)).toBeInTheDocument()
  expect(reads()[0]).not.toContain('fresh=1')

  await act(async () => { void client.invalidateQueries({ queryKey: projectKeys.table('p1') }) })
  await waitFor(() => expect(reads()).toHaveLength(2))
  expect(reads()[1]).toContain('fresh=1')
  expect(screen.queryByText(/Loading JS Recon data/)).toBeNull()
  expect(screen.getByText(/a\.example\.com/)).toBeInTheDocument()

  const after = { secrets: [secret('2', 'b.example.com')] }
  await act(async () => { reread.release(json(after)) })
  await waitFor(() => expect(screen.queryByText(/a\.example\.com/)).toBeNull())
  expect(onDataLoaded).toHaveBeenLastCalledWith(after)
})

test("a project switch shows none of the previous project's rows while the new ones are read", async () => {
  const b = held()
  answers.p1 = [() => json({ secrets: [secret('1', 'a.example.com')] })]
  answers.p2 = [b.answer]
  const { wrapper } = setup()
  const { rerender } = render(<JsReconTable projectId="p1" search="" />, { wrapper })
  expect(await screen.findByText(/a\.example\.com/)).toBeInTheDocument()

  rerender(<JsReconTable projectId="p2" search="" />)
  expect(screen.queryByText(/a\.example\.com/)).toBeNull()
  expect(screen.getByText(/Loading JS Recon data/)).toBeInTheDocument()

  await act(async () => { b.release(json({ secrets: [secret('2', 'b.example.com')] })) })
  expect(await screen.findByText(/b\.example\.com/)).toBeInTheDocument()
})
