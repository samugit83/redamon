/**
 * TABLE-8: the /graph toolbar exports what JsReconTable reports through
 * `onDataLoaded`. A project switch kept the previous project's data there (a
 * 404 or a failure reported nothing, and a slow answer for the old project
 * could land after the new one), so the export shipped another project's rows.
 *
 * Run: npx vitest run src/app/graph/components/JsReconTable/jsReconProjectSwitch.test.tsx
 */
import { test, expect, vi, afterEach } from 'vitest'
import { render, screen, cleanup, waitFor, act } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createElement, type ReactNode } from 'react'

import { JsReconTable } from './JsReconTable'

const dataFor = (host: string) => ({
  secrets: [{ nodeId: '1', id: `s-${host}`, severity: 'high', name: 'api key', source_url: `https://${host}/app.js`, title: host }],
})

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return createElement(QueryClientProvider, { client }, children)
}

/** Answers per project id; a function answer is awaited, so a test can hold one back. */
function serve(answers: Record<string, () => Promise<Response> | Response>) {
  vi.stubGlobal('fetch', vi.fn(async (url: string | URL | Request) => {
    const u = String(url)
    const m = /\/api\/js-recon\/([^/]+)\/download/.exec(u)
    if (m && answers[m[1]]) return answers[m[1]]()
    return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

test('a switch to a project without JS Recon data leaves nothing to export', async () => {
  serve({ pA: () => json(dataFor('a.example.com')), pB: () => json({}, 404) })
  const onDataLoaded = vi.fn()
  const { rerender } = render(<JsReconTable projectId="pA" search="" onDataLoaded={onDataLoaded} />, { wrapper })
  await waitFor(() => expect(onDataLoaded).toHaveBeenLastCalledWith(dataFor('a.example.com')))

  rerender(<JsReconTable projectId="pB" search="" onDataLoaded={onDataLoaded} />)
  expect(await screen.findByText('No JS Recon data. Run a recon scan with JS Recon enabled.')).toBeInTheDocument()
  expect(onDataLoaded).toHaveBeenLastCalledWith(null)
})

test('a failed read leaves nothing to export', async () => {
  serve({ pA: () => json(dataFor('a.example.com')), pB: () => json({ error: 'JS Recon query failed' }, 500) })
  const onDataLoaded = vi.fn()
  const { rerender } = render(<JsReconTable projectId="pA" search="" onDataLoaded={onDataLoaded} />, { wrapper })
  await waitFor(() => expect(onDataLoaded).toHaveBeenCalledTimes(1))

  rerender(<JsReconTable projectId="pB" search="" onDataLoaded={onDataLoaded} />)
  expect(await screen.findByText('JS Recon query failed (HTTP 500)')).toBeInTheDocument()
  expect(onDataLoaded).toHaveBeenLastCalledWith(null)
})

test("a slow answer for the previous project never replaces the current one's", async () => {
  let releaseA: (r: Response) => void = () => {}
  serve({
    pA: () => new Promise<Response>(r => { releaseA = r }),
    pB: () => json(dataFor('b.example.com')),
  })
  const onDataLoaded = vi.fn()
  const { rerender } = render(<JsReconTable projectId="pA" search="" onDataLoaded={onDataLoaded} />, { wrapper })
  rerender(<JsReconTable projectId="pB" search="" onDataLoaded={onDataLoaded} />)
  await waitFor(() => expect(onDataLoaded).toHaveBeenLastCalledWith(dataFor('b.example.com')))

  await act(async () => { releaseA(json(dataFor('a.example.com'))) })
  await act(async () => { await new Promise(r => setTimeout(r, 10)) })
  expect(onDataLoaded).not.toHaveBeenCalledWith(dataFor('a.example.com'))
  expect(onDataLoaded).toHaveBeenLastCalledWith(dataFor('b.example.com'))
})
