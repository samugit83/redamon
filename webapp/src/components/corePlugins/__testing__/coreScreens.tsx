/**
 * The screens about Core plugins under test: a fake server that answers by path and keeps what it was
 * sent, and the providers every page has.
 */
import type { ReactNode } from 'react'
import { render } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { vi } from 'vitest'
import { AlertProvider } from '@/components/ui'
import type { CorePluginState, CoreState, StateNotice } from '@/lib/corePlugins/coreState'

/** Of a path: the body of a 200, or a whole answer, or a function of the call. A path not named here is a 404. */
export type Answers = Record<string, unknown>
export interface Sent { path: string; method: string; body: unknown }

export const refusal = (status: number, code: string, error: string, details?: string[]) =>
  new Response(JSON.stringify({ error, code, ...(details ? { details } : {}) }), { status })

export function serve(answers: Answers): Sent[] {
  const sent: Sent[] = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const call = { path: url, method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined }
    sent.push(call)
    const answer = typeof answers[url] === 'function' ? await (answers[url] as (c: Sent) => unknown)(call) : answers[url]
    if (answer === undefined) return refusal(404, 'not_found', 'Not found')
    return answer instanceof Response ? answer.clone() : new Response(JSON.stringify(answer))
  }))
  return sent
}

export const posts = (sent: Sent[]) => sent.filter((s) => s.method === 'POST').map(({ path, body }) => [path, body])

export function show(ui: ReactNode) {
  const queries = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={queries}><AlertProvider>{ui}</AlertProvider></QueryClientProvider>)
}

export const STATE = '/api/core-plugins/state'
export const plugin = (change: Partial<CorePluginState> = {}): CorePluginState => ({
  id: 'example-core-plugin', displayName: 'Example Core plugin', version: '1.0.0', docs: { gettingStarted: 'Getting-Started' }, locked: false,
  alwaysAvailable: ['read', 'export', 'delete', 'stop_job'], firstUseHint: false, ...change,
})
export const notice = (change: Partial<StateNotice> = {}): StateNotice => ({
  pluginId: 'example-core-plugin', displayName: 'Example Core plugin', runtime: 'core', state: 'ending', manages: true,
  endsAt: '2027-03-25T12:00:00.000Z', locksAt: '2027-04-08T12:00:00.000Z', keyStopped: false, everywhere: false, dialogDue: false,
  accessHelp: 'Write to mailto:keys@example.com for a new one.', ...change,
})
export const coreState = (plugins: CorePluginState[] = [], notices: StateNotice[] = []): CoreState => ({ plugins, notices })
