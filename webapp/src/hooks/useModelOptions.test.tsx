/**
 * The model list and the saved feature models are one query per person (SET-1, PROJ-8, X-2): every
 * picker, gate, tile and line on a page shares one request, a provider change reads the list again,
 * and one person's list is never shown to another.
 *
 * Run: npx vitest run --no-file-parallelism src/hooks/useModelOptions.test.tsx
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { act, cleanup, screen, waitFor } from '@testing-library/react'
import { render, renderHook } from '@/hooks/__testing__/queryRender'
import { ModelPicker } from '@/components/shared/ModelPicker'
import { FeatureModelGate } from '@/components/shared/FeatureModelGate'
import { useLibrarianModel } from '@/components/settings/tradecraft/LibrarianModel'
import { useModelOptions } from './useModelOptions'
import { invalidateProviderReads } from './useLlmProviders'
import { userKeys } from '@/lib/queryKeys'

const MODELS_OF: Record<string, Record<string, unknown[]>> = {
  'user-1': { Anthropic: [{ id: 'claude-haiku-4-5', name: 'Claude Haiku 4.5', context_length: 200000, description: '' }] },
  'user-2': { OpenAI: [{ id: 'gpt-4o-mini', name: 'GPT-4o mini', context_length: 128000, description: '' }] },
}
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } })

let fetchMock: ReturnType<typeof vi.fn>
const modelPosts = () => fetchMock.mock.calls.filter(([url]) => url === '/api/models')
const settingsReads = (user: string) => fetchMock.mock.calls.filter(([url, init]) =>
  url === `/api/users/${user}/settings` && (init?.method ?? 'GET') === 'GET')

beforeEach(() => {
  fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    if (url === '/api/models') return json(MODELS_OF[JSON.parse(String(init?.body)).userId] ?? {})
    if (url.endsWith('/settings')) return json({ featureModels: { tradecraft_librarian: 'claude-haiku-4-5' } })
    return json({})
  })
  vi.stubGlobal('fetch', fetchMock)
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

function Readers({ userId }: { userId: string }) {
  const librarian = useLibrarianModel(userId, { checkUsable: true })
  return (
    <>
      <ModelPicker userId={userId} value="" onChange={() => {}} />
      <ModelPicker userId={userId} value="" onChange={() => {}} />
      <FeatureModelGate featureId="triage" userId={userId} inline onSaved={() => {}} onCancel={() => {}} />
      <span data-testid="librarian">{librarian.state.kind === 'ready' ? String(librarian.state.usable) : librarian.state.kind}</span>
    </>
  )
}

describe('one model-list query per person', () => {
  test('two pickers, a gate and the librarian line make one /api/models request and one settings read', async () => {
    render(<Readers userId="user-1" />)
    await waitFor(() => expect(screen.getByTestId('librarian')).toHaveTextContent('true'))
    expect(modelPosts()).toHaveLength(1)
    expect(JSON.parse(String(modelPosts()[0][1]?.body))).toEqual({ userId: 'user-1' })
    expect(settingsReads('user-1')).toHaveLength(1)
  })

  test('a provider change reads the list again, once for every reader', async () => {
    const { queryClient } = render(<Readers userId="user-1" />)
    await waitFor(() => expect(screen.getByTestId('librarian')).toHaveTextContent('true'))
    await act(() => invalidateProviderReads(queryClient, 'user-1'))
    await waitFor(() => expect(modelPosts()).toHaveLength(2))
    // The saved models are not a provider read: no second settings read.
    expect(settingsReads('user-1')).toHaveLength(1)
  })

  test("one person's cached list is never shown to another", async () => {
    const { queryClient } = renderHook(() => useModelOptions('user-1'))
    await waitFor(() => expect(queryClient.getQueryData(userKeys.models('user-1'))).toEqual(MODELS_OF['user-1']))
    const other = renderHook(() => useModelOptions('user-2'), { queryClient })
    await waitFor(() => expect(other.result.current.data).toEqual(MODELS_OF['user-2']))
    expect(modelPosts().map(([, init]) => JSON.parse(String(init?.body)).userId)).toEqual(['user-1', 'user-2'])
  })

  test('a picker given its models asks for none', async () => {
    render(<ModelPicker userId="user-1" value="" onChange={() => {}} models={MODELS_OF['user-1'] as never} />)
    await act(async () => {})
    expect(modelPosts()).toHaveLength(0)
  })
})
