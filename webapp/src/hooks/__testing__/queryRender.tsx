/**
 * Testing Library's `render` and `renderHook`, each inside a QueryClientProvider of its own: a
 * component that reads through React Query (the user-scoped reads of useModelOptions,
 * useUserSettings, ...) mounts in a test as it does in the app, and no answer outlives the test.
 * A test that needs the client (to seed or inspect it) passes `queryClient`.
 *
 * `rerender` keeps the same client, as the app keeps one across renders.
 */
import type { ReactNode } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  render as rtlRender,
  renderHook as rtlRenderHook,
  type RenderHookOptions,
  type RenderOptions,
} from '@testing-library/react'

export function newTestQueryClient(): QueryClient {
  // No retry, so a failed read shows at once; no garbage collection timer left behind.
  return new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { retry: false } } })
}

type Wrapper = (props: { children: ReactNode }) => ReactNode

function withClient(client: QueryClient, inner?: Wrapper | React.JSXElementConstructor<{ children: ReactNode }>): Wrapper {
  const Inner = inner as React.JSXElementConstructor<{ children: ReactNode }> | undefined
  return function QueryWrapper({ children }) {
    return (
      <QueryClientProvider client={client}>
        {Inner ? <Inner>{children}</Inner> : children}
      </QueryClientProvider>
    )
  }
}

export function render(ui: React.ReactElement, options: RenderOptions & { queryClient?: QueryClient } = {}) {
  const { queryClient = newTestQueryClient(), wrapper, ...rest } = options
  return { ...rtlRender(ui, { ...rest, wrapper: withClient(queryClient, wrapper) }), queryClient }
}

export function renderHook<Result, Props>(
  hook: (props: Props) => Result,
  options: RenderHookOptions<Props> & { queryClient?: QueryClient } = {},
) {
  const { queryClient = newTestQueryClient(), wrapper, ...rest } = options
  return { ...rtlRenderHook(hook, { ...rest, wrapper: withClient(queryClient, wrapper) }), queryClient }
}
