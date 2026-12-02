/**
 * R#24: a project write announced anywhere in the tab reaches `projectKeys.row(id)`. A writer
 * holding the row the write answered patches the cache; one holding only the new `updatedAt`
 * makes the row be read again. Without it every reader moved onto the cached row would show the
 * row as it was before the save, and the next full save of the settings form would 409.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { render, cleanup, act, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'
import { announceProjectWrite } from '@/lib/projectVersion'
import { projectKeys } from '@/lib/queryKeys'
import { QueryProvider } from '@/providers/QueryProvider'
import { useProjectWriteSync } from './useProjectWriteSync'

const T0 = '2026-09-29T10:00:00.000Z'
const T1 = '2026-09-29T10:05:00.000Z'

type Row = { id: string; updatedAt: string; name: string; myAccess?: string }

function Sync() {
  useProjectWriteSync()
  return null
}

/** A reader of the row, as ProjectProvider and the settings page read it. */
function RowReader({ id, queryFn, seen }: { id: string; queryFn: () => Promise<Row>; seen: (row: Row | undefined) => void }) {
  const { data } = useQuery({ queryKey: projectKeys.row(id), queryFn })
  seen(data)
  return null
}

function setup(first: Row) {
  const client = new QueryClient({ defaultOptions: { queries: { staleTime: 60_000, retry: false } } })
  const queryFn = vi.fn(async () => first)
  const seen = vi.fn()
  render(
    <QueryClientProvider client={client}>
      <Sync />
      <RowReader id={first.id} queryFn={queryFn} seen={seen} />
    </QueryClientProvider>,
  )
  return { client, queryFn, seen }
}

afterEach(cleanup)

describe('useProjectWriteSync', () => {
  test('a write that carries the row patches the cache, with no read', async () => {
    const { client, queryFn, seen } = setup({ id: 'p1', updatedAt: T0, name: 'before', myAccess: 'owner' })
    await waitFor(() => expect(seen).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'before' })))

    act(() => announceProjectWrite('p1', T1, { id: 'p1', updatedAt: T1, name: 'after' }))

    await waitFor(() => expect(seen).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'after', updatedAt: T1 })))
    // Merged: a field only the GET answers (the person's access) is kept.
    expect(client.getQueryData(projectKeys.row('p1'))).toEqual({ id: 'p1', updatedAt: T1, name: 'after', myAccess: 'owner' })
    expect(queryFn).toHaveBeenCalledTimes(1)
  })

  test('a write that carries only its updatedAt makes the row be read again', async () => {
    const { queryFn, seen } = setup({ id: 'p1', updatedAt: T0, name: 'before' })
    await waitFor(() => expect(queryFn).toHaveBeenCalledTimes(1))
    queryFn.mockResolvedValue({ id: 'p1', updatedAt: T1, name: 'uploaded' })

    act(() => announceProjectWrite('p1', T1))

    await waitFor(() => expect(seen).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'uploaded' })))
    expect(queryFn).toHaveBeenCalledTimes(2)
  })

  test('a write the cache already holds, or an older one, changes nothing', async () => {
    const { client, queryFn } = setup({ id: 'p1', updatedAt: T1, name: 'current' })
    await waitFor(() => expect(queryFn).toHaveBeenCalledTimes(1))

    act(() => {
      announceProjectWrite('p1', T1)
      announceProjectWrite('p1', T0, { id: 'p1', updatedAt: T0, name: 'old' })
    })

    expect(client.getQueryData(projectKeys.row('p1'))).toEqual({ id: 'p1', updatedAt: T1, name: 'current' })
    expect(client.getQueryState(projectKeys.row('p1'))?.isInvalidated).toBe(false)
    expect(queryFn).toHaveBeenCalledTimes(1)
  })

  test('a write of another project leaves this row alone', async () => {
    const { client, queryFn } = setup({ id: 'p1', updatedAt: T0, name: 'mine' })
    await waitFor(() => expect(queryFn).toHaveBeenCalledTimes(1))

    act(() => announceProjectWrite('p2', T1, { id: 'p2', updatedAt: T1, name: 'theirs' }))

    expect(client.getQueryData(projectKeys.row('p1'))).toEqual({ id: 'p1', updatedAt: T0, name: 'mine' })
    expect(client.getQueryData(projectKeys.row('p2'))).toBeUndefined()
  })

  test('a row nobody read is not seeded from a write: the PUT answer lacks what the GET adds', () => {
    const client = new QueryClient()
    render(<QueryClientProvider client={client}><Sync /></QueryClientProvider>)
    act(() => announceProjectWrite('p9', T1, { id: 'p9', updatedAt: T1, name: 'x' }))
    expect(client.getQueryData(projectKeys.row('p9'))).toBeUndefined()
  })

  test('a read in flight when the row arrives is read again, not trusted over the write', async () => {
    let answer!: (row: Row) => void
    const client = new QueryClient({ defaultOptions: { queries: { staleTime: 60_000, retry: false } } })
    client.setQueryData(projectKeys.row('p1'), { id: 'p1', updatedAt: T0, name: 'before' })
    const queryFn = vi.fn(() => new Promise<Row>((resolve) => { answer = resolve }))
    const seen = vi.fn()
    render(
      <QueryClientProvider client={client}>
        <Sync />
        <RowReader id="p1" queryFn={queryFn} seen={seen} />
      </QueryClientProvider>,
    )
    act(() => { void client.invalidateQueries({ queryKey: projectKeys.row('p1') }) })
    await waitFor(() => expect(queryFn).toHaveBeenCalledTimes(1))

    act(() => announceProjectWrite('p1', T1, { id: 'p1', updatedAt: T1, name: 'saved' }))

    // The read that left before the write was cancelled and asked again.
    await waitFor(() => expect(queryFn).toHaveBeenCalledTimes(2))
    act(() => answer({ id: 'p1', updatedAt: T1, name: 'saved' }))
    await waitFor(() => expect(client.getQueryData(projectKeys.row('p1'))).toEqual({ id: 'p1', updatedAt: T1, name: 'saved' }))
  })

  test('QueryProvider mounts it: a write reaches a row read under the app\'s provider', async () => {
    const queryFn = vi.fn(async (): Promise<Row> => ({ id: 'p1', updatedAt: T0, name: 'before' }))
    const seen = vi.fn()
    render(<QueryProvider><RowReader id="p1" queryFn={queryFn} seen={seen} /></QueryProvider>)
    await waitFor(() => expect(seen).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'before' })))

    act(() => announceProjectWrite('p1', T1, { id: 'p1', updatedAt: T1, name: 'after' }))

    await waitFor(() => expect(seen).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'after' })))
    expect(queryFn).toHaveBeenCalledTimes(1)
  })
})
