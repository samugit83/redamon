/**
 * A lazy chunk that fails to load shows a Retry where it was, instead of throwing to the route's
 * error boundary (a blank or replaced page). Retry runs a new import; when that fails too, the
 * fallback offers a reload. Driven through next/dynamic, as the pages use it.
 *
 * Run: npx vitest run --no-file-parallelism src/components/ui/LazyChunk/LazyChunk.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { Component, type ReactNode } from 'react'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import dynamic from 'next/dynamic'
import { loadChunk, type ChunkFallback } from './LazyChunk'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

const chunkError = () => Object.assign(new Error('Loading chunk 42 failed'), { name: 'ChunkLoadError' })

function Greeting({ name }: { name: string }) {
  return <p>Hello {name}</p>
}

class Boundary extends Component<{ children: ReactNode }, { caught: boolean }> {
  state = { caught: false }
  static getDerivedStateFromError() { return { caught: true } }
  render() { return this.state.caught ? <p>route error boundary</p> : this.props.children }
}

describe('loadChunk', () => {
  test('a chunk that loads is the component itself', async () => {
    const C = await loadChunk(async () => Greeting, { label: 'the greeting' })
    expect(C).toBe(Greeting)
  })

  test('a chunk that keeps failing shows Retry in place, and Retry loads it', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    const load = vi.fn<() => Promise<typeof Greeting>>()
      .mockRejectedValueOnce(chunkError())
      .mockRejectedValueOnce(chunkError())
      .mockRejectedValueOnce(chunkError())
      .mockResolvedValue(Greeting)
    const Lazy = dynamic(() => loadChunk(load, { label: 'the greeting', delayMs: 1 }), { ssr: false })
    render(<Boundary><Lazy name="Ada" /></Boundary>)

    const retry = await screen.findByRole('button', { name: 'Retry' })
    expect(screen.getByRole('alert')).toHaveTextContent('Couldn’t load the greeting.')
    expect(screen.queryByText('route error boundary')).toBeNull()
    expect(load).toHaveBeenCalledTimes(3)

    fireEvent.click(retry)
    expect(await screen.findByText('Hello Ada')).toBeInTheDocument()
    expect(load).toHaveBeenCalledTimes(4)
  })

  test('a Retry that fails too offers a reload', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    const load = vi.fn<() => Promise<typeof Greeting>>().mockRejectedValue(chunkError())
    const C = await loadChunk(load, { label: 'this chart', retries: 0 })
    render(<C name="Ada" />)
    expect(screen.queryByRole('button', { name: 'Reload the page' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByRole('button', { name: 'Reload the page' })).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('Couldn’t load this chart again.')
  })

  test('a custom fallback gets the props, to keep its frame', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    const Framed: ChunkFallback<{ name: string }> = ({ props, onRetry }) => (
      <section aria-label={`card for ${props.name}`}><button type="button" onClick={onRetry}>Again</button></section>
    )
    const C = await loadChunk(() => Promise.reject(chunkError()), { label: 'the card', fallback: Framed, retries: 0 })
    render(<C name="Ada" />)
    expect(screen.getByLabelText('card for Ada')).toBeInTheDocument()
  })
})
