'use client'

import { useCallback, useState, type ComponentType } from 'react'
import { retryImport } from '@/app/graph/components/AIAssistantDrawer/lazyChunk'
import styles from './LazyChunk.module.css'

export interface ChunkFailedProps {
  /** What did not load, as a noun phrase: "the AI Navigator", "this chart". */
  label: string
  retrying: boolean
  /** The Retry the person asked for failed too: the chunk is gone, only a reload brings it back. */
  failedAgain: boolean
  onRetry: () => void
}

/** The fallback a part of the page shows when its code could not be loaded. */
export function ChunkFailed({ label, retrying, failedAgain, onRetry }: ChunkFailedProps) {
  return (
    <div className={styles.failed} role="alert">
      <span>Couldn’t load {label}{failedAgain ? ' again' : ''}.</span>
      <button type="button" className="textButton" onClick={onRetry} disabled={retrying}>
        {retrying ? 'Retrying…' : 'Retry'}
      </button>
      {failedAgain && (
        <button type="button" className="textButton" onClick={() => window.location.reload()}>
          Reload the page
        </button>
      )}
    </div>
  )
}

/** A fallback that also gets the props the component was given, to keep its frame or its text. */
export type ChunkFallback<P> = ComponentType<ChunkFailedProps & { props: P }>

const PlainFallback = <P,>({ label, retrying, failedAgain, onRetry }: ChunkFailedProps & { props: P }) => (
  <ChunkFailed label={label} retrying={retrying} failedAgain={failedAgain} onRetry={onRetry} />
)

/**
 * The loader for a `next/dynamic` chunk that never rejects. A tab left open across an update, or a
 * dropped connection, fails the import: it is tried again (retryImport), and if it still fails the
 * chunk resolves to a stand-in that shows `fallback` with a Retry, where the part of the page was.
 * Left to reject, the error would reach the route's error boundary and replace the whole page, or
 * for the shell, the whole document; and `next/dynamic` keeps a rejected load, so only a new import
 * can recover it, which is what Retry runs.
 *
 *   const Panel = dynamic(() => loadChunk(() => import('./Panel').then((m) => m.Panel), { label: 'the panel' }), { ssr: false })
 */
export async function loadChunk<P extends object>(
  load: () => Promise<ComponentType<P>>,
  { label, fallback = PlainFallback, retries, delayMs }: {
    label: string
    fallback?: ChunkFallback<P>
    retries?: number
    delayMs?: number
  },
): Promise<ComponentType<P>> {
  try {
    return await retryImport(load, { retries, delayMs })
  } catch (error) {
    console.warn(`[lazy] ${label} failed to load:`, error)
    return retryable(load, label, fallback)
  }
}

function retryable<P extends object>(load: () => Promise<ComponentType<P>>, label: string, Fallback: ChunkFallback<P>): ComponentType<P> {
  // Shared by every mount: once one Retry loads the code, a later mount draws it directly.
  let loaded: ComponentType<P> | null = null
  function RetryableChunk(props: P) {
    const [Component, setComponent] = useState<ComponentType<P> | null>(() => loaded)
    const [attempt, setAttempt] = useState<'none' | 'running' | 'failed'>('none')
    const retry = useCallback(() => {
      setAttempt('running')
      load().then(
        (C) => {
          loaded = C
          setComponent(() => C)
        },
        () => setAttempt('failed'),
      )
    }, [])
    if (Component) return <Component {...props} />
    return <Fallback label={label} retrying={attempt === 'running'} failedAgain={attempt === 'failed'} onRetry={retry} props={props} />
  }
  return RetryableChunk
}
