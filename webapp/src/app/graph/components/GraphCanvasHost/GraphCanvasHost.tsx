'use client'

/**
 * Where the graph page draws its map. The canvas code (three.js and the force-graph renderers) is
 * its own chunk, asked for the first time the map is to be shown: a page opened on a table never
 * downloads it. Once mounted, the canvas stays mounted while another view is shown, hidden and
 * paused (`active` false), so coming back to the map keeps its renderer, camera and layout
 * (GRAPH-8, GRAPH-15).
 */
import { memo, useState, type ComponentProps } from 'react'
import dynamic from 'next/dynamic'
import { loadChunk } from '@/components/ui/LazyChunk/LazyChunk'
import type { GraphCanvas as GraphCanvasComponent } from '../GraphCanvas/GraphCanvas'
import styles from './GraphCanvasHost.module.css'

type GraphCanvasProps = ComponentProps<typeof GraphCanvasComponent>

const LazyGraphCanvas = dynamic(
  () => loadChunk<GraphCanvasProps>(
    () => import('../GraphCanvas/GraphCanvas').then(m => m.GraphCanvas),
    { label: 'the graph map' },
  ),
  { ssr: false, loading: () => <div className={styles.loading}>Loading graph data...</div> },
)

interface GraphCanvasHostProps extends Omit<GraphCanvasProps, 'active'> {
  /** The map is the view on screen: the canvas is drawn, and mounted the first time. */
  show: boolean
  /** False when the map must not exist at all (rendering switched off, over the node cap): unmounted. */
  mountable: boolean
}

export const GraphCanvasHost = memo(function GraphCanvasHost({ show, mountable, ...canvas }: GraphCanvasHostProps) {
  const [wasShown, setWasShown] = useState(show)
  if (show && !wasShown) setWasShown(true)
  if (!wasShown || !mountable) return null
  return (
    <div className={show ? styles.shown : styles.hidden} data-testid="graph-canvas-host">
      <LazyGraphCanvas {...canvas} active={show} />
    </div>
  )
})
