'use client'

import { memo, useRef, useState } from 'react'
import { GraphData, GraphNode } from '../../types'
import { GraphCanvas2D } from './GraphCanvas2D'
import { GraphCanvas3D } from './GraphCanvas3D'
import { GraphNavControls } from './GraphNavControls'
import styles from './GraphCanvas.module.css'
import { AUTO_2D_THRESHOLD } from '../../config/graph'

export { AUTO_2D_THRESHOLD }

interface GraphCanvasProps {
  data: GraphData | undefined
  isLoading: boolean
  error: Error | null
  projectId: string
  is3D: boolean
  width: number
  height: number
  showLabels: boolean
  selectedNode: GraphNode | null
  onNodeClick: (node: GraphNode) => void
  isDark?: boolean
  activeChainId?: string
  /**
   * False while the page keeps the canvas mounted but hidden (another view is shown): the render
   * loop pauses, and the renderer, scene, camera and layout stay for when it is shown again.
   */
  active?: boolean
  /**
   * Remembers the settled layout under this key (the project id) for this tab, so a remount (back
   * to /graph, back to the map view) puts every node where it was instead of laying out again.
   * Omitted, nothing is remembered: GraphViews' preview lays out a subset of the same project.
   */
  layoutCacheKey?: string
}

export const GraphCanvas = memo(function GraphCanvas({
  data,
  isLoading,
  error,
  is3D,
  width,
  height,
  showLabels,
  selectedNode,
  onNodeClick,
  isDark = true,
  activeChainId,
  active = true,
  layoutCacheKey,
}: GraphCanvasProps) {
  // Track theme changes as a version counter (for 3D node cache invalidation)
  const [themeVersion, setThemeVersion] = useState(0)
  const [prevIsDark, setPrevIsDark] = useState(isDark)
  // Shared ref for nav controls to access the ForceGraph instance
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const sharedGraphRef = useRef<any>(null)

  if (isDark !== prevIsDark) {
    setPrevIsDark(isDark)
    setThemeVersion(v => v + 1)
  }

  // A hidden container measures 0x0, and a 0x0 renderer has a NaN aspect: while inactive the
  // canvas keeps the last size it was shown at.
  const [shownSize, setShownSize] = useState({ width, height })
  if (active && (width !== shownSize.width || height !== shownSize.height)) {
    setShownSize({ width, height })
  }
  const size = active ? { width, height } : shownSize

  // Auto-switch to 2D for large graphs
  const nodeCount = data?.nodes.length ?? 0
  const effective3D = is3D && nodeCount <= AUTO_2D_THRESHOLD

  // A refresh with a graph on screen (a Data filter re-running during a scan, a refetch) keeps the
  // canvas mounted under an overlay: unmounting it would drop the WebGL context, the scene, the
  // camera and the layout, and rebuild all of them for the next answer.
  const hasGraph = !!data && data.nodes.length > 0
  if (isLoading && !hasGraph) {
    return <div className={styles.loading}>Loading graph data...</div>
  }

  if (error) {
    return (
      <div className={styles.error}>
        Error: {error instanceof Error ? error.message : 'Unknown error'}
      </div>
    )
  }

  if (!hasGraph) {
    return null
  }
  const refreshing = isLoading && <div className={styles.refreshing} role="status">Loading graph data...</div>

  if (effective3D) {
    return (
      <div className={styles.wrapper}>
        <GraphCanvas3D
          data={data}
          width={size.width}
          height={size.height}
          showLabels={showLabels}
          selectedNode={selectedNode}
          onNodeClick={onNodeClick}
          isDark={isDark}
          activeChainId={activeChainId}
          themeVersion={themeVersion}
          externalGraphRef={sharedGraphRef}
          active={active}
          layoutCacheKey={layoutCacheKey}
        />
        <GraphNavControls graphRef={sharedGraphRef} is3D />
        {refreshing}
      </div>
    )
  }

  return (
    <div className={styles.wrapper}>
      <GraphCanvas2D
        data={data}
        width={size.width}
        height={size.height}
        showLabels={showLabels}
        selectedNode={selectedNode}
        onNodeClick={onNodeClick}
        isDark={isDark}
        activeChainId={activeChainId}
        externalGraphRef={sharedGraphRef}
        active={active}
        layoutCacheKey={layoutCacheKey}
      />
      <GraphNavControls graphRef={sharedGraphRef} is3D={false} />
      {refreshing}
    </div>
  )
})
