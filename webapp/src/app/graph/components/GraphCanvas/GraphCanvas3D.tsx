'use client'

import { useRef, useEffect, useLayoutEffect, useCallback, useMemo, useState } from 'react'
import dynamic from 'next/dynamic'
import * as THREE from 'three'
import { GraphData, GraphNode, GraphLink } from '../../types'
import { getNodeColor, getNodeSize, getGlowLevel } from '../../utils'
import { getLinkColor, getLinkWidth3D, getParticleCount, getParticleWidth, getParticleColor, getParticleSpeed, isLinkConnectedToNode } from '../../utils/linkHelpers'
import {
  LINK_SIZES,
  BASE_SIZES,
  BACKGROUND_COLORS,
  SELECTION_COLORS,
  CHAIN_SESSION_COLORS,
  GOAL_FINDING_COLORS,
  AGENT_FINDING_COLORS,
  ANIMATION_CONFIG,
  THREE_CONFIG,
} from '../../config'
import { TIER_CONFIG, getAdaptiveForceConfig } from '../../config/graph'
import { isAgentFindingNode, isGoalFinding } from '../../utils/nodeHelpers'
import { useGraphRendering, type GlowAnimation, type GraphInstance } from '../../hooks/useGraphRendering'
import { linkTooltip, nodeTooltip } from './tooltipLabels'
import { createNodeResources, type NodeResources } from './nodeResources'
import { createLabelSprite } from './labelSprite'
import { useLayoutPlan } from './layoutMemory'

const LABEL_DISTANCE_THRESHOLD = 300
/** Labels drawn per pass when many come into range at once; the rest follow on the next frames. */
export const LABELS_PER_PASS = 150
const CHAIN_RING_OPACITY = 0.7
/** How long the library loop stays awake after a selection: link particles move only inside it. */
export const PARTICLE_BURST_MS = 4000
/** three-forcegraph's own d3AlphaDecay, which a normal 3D run keeps. */
const D3_ALPHA_DECAY = 0.0228

const ForceGraph3D = dynamic(() => import('react-force-graph-3d'), {
  ssr: false,
})

// Accessors that read nothing from props live here, so they keep one identity: react-kapsule
// passes every prop whose identity changed to the library, and three-forcegraph re-digests
// (or, for linkWidth, rebuilds) every object on each one.
const nodeColorOf = (node: object) => getNodeColor(node as GraphNode)
const particleSpeedOf = (link: object) => getParticleSpeed(link as GraphLink)

const isExploitType = (node: GraphNode) => node.type === 'ExploitGvm' || node.type === 'ChainFinding'
const isChainType = (node: GraphNode) =>
  node.type === 'AttackChain' || node.type === 'ChainStep' || node.type === 'ChainDecision' || node.type === 'ChainFailure'

interface GraphCanvas3DProps {
  data: GraphData
  width: number
  height: number
  showLabels: boolean
  selectedNode: GraphNode | null
  onNodeClick: (node: GraphNode) => void
  isDark?: boolean
  activeChainId?: string
  themeVersion?: number
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  externalGraphRef?: React.MutableRefObject<any>
  /** False while the canvas stays mounted but hidden: rendering pauses, nothing is freed. */
  active?: boolean
  /** Remembers settled positions under this key (a project) across mounts; none without it. */
  layoutCacheKey?: string
}

// What disposal touches on a Three.js object (`three` is untyped here: src/types/three.d.ts).
interface Disposable { dispose(): void }
interface DisposableMaterial extends Disposable { map?: Disposable | null }
interface SceneObject {
  geometry?: Disposable
  material?: DisposableMaterial | DisposableMaterial[]
  traverse(visit: (child: SceneObject) => void): void
}

// ── Dispose all geometries + materials (and a label's texture) in a group ──
function disposeGroup(group: SceneObject) {
  group.traverse((child) => {
    child.geometry?.dispose()
    const materials = Array.isArray(child.material) ? child.material : child.material ? [child.material] : []
    for (const material of materials) {
      material.map?.dispose()
      material.dispose()
    }
  })
}

// three-render-objects hit-tests the whole scene, recursively, for hover every 50 ms while
// the loop runs, and the Raycaster ignores `visible`: a hidden selection ring or a far label
// would still catch the pointer. Only the main mesh, a shown label and a cluster's count
// (which fills the torus hole) take hits; the node group resolves any of them to the node.
const skipRaycast = () => {}
interface Raycastable { visible: boolean; raycast: (...args: unknown[]) => void }
function raycastWhileVisible(object: object) {
  const target = object as Raycastable
  const raycast = target.raycast
  target.raycast = function (this: Raycastable, ...args: unknown[]) {
    if (this.visible) raycast.apply(this, args)
  }
}

interface Ring { scale: { set: (x: number, y: number, z: number) => void }; material?: { opacity: number } }
function poseRing(ring: Ring | undefined, scale: number, opacity: number) {
  if (!ring) return
  ring.scale.set(scale, scale, 1)
  if (ring.material) ring.material.opacity = opacity
}
// The phase depends only on the time and the glow level, so rings sharing a material agree on
// its opacity.
function pulseRing(ring: Ring, phase: number) {
  const wave = Math.sin(phase)
  poseRing(ring, wave * 0.15 + 1, wave * 0.2 + 0.4)
}

// `three` is untyped here (src/types/three.d.ts).
/* eslint-disable @typescript-eslint/no-explicit-any */
/** A built node and the parts the selection, the glow and the labels change, found without a scene walk. */
interface NodeParts {
  group: any
  mainMesh: any
  selectionRing: any
  chainRing?: any
  glowRing?: any
  /** Built on first need, when the node comes within LABEL_DISTANCE_THRESHOLD with labels on. */
  label?: any
  labelSpec?: { text: string; height: number; y: number }
}
/* eslint-enable @typescript-eslint/no-explicit-any */

function attachLabel(parts: NodeParts, color: string) {
  const { text, height, y } = parts.labelSpec!
  const sprite = createLabelSprite(text, height, color)
  sprite.position.y = y
  sprite.name = 'label'
  raycastWhileVisible(sprite)
  parts.group.add(sprite)
  parts.label = sprite
  return sprite
}

type MainKind = 'node' | 'cluster' | 'special'
function mainMaterial(resources: NodeResources, kind: MainKind, color: string) {
  return resources.material(`${kind}:${color}`, () => {
    if (kind === 'special') {
      // A ghostly polyhedron seen from every side: three would draw a transparent DoubleSide
      // material in two passes, re-validating its program before each one.
      return new THREE.MeshLambertMaterial({
        color, transparent: true, opacity: 0.12, emissive: color, emissiveIntensity: 0.3,
        side: THREE.DoubleSide, forceSinglePass: true,
      })
    }
    // Opaque: the 0.9 opacity nodes had put every sphere on the sorted transparent path.
    return kind === 'cluster'
      ? new THREE.MeshLambertMaterial({ color, emissive: color, emissiveIntensity: 0.2 })
      : new THREE.MeshLambertMaterial({ color })
  })
}

/** A flat ring material; with an opacity it is transparent, drawn in one pass (rings have no back to hide). */
function ringMaterial(resources: NodeResources, key: string, color: string, opacity?: number) {
  return resources.material(key, () => new THREE.MeshBasicMaterial({
    color,
    side: THREE.DoubleSide,
    ...(opacity === undefined ? {} : { transparent: true, opacity, forceSinglePass: true }),
  }))
}

function ringGeometry(resources: NodeResources, inner: number, outer: number, segments: number) {
  return resources.geometry(`ring:${inner}:${outer}:${segments}`, () => new THREE.RingGeometry(inner, outer, segments))
}

// ── Build a full-detail node group ──
function buildFullDetail(
  graphNode: GraphNode,
  resources: NodeResources,
  sphereSegments: number,
  ringSegments: number,
  enableGlow: boolean,
  enableWireframe: boolean,
  enableLabels: boolean,
  labelColor: string,
): NodeParts {
  const group = new THREE.Group()
  const sphereSize = BASE_SIZES.node3D * getNodeSize(graphNode)
  const nodeColor = getNodeColor(graphNode)

  const isExploit = isExploitType(graphNode)
  const isChainNode = isChainType(graphNode)
  const isGoal = isGoalFinding(graphNode)
  const isCluster = !!graphNode.isCluster

  // Effective color for chain/exploit nodes (inactive state by default)
  let effectiveColor: string
  if (isChainNode || isExploit) {
    if (isGoal) {
      effectiveColor = GOAL_FINDING_COLORS.inactive
    } else if (isExploit) {
      effectiveColor = CHAIN_SESSION_COLORS.inactiveFinding
    } else {
      effectiveColor = CHAIN_SESSION_COLORS.inactive
    }
  } else {
    effectiveColor = nodeColor
  }

  // Selection ring (always created, hidden by default -- toggled via mutation)
  // Clusters render as a torus extending to ~sphereSize * 1.7, so the default
  // selection ring would be hidden inside it - scale it out for clusters.
  const selectInner = isCluster ? 1.85 : THREE_CONFIG.selectionRingScale.inner
  const selectOuter = isCluster ? 2.05 : THREE_CONFIG.selectionRingScale.outer
  const selectRing = new THREE.Mesh(
    ringGeometry(resources, sphereSize * selectInner, sphereSize * selectOuter, ringSegments),
    ringMaterial(resources, 'selectionRing', SELECTION_COLORS.ring),
  )
  selectRing.lookAt(0, 0, 1)
  selectRing.name = 'selectionRing'
  selectRing.visible = false
  selectRing.raycast = skipRaycast
  group.add(selectRing)
  const parts: NodeParts = { group, selectionRing: selectRing, mainMesh: null }

  // Active chain ring (always created for chain/exploit nodes, hidden by default)
  if (isChainNode || isExploit) {
    const activeRing = new THREE.Mesh(
      ringGeometry(resources, sphereSize * 1.8, sphereSize * 2.0, 6),
      ringMaterial(resources, 'chainRing', CHAIN_SESSION_COLORS.activeRing, CHAIN_RING_OPACITY),
    )
    activeRing.lookAt(0, 0, 1)
    activeRing.name = 'chainRing'
    activeRing.visible = false
    activeRing.raycast = skipRaycast
    group.add(activeRing)
    parts.chainRing = activeRing
  }

  // Glow ring for high/critical severity
  const glowLevel = getGlowLevel(graphNode)
  if (enableGlow && glowLevel) {
    const glowColor = (isChainNode || isExploit) ? effectiveColor : nodeColor
    const glowRing = new THREE.Mesh(
      ringGeometry(resources, sphereSize * THREE_CONFIG.glowRingScale.inner, sphereSize * THREE_CONFIG.glowRingScale.outer, ringSegments),
      ringMaterial(resources, `glowRing:${glowLevel}:${glowColor}`, glowColor, THREE_CONFIG.glowRingOpacity),
    )
    glowRing.lookAt(0, 0, 1)
    glowRing.name = 'glowRing'
    glowRing.userData.glowLevel = glowLevel
    glowRing.raycast = skipRaycast
    group.add(glowRing)
    parts.glowRing = glowRing
  }

  // Hugs the sphere inside the glow and selection rings, so all three stay readable.
  if (isAgentFindingNode(graphNode)) {
    const agentRing = new THREE.Mesh(
      ringGeometry(resources, sphereSize * 1.02, sphereSize * 1.14, ringSegments),
      ringMaterial(resources, 'agentFindingRing', AGENT_FINDING_COLORS.agentFindingRing),
    )
    agentRing.lookAt(0, 0, 1)
    agentRing.name = 'agentFindingRing'
    agentRing.raycast = skipRaycast
    group.add(agentRing)
  }

  let shape: string
  if (isCluster) shape = `torus:${sphereSize}`
  else if (isExploit) shape = `octahedron:${sphereSize}`
  else if (isChainNode) shape = `dodecahedron:${sphereSize}`
  else shape = `sphere:${sphereSize}:${sphereSegments}`
  const geometry = resources.geometry(shape, () => {
    // Torus: ring of radius torusRadius, tube thickness tubeRadius
    if (isCluster) return new THREE.TorusGeometry(sphereSize * 1.25, sphereSize * 0.45, 12, 32)
    if (isExploit) return new THREE.OctahedronGeometry(sphereSize * 1.2)
    if (isChainNode) return new THREE.DodecahedronGeometry(sphereSize * 1.1)
    return new THREE.SphereGeometry(sphereSize, sphereSegments, sphereSegments)
  })

  const isSpecialNode = isExploit || isChainNode
  const mesh = new THREE.Mesh(geometry, isCluster
    ? mainMaterial(resources, 'cluster', nodeColor)
    : isSpecialNode
    ? mainMaterial(resources, 'special', effectiveColor)
    : mainMaterial(resources, 'node', nodeColor))
  mesh.name = 'mainMesh'
  group.add(mesh)
  parts.mainMesh = mesh

  // Cluster: big count sprite at the center of the torus (always faces camera)
  if (isCluster) {
    const count = graphNode.clusterChildren?.length ?? 0
    const countText = count >= 1000 ? `${Math.floor(count / 100) / 10}k` : `${count}`
    const countSprite = createLabelSprite(countText, sphereSize * 0.6, labelColor, 'bold')
    countSprite.name = 'countSprite'
    group.add(countSprite)
  }

  const wireframe = (color: string, opacity: number) => {
    const wireMesh = new THREE.Mesh(geometry, resources.material(`wireframe:${color}:${opacity}`, () =>
      new THREE.MeshBasicMaterial({ color, wireframe: true, transparent: true, opacity })))
    wireMesh.name = 'wireframe'
    wireMesh.raycast = skipRaycast
    group.add(wireMesh)
  }
  if (enableWireframe && isExploit) wireframe(effectiveColor, 0.6)
  if (enableWireframe && graphNode.type === 'ExternalDomain') wireframe(nodeColor, 0.5)

  // Edge outline for chain nodes
  if (enableWireframe && isChainNode) {
    const lineSegments = new THREE.LineSegments(
      resources.geometry(`edges:${shape}`, () => new THREE.EdgesGeometry(geometry, 15)),
      resources.material(`edgeOutline:${effectiveColor}`, () =>
        new THREE.LineBasicMaterial({ color: effectiveColor, transparent: true, opacity: 0.7 })),
    )
    lineSegments.name = 'edgeOutline'
    lineSegments.raycast = skipRaycast
    group.add(lineSegments)
  }

  if (enableLabels) {
    parts.labelSpec = {
      text: isCluster
        ? `${graphNode.clusterChildren?.length ?? 0} ${graphNode.clusterChildType ?? ''}`
        : graphNode.name,
      height: BASE_SIZES.label3D * (isCluster ? 1.3 : 1),
      y: sphereSize + BASE_SIZES.label3D,
    }
  }

  // Store node metadata for mutation lookups
  group.userData.nodeId = graphNode.id
  group.userData.nodeType = graphNode.type
  group.userData.chainId = graphNode.properties?.chain_id
  group.userData.isChainNode = isChainNode
  group.userData.isExploit = isExploit
  group.userData.isGoal = isGoal
  group.userData.nodeColor = nodeColor
  group.userData.effectiveColor = effectiveColor

  return parts
}

export function GraphCanvas3D({
  data,
  width,
  height,
  showLabels,
  selectedNode,
  onNodeClick,
  isDark = true,
  activeChainId,
  themeVersion = 0,
  externalGraphRef,
  active = true,
  layoutCacheKey,
}: GraphCanvas3DProps) {
  const nodeCache = useRef<Map<string, NodeParts>>(new Map())
  const [resources] = useState(createNodeResources)
  // Use ref for labelColor so nodeThreeObject callback doesn't change ref on theme toggle
  // (theme change is handled by the themeVersion effect which disposes + refresh()). A layout
  // effect runs before the library's debounced digest reads it.
  const labelColor = isDark ? BACKGROUND_COLORS.dark.label : BACKGROUND_COLORS.light.label
  const labelColorRef = useRef(labelColor)
  useLayoutEffect(() => { labelColorRef.current = labelColor }, [labelColor])
  const invalidateRef = useRef<() => void>(() => {})
  const updateLabels = useCallback((graph: GraphInstance) => {
    const cameraPos = graph.camera?.().position
    let budget = LABELS_PER_PASS
    let deferred = false
    nodeCache.current.forEach((parts) => {
      const inRange = !!(showLabels && cameraPos && cameraPos.distanceTo(parts.group.position) < LABEL_DISTANCE_THRESHOLD)
      if (inRange && !parts.label && parts.labelSpec) {
        if (budget === 0) {
          deferred = true
          return
        }
        budget--
        attachLabel(parts, labelColorRef.current)
      }
      if (parts.label) parts.label.visible = inRange
    })
    // Another frame draws the next batch, and calls back here.
    if (deferred) invalidateRef.current()
  }, [showLabels])
  // Must match what glowAnimation poses, or a ring stops mid-pulse: the glow ring
  // buildFullDetail adds for getGlowLevel, and the chain ring it shows on chain/exploit
  // nodes of the active chain.
  const hasAnimatedNodes = useMemo(() => data.nodes.some(node =>
    !!getGlowLevel(node) ||
    (!!activeChainId && node.properties?.chain_id === activeChainId && (isChainType(node) || isExploitType(node)))
  ), [data, activeChainId])
  const hasParticles = useMemo(() => data.links.some(link => getParticleCount(link, selectedNode?.id) > 0), [data, selectedNode?.id])
  const glowAnimation = useMemo<GlowAnimation>(() => ({
    frame: (time) => nodeCache.current.forEach(({ glowRing, chainRing }) => {
      if (glowRing) {
        const speed = glowRing.userData.glowLevel === 'critical' ? ANIMATION_CONFIG.criticalSpeed : ANIMATION_CONFIG.highSpeed
        pulseRing(glowRing, time * speed)
      }
      if (chainRing?.visible) pulseRing(chainRing, time * ANIMATION_CONFIG.highSpeed)
    }),
    rest: () => nodeCache.current.forEach(({ glowRing, chainRing }) => {
      poseRing(glowRing, 1, THREE_CONFIG.glowRingOpacity)
      poseRing(chainRing, 1, CHAIN_RING_OPACITY)
    }),
  }), [])
  const { graphRef, bindGraphRef, invalidate, onEngineStop, onEngineTick, keepAwake } = useGraphRendering(
    true, updateLabels, hasAnimatedNodes ? glowAnimation : null, active,
  )
  useLayoutEffect(() => { invalidateRef.current = invalidate }, [invalidate])

  // Sync internal ref to external ref (for parent component access)
  useEffect(() => {
    if (externalGraphRef) externalGraphRef.current = graphRef.current
  })
  const prevThemeVersion = useRef(themeVersion)

  // Always use full quality -- no LOD, no tier degradation
  const forceConfig = useMemo(() => getAdaptiveForceConfig(data.nodes.length), [data.nodes.length])
  const normalRun = useMemo(() => ({ ...forceConfig, alphaDecay: D3_ALPHA_DECAY }), [forceConfig])
  const layout = useLayoutPlan(data, 3, normalRun, layoutCacheKey)
  const settleLayout = layout.settle
  const handleEngineStop = useCallback(() => {
    onEngineStop()
    settleLayout()
  }, [onEngineStop, settleLayout])

  // Slow down zoom and rotation speed for smoother navigation
  useEffect(() => {
    const applyControls = () => {
      const controls = graphRef.current?.controls()
      if (controls) {
        controls.zoomSpeed = 0.25   // default is 1.2
        controls.rotateSpeed = 0.5  // default is 1.0
        return true
      }
      return false
    }
    if (!applyControls()) {
      // ForceGraph3D loads dynamically -- retry after it mounts
      const timer = setTimeout(applyControls, 500)
      return () => clearTimeout(timer)
    }
  }, [data, graphRef])

  // ── Dispose all cached nodes on unmount ──
  useEffect(() => {
    const cache = nodeCache.current
    return () => {
      cache.forEach(({ group }) => disposeGroup(group))
      cache.clear()
      resources.release()
    }
  }, [resources])

  // ── Theme change: clear cache + refresh to rebuild all nodes ──
  useEffect(() => {
    if (themeVersion === prevThemeVersion.current) return
    prevThemeVersion.current = themeVersion
    nodeCache.current.forEach(({ group }) => disposeGroup(group))
    nodeCache.current.clear()
    graphRef.current?.refresh()
  }, [themeVersion, graphRef])

  // ── Memoized nodeThreeObject -- always full quality, no LOD ──
  const fullTier = TIER_CONFIG['full']
  const nodeThreeObject = useCallback((node: object) => {
    const graphNode = node as GraphNode

    const parts = buildFullDetail(
      graphNode,
      resources,
      fullTier.sphereSegments,
      fullTier.ringSegments,
      fullTier.enableGlow,
      fullTier.enableWireframe,
      fullTier.enableLabels,
      labelColorRef.current,
    )

    nodeCache.current.set(graphNode.id, parts)
    return parts.group
  }, [fullTier, resources])


  // ── Selection + active chain: direct Three.js mutation (NO nodeThreeObject rebuild) ──
  const selectedNodeId = selectedNode?.id

  // A new linkWidth makes three-forcegraph clear and rebuild every link, so linkWidth keeps one
  // identity and reads the selection from a ref. linkColor changes with the selection: that
  // re-digests the links, and the digest swaps each cylinder whose width changed.
  const selectedNodeIdRef = useRef(selectedNodeId)
  useLayoutEffect(() => { selectedNodeIdRef.current = selectedNodeId }, [selectedNodeId])
  const linkWidth = useCallback((link: object) => getLinkWidth3D(link as GraphLink, selectedNodeIdRef.current), [])
  const linkColor = useCallback((link: object) => getLinkColor(link as GraphLink, selectedNodeId), [selectedNodeId])
  const particleCount = useCallback((link: object) => getParticleCount(link as GraphLink, selectedNodeId), [selectedNodeId])
  const particleWidth = useCallback((link: object) => getParticleWidth(link as GraphLink, selectedNodeId), [selectedNodeId])
  const particleColor = useCallback((link: object) => getParticleColor(link as GraphLink, activeChainId), [activeChainId])
  // Every arrow is its own cone geometry and material, re-aimed on each rendered frame even with
  // the layout stopped, so only the selected node's links carry one. With no selection the length
  // is a plain 0, and three-forcegraph skips the arrow pass altogether.
  const arrowLength = useCallback((link: object) =>
    selectedNodeId && isLinkConnectedToNode(link as GraphLink, selectedNodeId) ? LINK_SIZES.arrowLength3D : 0, [selectedNodeId])
  const handleNodeClick = useCallback((node: object) => onNodeClick(node as GraphNode), [onNodeClick])
  useEffect(() => {
    nodeCache.current.forEach(({ group, selectionRing, chainRing, mainMesh }, nodeId) => {
      const ud = group.userData
      const isSelected = nodeId === selectedNodeId

      selectionRing.visible = isSelected

      if (chainRing) {
        chainRing.visible = !!(activeChainId && ud.chainId === activeChainId)
      }

      if (ud.isChainNode || ud.isExploit) {
        const isInActiveChain = !!(activeChainId && ud.chainId === activeChainId)
        let newColor: string
        if (!isInActiveChain) {
          if (ud.isGoal) {
            newColor = isSelected ? GOAL_FINDING_COLORS.active : GOAL_FINDING_COLORS.inactive
          } else if (ud.isExploit) {
            newColor = isSelected ? CHAIN_SESSION_COLORS.inactiveSelected : CHAIN_SESSION_COLORS.inactiveFinding
          } else {
            newColor = isSelected ? CHAIN_SESSION_COLORS.inactiveSelected : CHAIN_SESSION_COLORS.inactive
          }
        } else {
          newColor = ud.nodeColor
        }
        // Swapped, not recoloured: the material is shared with every node of that colour.
        mainMesh.material = mainMaterial(resources, 'special', newColor)
      }
    })
  }, [selectedNodeId, activeChainId, resources])

  useEffect(() => {
    if (graphRef.current) updateLabels(graphRef.current)
    invalidate()
  }, [data, width, height, showLabels, selectedNodeId, activeChainId, themeVersion, isDark, updateLabels, invalidate, graphRef])

  useEffect(() => { invalidate(true) }, [data, invalidate])

  useEffect(() => {
    if (hasParticles) keepAwake(PARTICLE_BURST_MS)
  }, [selectedNodeId, hasParticles, keepAwake])

  // ── Reheat simulation + clean cache when data changes ──
  // Only for a full layout run: a hold or a merge must not be restarted at full heat.
  const layoutMode = layout.mode
  const prevNodeCount3DRef = useRef(0)
  const prevLinkCount3DRef = useRef(0)
  useEffect(() => {
    const prevNodeCount = prevNodeCount3DRef.current
    const prevLinkCount = prevLinkCount3DRef.current
    const newNodeCount = data.nodes.length
    const newLinkCount = data.links.length
    const structureChanged = newNodeCount !== prevNodeCount || newLinkCount !== prevLinkCount
    prevNodeCount3DRef.current = newNodeCount
    prevLinkCount3DRef.current = newLinkCount

    // Clean up removed nodes from cache
    const currentIds = new Set(data.nodes.map(n => n.id))
    nodeCache.current.forEach((_, id) => {
      if (!currentIds.has(id)) {
        nodeCache.current.delete(id)
      }
    })
    if (structureChanged && layoutMode === 'full') {
      const timer = setTimeout(() => {
        graphRef.current?.d3ReheatSimulation()
      }, ANIMATION_CONFIG.initDelay)
      return () => clearTimeout(timer)
    }
  }, [data, graphRef, layoutMode])

  return (
    <ForceGraph3D
      ref={bindGraphRef}
      graphData={data}
      onEngineStop={handleEngineStop}
      onEngineTick={onEngineTick}
      nodeLabel={nodeTooltip}
      nodeColor={nodeColorOf}
      nodeRelSize={BASE_SIZES.node3D}
      nodeOpacity={THREE_CONFIG.nodeOpacity}
      linkLabel={linkTooltip}
      linkColor={linkColor}
      linkWidth={linkWidth}
      linkDirectionalParticles={particleCount}
      linkDirectionalParticleWidth={particleWidth}
      linkDirectionalParticleColor={particleColor}
      linkDirectionalParticleSpeed={particleSpeedOf}
      linkDirectionalArrowLength={selectedNodeId ? arrowLength : 0}
      linkDirectionalArrowRelPos={1}
      backgroundColor={isDark ? BACKGROUND_COLORS.dark.graph : BACKGROUND_COLORS.light.graph}
      width={width}
      height={height}
      cooldownTime={layout.run.cooldownTime}
      cooldownTicks={layout.run.cooldownTicks}
      warmupTicks={layout.run.warmupTicks}
      d3AlphaDecay={layout.run.alphaDecay}
      onNodeClick={handleNodeClick}
      nodeThreeObject={nodeThreeObject}
    />
  )
}
