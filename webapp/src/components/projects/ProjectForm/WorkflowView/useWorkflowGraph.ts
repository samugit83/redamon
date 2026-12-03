import { useMemo } from 'react'
import type { Node, Edge } from '@xyflow/react'
import {
  WORKFLOW_TOOLS,
  UNIVERSAL_DATA_NODES,
  TRANSITIONAL_DATA_NODES,
  ALL_WORKFLOW_DATA_NODES,
  DATA_NODE_CATEGORIES,
  getGroupColor,
  getToolProduces,
  getToolConsumes,
  getToolEnriches,
  getNodeColor,
} from './workflowDefinition'
import {
  computeLayout,
  TOOL_NODE_WIDTH,
  TOOL_NODE_HEIGHT,
  DATA_NODE_WIDTH,
  DATA_NODE_HEIGHT,
  INPUT_NODE_WIDTH,
  INPUT_NODE_HEIGHT,
} from './workflowLayout'

// Virtual Input node produces universal types
const INPUT_PRODUCES = ['Domain', 'Subdomain', 'IP']

type EdgeEntry = { source: string; target: string; edgeType: 'normal' | 'enrich' }

/**
 * What the diagram is, independent of which tools are on (PROJ-21): the pills that have a
 * connection, every position, the edge topology, each pill's tooltip lists and its true sources.
 * Built once, on first use, from the static definitions; a toggle only recomputes the statuses.
 */
interface WorkflowModel {
  connectedDataNodes: string[]
  positions: Map<string, { x: number; y: number }>
  edges: EdgeEntry[]
  toolIndex: Map<string, number>
  consumes: string[][]
  /** Per transitional pill: the tools that produce it without consuming it (they can bootstrap it). */
  trueSources: Map<string, number[]>
  labels: Map<string, { producers: string[]; consumers: string[]; enrichers: string[] }>
}

let model: WorkflowModel | null = null

function workflowModel(): WorkflowModel {
  if (model) return model
  const produces = WORKFLOW_TOOLS.map(t => getToolProduces(t.id))
  const consumes = WORKFLOW_TOOLS.map(t => getToolConsumes(t.id))
  const enriches = WORKFLOW_TOOLS.map(t => getToolEnriches(t.id))

  // ---- Which data nodes actually have connections ----
  const connected = new Set<string>(INPUT_PRODUCES)
  WORKFLOW_TOOLS.forEach((_, i) => {
    for (const list of [produces[i], consumes[i], enriches[i]]) {
      for (const nt of list) if (ALL_WORKFLOW_DATA_NODES.has(nt)) connected.add(nt)
    }
  })

  // ---- Positions ----
  const layoutNodes: { id: string; type: 'input' | 'tool' | 'data'; group: number; width: number; height: number }[] = [
    { id: 'input', type: 'input', group: 0, width: INPUT_NODE_WIDTH, height: INPUT_NODE_HEIGHT },
    ...WORKFLOW_TOOLS.map(tool => ({
      id: `tool-${tool.id}`, type: 'tool' as const, group: tool.group, width: TOOL_NODE_WIDTH, height: TOOL_NODE_HEIGHT,
    })),
    // The group of a data node is computed inside computeLayout from the definition.
    ...[...connected].map(nt => ({
      id: `data-${nt}`, type: 'data' as const, group: 0, width: DATA_NODE_WIDTH, height: DATA_NODE_HEIGHT,
    })),
  ]
  const positions = new Map(computeLayout(layoutNodes).map(p => [p.id, { x: p.x, y: p.y }]))

  // ---- Edges ----
  const entries: EdgeEntry[] = []
  for (const nt of INPUT_PRODUCES) entries.push({ source: 'input', target: `data-${nt}`, edgeType: 'normal' })
  for (const nt of UNIVERSAL_DATA_NODES) {
    if (!connected.has(nt)) continue
    WORKFLOW_TOOLS.forEach((tool, i) => {
      if (consumes[i].includes(nt)) entries.push({ source: `data-${nt}`, target: `tool-${tool.id}`, edgeType: 'normal' })
    })
  }
  WORKFLOW_TOOLS.forEach((tool, i) => {
    for (const nt of produces[i]) {
      if (connected.has(nt)) entries.push({ source: `tool-${tool.id}`, target: `data-${nt}`, edgeType: 'normal' })
    }
  })
  WORKFLOW_TOOLS.forEach((tool, i) => {
    for (const nt of enriches[i]) {
      if (connected.has(nt)) entries.push({ source: `tool-${tool.id}`, target: `data-${nt}`, edgeType: 'enrich' })
    }
  })
  for (const nt of TRANSITIONAL_DATA_NODES) {
    if (!connected.has(nt)) continue
    WORKFLOW_TOOLS.forEach((tool, i) => {
      if (consumes[i].includes(nt)) entries.push({ source: `data-${nt}`, target: `tool-${tool.id}`, edgeType: 'normal' })
    })
  }
  // Deduplicate: normal takes precedence over enrich for the same pair (it's a stronger relationship).
  const edgeMap = new Map<string, EdgeEntry>()
  for (const e of entries) {
    const key = `${e.source}|${e.target}`
    const existing = edgeMap.get(key)
    if (!existing || (existing.edgeType === 'enrich' && e.edgeType === 'normal')) edgeMap.set(key, e)
  }

  // ---- Per pill: true sources and tooltip lists ----
  const trueSources = new Map<string, number[]>()
  const labels = new Map<string, { producers: string[]; consumers: string[]; enrichers: string[] }>()
  for (const nt of ALL_WORKFLOW_DATA_NODES) {
    // A "true source" produces X without also consuming X. Tools that both consume and produce the
    // same type (Katana: BaseURL -> BaseURL) are recyclers, not original sources: they cannot
    // bootstrap from nothing.
    const sources: number[] = []
    WORKFLOW_TOOLS.forEach((_, i) => {
      if (produces[i].includes(nt) && !consumes[i].includes(nt)) sources.push(i)
    })
    trueSources.set(nt, sources)
  }
  for (const nt of connected) {
    labels.set(nt, {
      producers: UNIVERSAL_DATA_NODES.has(nt) ? ['Input'] : WORKFLOW_TOOLS.filter((_, i) => produces[i].includes(nt)).map(t => t.label),
      consumers: WORKFLOW_TOOLS.filter((_, i) => consumes[i].includes(nt)).map(t => t.label),
      enrichers: WORKFLOW_TOOLS.filter((_, i) => enriches[i].includes(nt)).map(t => t.label),
    })
  }

  model = {
    connectedDataNodes: [...connected],
    positions,
    edges: [...edgeMap.values()],
    toolIndex: new Map(WORKFLOW_TOOLS.map((t, i) => [t.id, i])),
    consumes,
    trueSources,
    labels,
  }
  return model
}

/**
 * Each tool's state, one character per tool in WORKFLOW_TOOLS order: '0' off, 'i' on but idle
 * (nothing to work on), '1' on. The whole diagram depends on the form only through this key.
 */
export function workflowEnabledKey(formData: Record<string, unknown>): string {
  return WORKFLOW_TOOLS.map(t =>
    !formData[t.enabledField] ? '0' : t.idleWhen?.(formData) ? 'i' : '1').join('')
}

export interface WorkflowGraph {
  nodes: Node[]
  edges: Edge[]
  dataNodeStatus: Map<string, 'active' | 'starved'>
}

/** The diagram for one enabled state: the static model, with each node's and edge's status. */
export function buildWorkflowGraph(enabledKey: string): WorkflowGraph {
  const m = workflowModel()
  const isOn = (i: number) => enabledKey[i] !== undefined && enabledKey[i] !== '0'
  const isSource = (i: number) => enabledKey[i] === '1'

  // ---- 1. Data node status (active vs starved) ----
  const dataNodeStatus = new Map<string, 'active' | 'starved'>()
  for (const nodeType of ALL_WORKFLOW_DATA_NODES) {
    // Universal nodes are always active (Input provides them).
    const active = UNIVERSAL_DATA_NODES.has(nodeType) || m.trueSources.get(nodeType)!.some(isSource)
    dataNodeStatus.set(nodeType, active ? 'active' : 'starved')
  }

  // ---- 2. Tool chain-broken status ----
  const toolBrokenInputs = new Map<string, string[]>()
  WORKFLOW_TOOLS.forEach((tool, i) => {
    const starved = m.consumes[i].filter(t => TRANSITIONAL_DATA_NODES.has(t) && dataNodeStatus.get(t) === 'starved')
    if (starved.length > 0) toolBrokenInputs.set(tool.id, starved)
  })

  // ---- 3. React Flow nodes ----
  const rfNodes: Node[] = [{
    id: 'input',
    type: 'inputNode',
    position: m.positions.get('input') ?? { x: 0, y: 0 },
    data: { label: 'Target Input' },
    draggable: false,
    selectable: false,
  }]

  WORKFLOW_TOOLS.forEach((tool, i) => {
    const enabled = isOn(i)
    const brokenInputs = toolBrokenInputs.get(tool.id) ?? []
    rfNodes.push({
      id: `tool-${tool.id}`,
      type: 'toolNode',
      position: m.positions.get(`tool-${tool.id}`) ?? { x: 0, y: 0 },
      data: {
        toolId: tool.id,
        label: tool.label,
        enabled,
        enabledField: tool.enabledField,
        group: tool.group,
        badge: tool.badge,
        isNew: tool.isNew,
        idle: enabledKey[i] === 'i',
        chainBroken: !enabled ? false : brokenInputs.length > 0,
        starvedInputs: brokenInputs,
        groupColor: getGroupColor(tool.group),
      },
      draggable: false,
      selectable: false,
    })
  })

  for (const nodeType of m.connectedDataNodes) {
    const { producers, consumers, enrichers } = m.labels.get(nodeType)!
    rfNodes.push({
      id: `data-${nodeType}`,
      type: 'dataNode',
      position: m.positions.get(`data-${nodeType}`) ?? { x: 0, y: 0 },
      data: {
        nodeType,
        isUniversal: UNIVERSAL_DATA_NODES.has(nodeType),
        status: dataNodeStatus.get(nodeType) ?? 'active',
        category: DATA_NODE_CATEGORIES[nodeType] ?? 'identity',
        color: getNodeColor(nodeType),
        producers,
        consumers,
        enrichers,
      },
      draggable: false,
      selectable: false,
    })
  }

  // ---- 4. React Flow edges ----
  // Normal edges are dashed (6 3). Enrich edges are dotted (2 4).
  // `flowing` marks an edge whose data really moves (its tool is enabled);
  // applyEdgeSelection animates it only while one of its ends is selected.
  const toolOn = (nodeId: string) => {
    const i = m.toolIndex.get(nodeId.replace('tool-', ''))
    return i !== undefined && isOn(i)
  }
  const rfEdges: Edge[] = m.edges.map((edge, i) => {
    const sourceIsData = edge.source.startsWith('data-')
    const targetIsData = edge.target.startsWith('data-')
    const isEnrich = edge.edgeType === 'enrich'

    let flowing = false
    let strokeColor = '#4b5563'
    let strokeOpacity = 0.6
    const strokeDasharray = isEnrich ? '2 4' : '6 3'
    const strokeWidth = isEnrich ? 1.2 : 1.5

    if (sourceIsData) {
      // data --> tool (input edge)
      const dataType = edge.source.replace('data-', '')
      if (dataNodeStatus.get(dataType) === 'starved') {
        strokeColor = '#ef4444'
        strokeOpacity = 0.4
      } else {
        strokeColor = getNodeColor(dataType)
        const toolEnabled = toolOn(edge.target)
        flowing = toolEnabled
        strokeOpacity = toolEnabled ? 0.5 : 0.15
      }
    } else if (targetIsData) {
      // tool/input --> data (output/enrich edge)
      const nodeColor = getNodeColor(edge.target.replace('data-', ''))
      if (edge.source === 'input') {
        strokeColor = nodeColor
        strokeOpacity = 0.4
        flowing = true
      } else {
        const enabled = toolOn(edge.source)
        strokeColor = enabled ? nodeColor : '#4b5563'
        strokeOpacity = isEnrich ? (enabled ? 0.45 : 0.12) : (enabled ? 0.5 : 0.15)
        flowing = enabled
      }
    }

    return {
      id: `e-${i}`,
      source: edge.source,
      target: edge.target,
      type: 'custom',
      // Edges are decoration. A selectable edge gets a pointer cursor and
      // React Flow's `nopan` class, so in this dense graph most of the canvas
      // could not be dragged; with both off the mouse falls through to the pane.
      selectable: false,
      focusable: false,
      animated: false,
      data: { flowing, isEnrich },
      style: {
        stroke: strokeColor,
        strokeWidth,
        strokeDasharray,
        opacity: strokeOpacity,
      },
    }
  })

  return { nodes: rfNodes, edges: rfEdges, dataNodeStatus }
}

/** The diagram for an enabled state, rebuilt only when a tool is switched or goes idle. */
export function useEnabledWorkflowGraph(enabledKey: string): WorkflowGraph {
  return useMemo(() => buildWorkflowGraph(enabledKey), [enabledKey])
}

export function useWorkflowGraph(formData: Record<string, unknown>): WorkflowGraph {
  return useEnabledWorkflowGraph(workflowEnabledKey(formData))
}

/**
 * Edges are static until a node is selected; then only that node's flowing
 * edges animate and every other edge fades. A canvas where every enabled edge
 * moves at once is noise, and each moving edge keeps a CSS animation running.
 */
export function applyEdgeSelection(
  edges: Edge[],
  connectedEdgeIds: ReadonlySet<string>,
  hasSelection: boolean,
): Edge[] {
  return edges.map(edge => {
    const isConnected = connectedEdgeIds.has(edge.id)
    const flowing = (edge.data as { flowing?: boolean } | undefined)?.flowing === true
    const data = { ...edge.data, shouldAnimate: isConnected && flowing }
    if (!hasSelection) return { ...edge, data }
    return {
      ...edge,
      data,
      style: {
        ...edge.style,
        opacity: isConnected ? 1 : 0.08,
        strokeWidth: isConnected ? 2.5 : (edge.style?.strokeWidth ?? 2),
      },
    }
  })
}
