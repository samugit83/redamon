'use client'

import { memo, useState, useCallback, useEffect, useMemo, useRef } from 'react'
import { useTheme } from '@/hooks/useTheme'
import {
  ReactFlow,
  Controls,
  MiniMap,
  type Node,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import type { Project } from '@prisma/client'
import { applyEdgeSelection, useEnabledWorkflowGraph, workflowEnabledKey } from './useWorkflowGraph'
import { ToolNode } from './ToolNode'
import { DataNode } from './DataNode'
import { InputNode } from './InputNode'
import { CustomEdge } from './CustomEdge'
import { WorkflowNodeModal } from './WorkflowNodeModal'
import { NodeListOverlay } from './NodeListOverlay'
import { useDataNodeCounts } from './useToolNodeCounts'
import { PARTIAL_RECON_SUPPORTED_TOOLS } from '@/lib/recon-types'
import { resolveScopeGroups, type ScopeFields } from '@/lib/scopeGroups'
import { useAlertModal } from '@/components/ui'
import styles from './WorkflowView.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface WorkflowViewProps {
  formData: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
  projectId?: string
  mode: 'create' | 'edit'
  /** Resolves TRUE only when the save actually happened (see WorkflowNodeModal). */
  onSave?: () => Promise<boolean>
  onRunPartial?: (toolId: string) => void
  runningPartialToolIds?: Set<string>
  onAutoSaveField?: <K extends keyof FormData>(field: K, value: FormData[K]) => void
  /** Leave the workflow for the RoE tab, from the Target dialog of a new project. */
  onOpenRoe?: () => void
}

const nodeTypes = {
  toolNode: ToolNode,
  dataNode: DataNode,
  inputNode: InputNode,
}

const edgeTypes = {
  custom: CustomEdge,
}

// Module constants: a new object on each render makes React Flow push it into its store again.
const FIT_VIEW_OPTIONS = { padding: 0.15 }

/* React Flow base CSS is not loaded by Turbopack from node_modules.
   Inject the critical rules for edges SVG rendering. */
const CANVAS_CSS = `
        .react-flow {
          background: #0a0a0a !important;
        }
        [data-theme="light"] .react-flow {
          background: #ffffff !important;
        }
        .react-flow__edges svg {
          overflow: visible !important;
          position: absolute !important;
          pointer-events: none !important;
          width: 100% !important;
          height: 100% !important;
          top: 0 !important;
          left: 0 !important;
        }
        .react-flow__edges {
          position: absolute !important;
          width: 100% !important;
          height: 100% !important;
          top: 0 !important;
          left: 0 !important;
        }
        .react-flow__edge-path {
          fill: none;
        }
        .react-flow__nodes {
          z-index: 10 !important;
        }
        .react-flow__viewport {
          transform-origin: 0 0;
        }
        @keyframes dashFlow {
          to { stroke-dashoffset: -18; }
        }
        @keyframes dotFlow {
          to { stroke-dashoffset: -12; }
        }
        .workflow-edge-animated {
          animation: dashFlow 0.8s linear infinite;
        }
        .workflow-edge-animated-dot {
          animation: dotFlow 0.6s linear infinite;
        }
      `
const CANVAS_STYLE = { __html: CANVAS_CSS }

const SUBDOMAIN_DISCOVERY_LOCK_REASON =
  'Locked: Subdomain Prefixes are set in Target Configuration, so the pipeline runs in FILTERED mode and skips all discovery sources. Clear the prefixes to re-enable.'

/**
 * The workflow view: the diagram, and the dialog of the node being edited. A keystroke in that
 * dialog renders this pane and the dialog's section (PROJ-9); the diagram takes only what it
 * draws (each tool's state, the subdomain lock, the running partial recons) and stable callbacks,
 * so it does not render again until one of those changes.
 */
export function WorkflowView({ formData, updateField, projectId, mode, onSave, onRunPartial, runningPartialToolIds, onAutoSaveField, onOpenRoe }: WorkflowViewProps) {
  const [selectedToolId, setSelectedToolId] = useState<string | null>(mode === 'create' ? 'input' : null)
  const { confirm } = useAlertModal()

  // The toggle reads the form as it is when clicked, so it never changes identity. Declared before
  // any effect that could toggle: effects run in order.
  const latest = useRef({ formData, updateField, onAutoSaveField, confirm })
  useEffect(() => {
    latest.current = { formData, updateField, onAutoSaveField, confirm }
  })

  const handleToggle = useCallback(async (field: string, value: boolean) => {
    const { formData, confirm } = latest.current
    // Mirror the SubdomainDiscoverySection guard: turning OFF discovery with
    // no prefixes and root not included would leave the pipeline with zero
    // targets. Warn that Include Root Domain will be auto-enabled.
    if (field === 'subdomainDiscoveryEnabled' && value === false) {
      const subdomainList = (formData as { subdomainList?: string[] }).subdomainList ?? []
      const hasPrefixes = subdomainList.some((s) => s !== '.' && s.replace(/\.$/, '').length > 0)
      const includesRoot = subdomainList.includes('.')
      // A batch leaves subdomainList empty, so the single-domain warning below
      // would promise it an "Include Root Domain" lock that only ever applies to
      // targetMode === 'domain'. Its own consequence is different: the wildcard
      // groups lose the discovery they exist for.
      const batch = (formData as { domainBatchMode?: boolean }).domainBatchMode === true
      const scope = resolveScopeGroups(formData as ScopeFields)
      if (batch) {
        // Scope groups, not `*` lines: a covered wildcard collapses into its cover.
        const enumerated = scope.groups.filter((g) => g.mode === 'enumerate').map((g) => `*.${g.scanRoot}`)
        const wildcards = enumerated.length
        if (wildcards > 0) {
          const ok = await confirm(
            `You are turning off Subdomain Discovery while ${wildcards} scope ` +
            `group${wildcards === 1 ? ' is' : 's are'} set to be fully enumerated ` +
            `(${enumerated.join(', ')}). Those groups exist to be enumerated, so the scan ` +
            'will refuse to run them. Continue?',
            'Disable Subdomain Discovery?'
          )
          if (!ok) return
        }
      } else if (!hasPrefixes && !includesRoot) {
        const ok = await confirm(
          'You are turning off Subdomain Discovery while no Subdomain Prefixes are set. ' +
          'To keep the pipeline runnable, "Include Root Domain" will be automatically ' +
          `enabled and locked ON - ${scope.groups[0]?.scanRoot || 'the target'} itself becomes ` +
          'the only scan target. Continue?',
          'Disable Subdomain Discovery?'
        )
        if (!ok) return
      }
    }
    // After the confirmation: the form may have moved on while it was open.
    const { updateField, onAutoSaveField } = latest.current
    updateField(field as keyof FormData, value as FormData[keyof FormData])
    if (onAutoSaveField) {
      onAutoSaveField(field as keyof FormData, value as FormData[keyof FormData])
    }
  }, [])

  // SubdomainDiscovery is locked OFF when explicit Subdomain Prefixes are set -
  // the backend runs in FILTERED mode and skips every discovery source.
  const subdomainList = (formData as { subdomainList?: string[] }).subdomainList ?? []
  const subdomainDiscoveryLocked = subdomainList.some(
    (s) => s !== '.' && s.replace(/\.$/, '').length > 0
  )

  return (
    <div className={styles.canvas}>
      <WorkflowCanvas
        enabledKey={workflowEnabledKey(formData as unknown as Record<string, unknown>)}
        subdomainDiscoveryLocked={subdomainDiscoveryLocked}
        projectId={projectId}
        mode={mode}
        onToggle={handleToggle}
        onOpenSettings={setSelectedToolId}
        onRunPartial={onRunPartial}
        runningPartialToolIds={runningPartialToolIds}
      />

      <WorkflowNodeModal
        toolId={selectedToolId}
        onClose={() => setSelectedToolId(null)}
        onSave={onSave}
        data={formData}
        updateField={updateField}
        projectId={projectId}
        mode={mode}
        onOpenRoe={onOpenRoe}
      />
    </div>
  )
}

interface WorkflowCanvasProps {
  enabledKey: string
  subdomainDiscoveryLocked: boolean
  projectId?: string
  mode: 'create' | 'edit'
  onToggle: (field: string, value: boolean) => void
  onOpenSettings: (toolId: string) => void
  onRunPartial?: (toolId: string) => void
  runningPartialToolIds?: Set<string>
}

export const WorkflowCanvas = memo(function WorkflowCanvas({
  enabledKey, subdomainDiscoveryLocked, projectId, mode, onToggle, onOpenSettings, onRunPartial, runningPartialToolIds,
}: WorkflowCanvasProps) {
  const [highlightedNodeId, setHighlightedNodeId] = useState<string | null>(null)
  const [badgeNodeType, setBadgeNodeType] = useState<string | null>(null)
  const { resolvedTheme } = useTheme()
  const isLight = resolvedTheme === 'light'

  const { nodes: rawNodes, edges: graphEdges } = useEnabledWorkflowGraph(enabledKey)
  const { dataNodeCounts } = useDataNodeCounts(projectId)

  const handleNodeClick = useCallback((nodeId: string) => {
    setHighlightedNodeId(prev => prev === nodeId ? null : nodeId)
  }, [])

  const handleBadgeClick = useCallback((nodeType: string) => {
    setBadgeNodeType(nodeType)
  }, [])

  const handlePaneClick = useCallback(() => {
    setHighlightedNodeId(null)
  }, [])

  // Compute which nodes and edges are directly connected to the highlighted node
  const { connectedNodeIds, connectedEdgeIds } = useMemo(() => {
    if (!highlightedNodeId) return { connectedNodeIds: new Set<string>(), connectedEdgeIds: new Set<string>() }

    const edgeIds = new Set<string>()
    const nodeIds = new Set<string>([highlightedNodeId])

    for (const edge of graphEdges) {
      if (edge.source === highlightedNodeId || edge.target === highlightedNodeId) {
        edgeIds.add(edge.id)
        nodeIds.add(edge.source)
        nodeIds.add(edge.target)
      }
    }

    return { connectedNodeIds: nodeIds, connectedEdgeIds: edgeIds }
  }, [highlightedNodeId, graphEdges])

  const hasHighlight = highlightedNodeId !== null

  const nodes = useMemo(() => {
    return rawNodes.map(node => {
      const isHighlighted = connectedNodeIds.has(node.id)
      const dimmed = hasHighlight && !isHighlighted

      if (node.type === 'toolNode') {
        const toolId = (node.data as { toolId?: string }).toolId || ''
        const isSubdomainDiscoveryLocked = toolId === 'SubdomainDiscovery' && subdomainDiscoveryLocked
        return {
          ...node,
          data: {
            ...node.data,
            onToggle,
            onOpenSettings,
            onRunPartial: mode === 'edit' && projectId ? onRunPartial : undefined,
            partialReconSupported: PARTIAL_RECON_SUPPORTED_TOOLS.has(toolId),
            isRunningPartial: runningPartialToolIds?.has(toolId) ?? false,
            onNodeClick: handleNodeClick,
            highlighted: isHighlighted,
            dimmed,
            toggleLocked: isSubdomainDiscoveryLocked,
            toggleLockReason: isSubdomainDiscoveryLocked ? SUBDOMAIN_DISCOVERY_LOCK_REASON : undefined,
          },
        }
      }
      if (node.type === 'dataNode') {
        const dataNodeType = (node.data as { nodeType?: string }).nodeType || ''
        return {
          ...node,
          data: {
            ...node.data,
            onNodeClick: handleNodeClick,
            highlighted: isHighlighted,
            dimmed,
            nodeCount: dataNodeCounts.get(dataNodeType)?.count,
            onBadgeClick: projectId ? handleBadgeClick : undefined,
          },
        }
      }
      // inputNode
      return {
        ...node,
        data: {
          ...node.data,
          onNodeClick: handleNodeClick,
          onOpenSettings,
          highlighted: isHighlighted,
          dimmed,
        },
      }
    })
  }, [rawNodes, onToggle, onOpenSettings, onRunPartial, runningPartialToolIds, handleNodeClick, connectedNodeIds, hasHighlight, mode, projectId, dataNodeCounts, handleBadgeClick, subdomainDiscoveryLocked])

  const edges = useMemo(
    () => applyEdgeSelection(graphEdges, connectedEdgeIds, hasHighlight),
    [graphEdges, connectedEdgeIds, hasHighlight],
  )

  const nodeColor = useCallback((node: Node) => {
    if (node.type === 'inputNode') return isLight ? '#9ca3af' : '#6b7280'
    if (node.type === 'dataNode') {
      const d = node.data as { color?: string; status?: string }
      return d.status === 'starved' ? '#ef4444' : (d.color ?? '#22c55e')
    }
    const d = node.data as { enabled?: boolean; groupColor?: string }
    return d.enabled ? (d.groupColor ?? '#22c55e') : (isLight ? '#d1d5db' : '#374151')
  }, [isLight])

  return (
    <>
      <style dangerouslySetInnerHTML={CANVAS_STYLE} />
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView
        fitViewOptions={FIT_VIEW_OPTIONS}
        minZoom={0.3}
        maxZoom={2}
        nodesDraggable={false}
        nodesConnectable={false}
        colorMode={isLight ? 'light' : 'dark'}
        onPaneClick={handlePaneClick}
      >
        {/* Background removed: it rendered as an opaque layer covering edges */}
        <Controls
          showInteractive={false}
          className={styles.controls}
        />
        <MiniMap
          className={styles.minimap}
          nodeColor={nodeColor}
          maskColor={isLight ? 'rgba(0, 0, 0, 0.15)' : 'rgba(0, 0, 0, 0.7)'}
          pannable
          zoomable
        />
      </ReactFlow>

      {badgeNodeType && (
        <NodeListOverlay
          isOpen={true}
          onClose={() => setBadgeNodeType(null)}
          toolLabel={badgeNodeType}
          nodes={dataNodeCounts.get(badgeNodeType)?.nodes ?? []}
        />
      )}
    </>
  )
})
