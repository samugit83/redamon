'use client'

import { memo, useState, useRef, useCallback, useEffect, useMemo, useDeferredValue } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import { LiveGraphToolbar } from './components/LiveGraphToolbar/LiveGraphToolbar'
import {
  agentStopFailureLabel, agentStopSummary, isEmergencyStopScope, sandboxStopSummary, type EmergencyStopScope,
} from './components/GraphToolbar/emergencyStopScope'
import { FileSystemDrawer as FileSystemDrawerView } from './components/FileSystemDrawer'
import { GraphCanvasHost } from './components/GraphCanvasHost/GraphCanvasHost'
import { AUTO_2D_THRESHOLD } from './config/graph'
import { GraphEmptyState } from './components/GraphEmptyState'
import { NodeDrawer as NodeDrawerView } from './components/NodeDrawer'
import { AgentDrawer } from './components/AIAssistantDrawer'
import { useAgentGraphWrites } from './agent/agentTab'
import { prefetchAgentDrawer, usePrefetchAgentDrawerWhenIdle } from './components/AIAssistantDrawer/LazyAgentDrawer'
import type { PendingChatOpen, PendingNodeQuery } from './components/AIAssistantDrawer/types'
import { PageBottomBar as PageBottomBarView } from './components/PageBottomBar'
import { ReconConfirmModal as ReconConfirmModalView } from './components/ReconConfirmModal'
import { GvmConfirmModal as GvmConfirmModalView } from './components/GvmConfirmModal'
import {
  GithubHuntLogs, GvmLogs, PartialReconLogs, ReconLogs, SupplyChainLogs, TrufflehogLogs,
  type RegisterClear, type ScanLogKind,
} from './components/ScanLogDrawers/ScanLogDrawers'
import { isPluginView, parseTableViewMode, type ViewMode, type TableViewMode } from './components/ViewTabs'
import { LiveViewTabs } from './components/LiveViewTabs/LiveViewTabs'
import type { JsReconData } from './components/JsReconTable'
import { exportJsRecon, type JsReconExportFormat } from './jsReconExport'
import { agentStatusSummary, useConversationList, useRunningConversations } from '@/hooks/useConversations'
import { parseLogParam } from './components/LogsView/logsDisplay'
import { useAllNodesViewStore } from './allNodesView'
// Every view but the map is its own chunk, loaded when its tab first opens.
import {
  AiRiskTable, AiSurfaceTable, AllNodesTable, BlastRadiusTable, DnsDriftTable, DnsEmailTable, GraphViews,
  GraphqlLedgerTable, InjectionPointTable, JsDepSignalsTable, JsReconTable, KaliTerminal, KillChainTable, LiveSessionsView, LogsView,
  MutedNodesTable, NetInitAccessTable, NodeDetailsTable, NodeFiltersView, ParamMatrixTable, ReconDeltaTable,
  RoeViewer, RouteExposureTable, ScanScheduleTable, SecretsTable, SharedInfraTable, SupplyChainScaTable,
  TakeoverTable, ThreatIntelTable, TriageTable, WebCachePoisonTable, WebInitAccessTable,
  usePrefetchViewsWhenIdle,
} from './lazyViews'
import { GitHubStarBanner as GitHubStarBannerView } from './components/GitHubStarBanner'
import { ProjectWriters } from '@/components/projects/ProjectWriters'
import { CoreSlotScreen } from '@/components/coreSlots/CoreSlot'
import { slotEntry } from '@/lib/corePlugins/runtime'
import { useGraphData, useDimensions, useNodeSelection, useTableData, useGraphViews } from './hooks'
import { useScanVersions } from './hooks/useScanVersions'
import { useGraphRefresh } from './hooks/useGraphRefresh'
import { useGraphRenderGate } from './hooks/useGraphRenderGate'
import { useAfterGraph } from './hooks/useAfterGraph'
import { liveScan, statusOf, useLiveCompletion, type LiveScan } from './hooks/useLiveCompletion'
import { useDataFilterGraph, useFilterSelection } from './hooks/useDataFilter'
import { ActiveVersionOnlyNotice } from './components/VersionSwitch'
import { VersionManager as VersionManagerView } from './components/VersionManager'
import {
  findLinkedNode, parseBoardDeepLink, parseChatDeepLink, parseNodeDeepLink, type BoardDeepLink, type NodeDeepLink,
} from './deepLinks'
import { useOwnChatSessions } from '@/hooks/useOwnChatSessions'
import type { MutedNodesFocus } from './components/MutedNodes/mutedNodes'
import { MuteNodeProvider } from './components/MuteNode'
import { useNodeFilterStatus } from './hooks/useNodeFilterStatus'
import { useStableGraphData } from './hooks/useStableGraphData'
import { exportToCsv, exportToJson, exportToMarkdown } from './utils/exportCsv'
import { clusterGraphData } from './utils/clusterNodes'
import { isOverNodeCap } from './utils/nodeCap'
import { resolveEmptyGraphState } from './utils/emptyGraph'
import { useTheme, useSession, useReconStatus, useGvmStatus, useGithubHuntStatus, useTrufflehogRuns, useSupplyChainStatus, useMultiPartialReconStatus } from '@/hooks'
import { useErrorToast } from '@/hooks/useErrorToast'
import { useProjectRow } from '@/hooks/useProjectRow'
import { useScanStartFailure } from '@/hooks/useScanStartFailure'
import { usePermissionRefused } from '@/hooks/useCan'
import { useProjectAccess, useRefusal } from '@/hooks/useRefusal'
import { OwnerCatalogContext } from '@/hooks/useOwnerCatalog'
import { selectGithubTokenSet, useUserSettings } from '@/hooks/useUserSettings'
import { useProjectOwnerCatalog } from '@/hooks/useProjectOwnerCatalog'
import { useDrawerOffsets } from '@/hooks/useDrawerOffsets'
import { useGraphTypeFilterPrefs, useGraphViewPrefs } from '@/hooks/useUserPreferences'
import { useProject } from '@/providers/ProjectProvider'
import type { ScanMode } from '@/hooks/useReconStatus'
import { OtherScansModal as OtherScansModalView } from './components/OtherScansModal/OtherScansModal'
import { parseScanModal } from '@/lib/scanModalLink'
import { useAlertModal, useToast } from '@/components/ui'
import { readApiError, toApiError } from '@/lib/apiError'
import { useProjectFieldSave } from '@/hooks/useProjectFieldSave'
import {
  downloadScanFile, probeScanData, scanFailureToast,
} from '@/components/scans/scanErrors'
import { useGvmAvailability } from '@/hooks/useGvmAvailability'
import { useNavigationGuard } from '@/context/NavigationGuardContext'
import styles from './page.module.css'
import { deriveRoeEnabled } from '@/lib/engagement'
import { groupLabel } from '@/lib/scopeGroups'
import { staleViewNote } from './utils/staleViewNote'
import { readNodeDeleteNotice } from './utils/nodeDeleteNotice'

// A saved (past) version is read-only, and GVM/GitHub-Hunt/TruffleHog write to the
// LIVE/active graph. Starting one while viewing an old version would silently add
// findings to the active version, not the one on screen - so block it (matches
// node-delete). Module-scoped so it is not a hook dependency.
// The drawers and modals are memoized here, so a render of this page re-renders only those whose
// props changed. That holds because their props are stable: callbacks are useCallback, derived
// lists useMemo, and the owner catalog context value is memoized (PAGE-1).
const OtherScansModal = memo(OtherScansModalView)
const NodeDrawer = memo(NodeDrawerView)
const MemoAgentDrawer = memo(AgentDrawer)
const FileSystemDrawer = memo(FileSystemDrawerView)
const ReconConfirmModal = memo(ReconConfirmModalView)
const VersionManager = memo(VersionManagerView)
const GvmConfirmModal = memo(GvmConfirmModalView)
const GitHubStarBanner = memo(GitHubStarBannerView)
const PageBottomBar = memo(PageBottomBarView)

/** The RoE viewer's row before the project row is read: one object, so its memo holds. */
const NO_PROJECT_ROW = {}

const PAST_VERSION_SCAN_MSG =
  'You are viewing a saved version, which is read-only. Switch back to the active version to run this scan.'

export default function GraphPage() {
  const router = useRouter()
  const searchParams = useSearchParams()
  const { alertError, confirm: confirmModal } = useAlertModal()
  const toast = useToast()
  const { projectId, userId, currentProject, setCurrentProject, isLoading: projectLoading } = useProject()
  // The graph read starts from ?project= while the provider is still reading the project row: the
  // route authorizes itself, and the row is not needed to draw the map. Once the provider has a
  // project, that one wins.
  const graphProjectId = projectId ?? (projectLoading ? searchParams.get('project') : null)
  // Scan Queue (Phase 3): on a temporary start failure, offer Cancel / Add to queue.
  const { handleStartFailure } = useScanStartFailure(projectId)
  // What the start routes and the agent socket's ticket ask (route manifest). The buttons and the
  // drawer refuse on their own; the page keeps a deep link from opening a dialog whose start is refused.
  const reconRefused = usePermissionRefused('recon:scan', projectId)
  const gvmRefused = usePermissionRefused('scan:gvm', projectId)
  const agentRefused = usePermissionRefused('agent:chat', projectId)
  // A read share (step 4.11) mutes nothing and deletes no node: the mute buttons say whose read access
  // it is, and node delete is not offered, as on a saved version.
  const muteRefusal = useRefusal('triage:mute', projectId)
  const graphEditRefused = usePermissionRefused('graph:edit', projectId)

  // The tab bar shows the view picked (selectedView) at once; the body follows it in a deferred
  // render (activeView), which keeps the old view up while a lazy view's first render waits for
  // its chunk and then draws the new one in its place (lazyViews.tsx). The views have no Suspense
  // boundary of their own, so the body must render from activeView: an urgent render of a view
  // not yet loaded would suspend into the route's loading.tsx. tableViewMode trails its pick alike.
  const [selectedView, setActiveView] = useState<ViewMode>('graph')
  const activeView = useDeferredValue(selectedView)

  // The full row for the RoE viewer: the one ProjectProvider already holds for the header, so the
  // RoE tab reads nothing more unless that row is older than 60 s.
  const { data: fullProject } = useProjectRow(activeView === 'roe' ? projectId : null)
  // 2D/3D + labels are persisted per-user per-project. The hook returns the
  // saved value (or a sensible default) and the optimistic-updating setter.
  const {
    is3D,
    showLabels,
    renderEnabled: graphRenderEnabled,
    setIs3D,
    setShowLabels,
    setRenderEnabled: setGraphRenderEnabled,
    isLoading: graphPrefsLoading,
  } = useGraphViewPrefs(graphProjectId)
  const [isAIOpen, setIsAIOpen] = useState(false)
  // On a project the person does not own, scans and agent runs spend the OWNER's keys, models,
  // skills and MCP servers, so Other Scans and the AI drawer show the owner's, read once here by the
  // settings form's rule (step 5.7); null for the owner and with sharing off (DV-30). The owner's
  // models only while the drawer, where they are picked, is open.
  const ownerCatalog = useProjectOwnerCatalog(projectId, useProjectAccess(projectId), { models: isAIOpen })
  const readsOwnerCatalog = ownerCatalog !== null
  const [pendingNodeQuery, setPendingNodeQuery] = useState<PendingNodeQuery | null>(null)
  const [pendingChatOpen, setPendingChatOpen] = useState<PendingChatOpen | null>(null)
  const [isFileSystemOpen, setIsFileSystemOpen] = useState(false)
  const [isReconModalOpen, setIsReconModalOpen] = useState(false)
  const [activeLogsDrawer, setActiveLogsDrawer] = useState<'recon' | 'gvm' | 'githubHunt' | 'supplyChain' | `trufflehog:${string}` | `partialRecon:${string}` | null>(null)
  const [hasReconData, setHasReconData] = useState(false)
  const [hasGvmData, setHasGvmData] = useState(false)
  const [hasGithubHuntData, setHasGithubHuntData] = useState(false)
  const [hasTrufflehogData, setHasTrufflehogData] = useState(false)
  const [hasSupplyChainData, setHasSupplyChainData] = useState(false)
  // Set when a download route's HEAD check itself failed (5xx, no answer), so the
  // disabled button does not claim there is no data.
  const [dataProbeErrors, setDataProbeErrors] = useState<Record<string, string | null>>({})
  const setDataProbeError = useCallback((key: string, error: string | null) => {
    setDataProbeErrors(prev => (prev[key] ?? null) === error ? prev : { ...prev, [key]: error })
  }, [])
  const [isOtherScansModalOpen, setIsOtherScansModalOpen] = useState(false)
  const [graphStats, setGraphStats] = useState<{ totalNodes: number; nodesByType: Record<string, number> } | null>(null)
  const [gvmStats, setGvmStats] = useState<{ totalGvmNodes: number; nodesByType: Record<string, number> } | null>(null)
  const [isGvmModalOpen, setIsGvmModalOpen] = useState(false)
  // The confirm modal shows a start error only for a start made from this
  // opening of it, never one left over from an earlier attempt.
  const [gvmConfirmAttempted, setGvmConfirmAttempted] = useState(false)
  const contentRef = useRef<HTMLDivElement>(null)
  const bodyRef = useRef<HTMLDivElement>(null)

  const {
    selectedNode,
    drawerOpen,
    expandedChild,
    selectNode,
    clearSelection,
    expandChild,
    collapseChild,
  } = useNodeSelection()
  // Toggle the FS drawer. Opening must close the node drawer first - both
  // live on the left edge of the graph; otherwise the FS would slide over
  // the node panel and the user would see a confusing stack.
  const toggleFileSystemDrawer = useCallback(() => {
    setIsFileSystemOpen(prev => {
      if (!prev) clearSelection()
      return !prev
    })
  }, [clearSelection])
  const handleNodeClick = useCallback((node: Parameters<typeof selectNode>[0]) => {
    setIsFileSystemOpen(false)
    selectNode(node)
  }, [selectNode])
  const dimensions = useDimensions(contentRef)

  // Close all drawers when project changes
  useEffect(() => {
    setIsAIOpen(false)
    setPendingNodeQuery(null)
    setPendingChatOpen(null)
    setActiveLogsDrawer(null)
    clearSelection()
  }, [projectId, clearSelection])

  useDrawerOffsets(bodyRef)
  const afterGraph = useAfterGraph()
  // Check if GVM stack is installed
  const gvmAvailability = useGvmAvailability(afterGraph.ready)

  const { isDark } = useTheme()
  const { sessionId, resetSession, switchSession } = useSession()

  // Data filters (formerly graph views) -- used in tab selector, Graph Map, Data Table, AI drawer
  const { views: graphViews, deleteView, executeCypher, fetchViews, actionError: graphViewActionError } = useGraphViews(projectId)
  // A filter deleted from the toolbar fails here, where nothing else shows the hook's error.
  const graphViewFailure = useMemo(() => (graphViewActionError ? { message: graphViewActionError } : null), [graphViewActionError])
  useErrorToast(graphViewFailure, 'Filter not changed')
  // A saved view naming a Domain the org model renamed is flagged, never rewritten.
  const dataFilterViews = useMemo(
    () => graphViews.map(v => ({ ...v, staleNote: staleViewNote(v.cypherQuery, currentProject?.scopeGroups ?? []) })),
    [graphViews, currentProject?.scopeGroups],
  )
  const [selectedFilterId, setSelectedFilterId] = useFilterSelection(projectId)

  // Resolve the Cypher query for the selected filter (stable across graphViews refetches)
  const selectedFilterCypherQuery = useMemo(() => {
    if (!selectedFilterId) return null
    return graphViews.find(v => v.id === selectedFilterId)?.cypherQuery ?? null
  }, [selectedFilterId, graphViews])

  // Active filter Cypher for the agent
  const selectedFilterCypher = selectedFilterCypherQuery ?? undefined

  // Clear filter if the selected filter gets deleted
  const handleDeleteFilter = useCallback(async (id: string) => {
    const ok = await deleteView(id)
    if (ok && selectedFilterId === id) {
      setSelectedFilterId(null)
    }
  }, [deleteView, selectedFilterId, setSelectedFilterId])

  // Callback for when a new filter is created in the GraphViews tab
  const handleFilterCreated = useCallback(() => {
    fetchViews()
  }, [fetchViews])

  const handleFilterCreatedAndSelect = useCallback((filterId: string) => {
    fetchViews()
    setSelectedFilterId(filterId)
    setActiveView('graph')
  }, [fetchViews, setSelectedFilterId])

  // The toolbar's agent status: the running chats (`?running=1`, polled every 5 s while one runs and
  // 10 s otherwise) over the project's chat list, which every other reader shares (CONV-1) and which
  // is read every 30 s while the page is shown, so a chat started elsewhere joins the count. Both ask
  // agent:chat (route manifest): without it there is no chat to show and nothing is read.
  const conversationsProjectId = agentRefused || !userId ? null : projectId
  const { data: listedConversations } = useConversationList(conversationsProjectId, { poll: true })
  const { data: runningConversations } = useRunningConversations(conversationsProjectId)
  const agentSummary = useMemo(
    () => agentStatusSummary(listedConversations, runningConversations),
    [listedConversations, runningConversations],
  )
  // The drawer's code is fetched once the page is idle after the graph answered, or on a pointer or
  // focus on its button, whichever comes first: its first open no longer waits for the chunk.
  usePrefetchAgentDrawerWhenIdle(afterGraph.ready)
  usePrefetchViewsWhenIdle(afterGraph.ready)

  // Check if user has a GitHub access token configured in global settings (the owner's, on a
  // project the person does not own: answered by the owner catalog).
  const hasGithubToken = useUserSettings(userId, { enabled: !readsOwnerCatalog, select: selectGithubTokenSet }).data === true
  const githubTokenSet = ownerCatalog ? ownerCatalog.catalog?.keys.githubAccessToken === true : hasGithubToken

  // Recon status hook - must be before useGraphData to provide isReconRunning
  const {
    state: reconState,
    isLoading: isReconLoading,
    error: reconError,
    startRecon,
    stopRecon,
    pauseRecon,
    resumeRecon,
    getLastStartError,
    getLastResumeError,
  } = useReconStatus({
    projectId,
    enabled: !!projectId,
  })

  // Check if recon is running to enable auto-refresh of graph data
  const isReconRunning = reconState?.status === 'running' || reconState?.status === 'starting' || reconState?.status === 'pausing'

  // Check if any agent conversation is active (writes attack chain nodes to graph)
  const isAgentRunning = agentSummary.activeCount > 0

  // Graph data -- no timer polling. Refetches are event-driven:
  //  - full recon SSE log events (via useReconSSE onLog)
  //  - partial recon SSE log events (via useMultiPartialReconSSE onLog)
  //  - agent tool-completion websocket events (via AIAssistantDrawer onRefetchGraph)
  //  - pipeline completion (refetchAfterCompletion)
  // Scan Timeline: which version the screen RENDERS. null = the current (active)
  // version, i.e. the live graph - the default, per the default-is-latest rule.
  // A non-null id renders that version's stored snapshot, read-only.
  const [selectedVersionId, setSelectedVersionId] = useState<string | null>(null)
  const [isVersionManagerOpen, setIsVersionManagerOpen] = useState(false)
  const {
    versions: scanVersions,
    currentVersion: activeVersion,
    activating: isActivatingVersion,
    refresh: refreshScanVersions,
    error: scanVersionsError,
  } = useScanVersions(projectId)
  // A failed version list leaves the switch showing no versions, which reads as
  // a project that has none; say why, once per reason.
  // The toast context changes with every toast, so the ref, not the deps, is
  // what keeps this to one toast.
  const scanVersionsErrorText = scanVersionsError ? scanVersionsError.message : null
  const scanVersionsErrorShownRef = useRef<string | null>(null)
  useEffect(() => {
    if (scanVersionsErrorText && scanVersionsErrorShownRef.current !== scanVersionsErrorText) {
      toast.error(scanVersionsErrorText, 'Scan versions unavailable')
    }
    scanVersionsErrorShownRef.current = scanVersionsErrorText
  }, [scanVersionsErrorText, toast])
  // A selection is dropped when the project changes or that version disappears
  // (deleted, or it just became the active one after an activation).
  useEffect(() => { setSelectedVersionId(null) }, [projectId])
  useEffect(() => {
    if (!selectedVersionId) return
    const still = scanVersions.find(v => v.id === selectedVersionId)
    if (!still || still.isCurrent) setSelectedVersionId(null)
  }, [scanVersions, selectedVersionId])
  const viewedVersion = selectedVersionId
    ? scanVersions.find(v => v.id === selectedVersionId) ?? null
    : activeVersion
  /** True while the screen shows a saved snapshot instead of the live graph. */
  const isViewingPastVersion = !!selectedVersionId

  // Render switch: while it is off the graph map is not fetched, queried or
  // drawn. It only suppresses the fetch on the map itself - every other view
  // (Node Inspector, All Nodes, the analytics panels) reads the same payload,
  // and the whole point of the off state is that those stay usable. Prefs are
  // loaded async; until they answer, only a hint that the switch was on last
  // time lets the read start (useGraphRenderGate).
  const { renderOff: graphRenderOff, fetchEnabled: graphFetchEnabled } = useGraphRenderGate({
    projectId: graphProjectId, prefsLoading: graphPrefsLoading, renderEnabled: graphRenderEnabled, activeView,
  })

  // Provisional until the provider holds the project: a read refused before it reconciled act-as is asked again.
  const { data, isLoading, error, refetch: refetchGraph, refetchFresh } = useGraphData(graphProjectId, selectedVersionId, graphFetchEnabled, { provisional: !projectId })
  afterGraph.settle(!!data || !!error || (!graphPrefsLoading && !graphFetchEnabled) || (!projectLoading && !graphProjectId))

  // GraphCanvas asks for the force-graph chunk only once the data is in, and the canvas chunk
  // itself loads when the map is first drawn (GraphCanvasHost); asking for both now downloads them
  // alongside the graph read. A page opened on another view asks for neither.
  const prefetchCanvas = activeView === 'graph' && graphFetchEnabled
  useEffect(() => {
    if (!prefetchCanvas) return
    void import('./components/GraphCanvas/GraphCanvas').catch(() => {})
    void (is3D ? import('react-force-graph-3d') : import('react-force-graph-2d')).catch(() => {})
  }, [prefetchCanvas, is3D])

  // A scan's log lines (debounced), a mute, a rule apply, a deleted node or an agent's tool:
  // the map, every table and Insights read the same graph, so each refresh reaches all of them.
  const {
    invalidateGraphReads,
    refetchGraphAndTables,
    refreshDuringScan: triggerGraphRefetch,
    refreshAfterAgentWrite,
  } = useGraphRefresh(projectId, refetchGraph)
  // The agent's writes from a full-screen tab of this project: that tab, not this drawer, holds the
  // session's socket then.
  useAgentGraphWrites(projectId, refreshAfterAgentWrite)

  // Execute filter Cypher when selected filter changes or when graph data refreshes
  // (so the filtered view stays in sync with live recon/agent data)
  const filterRefreshKey = data?.nodes.length ?? 0
  const { filterGraphData, filterLoading } = useDataFilterGraph({
    projectId, selectedFilterCypherQuery, executeCypher, refreshKey: filterRefreshKey, toast,
  })

  // The log streams live in their drawers' leaves (ScanLogDrawers): a line re-renders its drawer,
  // not this page. A start here empties the previous run's lines through the leaf's clear.
  const logClearers = useRef<Partial<Record<ScanLogKind, () => void>>>({})
  const registerLogClear = useCallback<RegisterClear>((kind, clear) => {
    logClearers.current[kind] = clear
    return () => { if (logClearers.current[kind] === clear) delete logClearers.current[kind] }
  }, [])
  const clearScanLogs = useCallback((kind: ScanLogKind) => { logClearers.current[kind]?.() }, [])
  const closeLogsDrawer = useCallback(() => setActiveLogsDrawer(null), [])

  // Partial Recon multi-run status hook
  const {
    runs: allPartialReconRuns,
    activeRuns: activePartialRecons,
    isAnyRunning: isPartialReconRunning,
    error: partialReconError,
    stopPartialRecon,
  } = useMultiPartialReconStatus({
    projectId,
    enabled: !!projectId,
  })

  // Derive the active run_id for SSE from the drawer state
  const activePartialReconRunId = activeLogsDrawer?.startsWith('partialRecon:')
    ? activeLogsDrawer.slice('partialRecon:'.length)
    : null

  // GVM status hook
  const {
    state: gvmState,
    isLoading: isGvmLoading,
    statusError: gvmStatusError,
    startError: gvmStartError,
    startGvm,
    stopGvm,
    pauseGvm,
    resumeGvm,
    getLastStartError: getGvmStartError,
    getLastActionError: getGvmActionError,
  } = useGvmStatus({
    projectId,
    enabled: !!projectId,
  })

  const isGvmRunning = gvmState?.status === 'running' || gvmState?.status === 'starting' || gvmState?.status === 'pausing'

  // GitHub Hunt status hook
  const {
    state: githubHuntState,
    statusError: githubHuntStatusError,
    startGithubHunt,
    stopGithubHunt,
    pauseGithubHunt,
    resumeGithubHunt,
    getLastStartError: getGithubStartError,
    getLastActionError: getGithubActionError,
  } = useGithubHuntStatus({
    projectId,
    enabled: !!projectId,
  })

  const isGithubHuntRunning = githubHuntState?.status === 'running' || githubHuntState?.status === 'starting' || githubHuntState?.status === 'pausing'

  // TruffleHog: run-keyed (one run per SOURCE, several in parallel), so the page
  // tracks the whole run list plus the configured profiles rather than one state.
  const {
    runs: trufflehogRuns,
    profiles: trufflehogProfiles,
    bySource: trufflehogRunsBySource,
    isAnyRunning: isTrufflehogRunning,
    statusError: trufflehogStatusError,
    profilesError: trufflehogProfilesError,
    startTrufflehog,
    stopTrufflehog,
    getLastStartError: getTrufflehogStartError,
    getLastActionError: getTrufflehogActionError,
  } = useTrufflehogRuns({
    projectId,
    enabled: !!projectId,
  })

  // Which source's log drawer is open. `activeLogsDrawer` carries the source so
  // two live containers do not share one stream.
  const openTrufflehogLogsSource = activeLogsDrawer?.startsWith('trufflehog:')
    ? activeLogsDrawer.slice('trufflehog:'.length)
    : null
  const openTrufflehogRun = openTrufflehogLogsSource
    ? trufflehogRunsBySource[openTrufflehogLogsSource]
    : undefined

  // Supply-Chain scan (L1) status + logs
  const {
    state: supplyChainState,
    statusError: supplyChainStatusError,
    startSupplyChain,
    stopSupplyChain,
    pauseSupplyChain,
    resumeSupplyChain,
    getLastStartError: getSupplyStartError,
    getLastActionError: getSupplyActionError,
  } = useSupplyChainStatus({ projectId, enabled: !!projectId })
  const handleStartSupplyChain = useCallback(async () => {
    try {
      clearScanLogs('supplyChain')
      const result = await startSupplyChain()
      if (result) {
        // The logs drawer opens BEHIND Other Scans, so the modal has to get out
        // of the way or the scan looks like it did nothing.
        setIsOtherScansModalOpen(false)
        setActiveLogsDrawer('supplyChain')
        toast.info('Supply-Chain scan started')
      }
    } catch {
      // Temporary -> Cancel / Add to queue; permanent -> error (Scan Queue Phase 3).
      await handleStartFailure('supply_chain', getSupplyStartError?.())
    }
  }, [startSupplyChain, clearScanLogs, toast, getSupplyStartError, handleStartFailure])
  const handleToggleSupplyChainLogs = useCallback(() => {
    setActiveLogsDrawer(prev => prev === 'supplyChain' ? null : 'supplyChain')
  }, [])
  // Supply-chain input availability is no longer tracked here: the Other Scans
  // card configures the input itself (upload or repository) and therefore is
  // the only place that knows which source is selected and whether it is
  // populated. Duplicating that here could only disagree with it.

  // The tunnels, the Kali sandboxes and their sessions, and the unseen-row badges are read by the
  // toolbar and tab leaves that show them (LiveGraphToolbar, LiveViewTabs, LiveSessionsView): an
  // answer re-renders its leaf, not this page.

  // ── Table view state (lifted from DataTable) ──────────────────────────
  const tableRows = useTableData(data)
  const filterTableRows = useTableData(filterGraphData ?? undefined)
  // The All Nodes search, and what its table shows, are read by the tabs and the table themselves
  // (allNodesView.ts): typing re-renders them, not this page, which reads the store only to export.
  const allNodesView = useAllNodesViewStore()
  const [selectedTableMode, setTableViewMode] = useState<TableViewMode>('nodeDetails')
  const tableViewMode = useDeferredValue(selectedTableMode)
  // Sheet to pre-select inside a multi-sheet table when deep-linked (?sheet=...).
  // Cleared on any manual table switch so it never overrides a later manual open.
  const [deepLinkSheet, setDeepLinkSheet] = useState<string | null>(null)
  // Priority Board filters and an exact node from another page's link (Insights; deepLinks.ts).
  const [boardDeepLink, setBoardDeepLink] = useState<BoardDeepLink | null>(null)
  const [nodeDeepLink, setNodeDeepLink] = useState<NodeDeepLink | null>(null)
  // The saved log a `?view=logs&log=<group>/<stem>` link opens; a new object per followed link.
  const [logDeepLink, setLogDeepLink] = useState<{ id: string | null } | null>(null)
  // Mute Rules opens at a kind (and rule) when a Muted Nodes row links to it.
  const [nodeFilterFocus, setNodeFilterFocus] = useState<{ kind: string; ruleId?: string } | null>(null)
  const openNodeFilterRule = useCallback((kind: string, ruleId: string) => {
    setNodeFilterFocus({ kind, ruleId })
    setDeepLinkSheet(null)
    setTableViewMode('nodeFilters')
  }, [])
  // Multi mute's "Keep hiding new ones": Mute Rules at the seed's kind, from
  // any view the modal was opened on.
  const openMuteRulesKind = useCallback((kind: string) => {
    setNodeFilterFocus({ kind })
    setDeepLinkSheet(null)
    setActiveView('table')
    setTableViewMode('nodeFilters')
  }, [])
  // Muted Nodes opens on these filters when set (Multi mute's one batch).
  const [mutedFocus, setMutedFocus] = useState<MutedNodesFocus | null>(null)
  const { status: nodeFilterStatus, refresh: refreshNodeFilterStatus } = useNodeFilterStatus(projectId, refetchGraphAndTables)

  // A tab switch unmounts the view being left, so a dirty form in it (Mute
  // Rules) asks before its edits go, the way the header links do. Only a switch
  // that actually leaves asks: a tab click fires the table-mode and the view
  // change together, and the half that stays put must not prompt again.
  const navGuard = useNavigationGuard()
  const guardedSwitch = useCallback((leaving: boolean, apply: () => void) => {
    if (!leaving || !navGuard?.hasGuards()) { apply(); return }
    void navGuard.confirmAllGuards().then(ok => { if (ok) apply() })
  }, [navGuard])
  const changeView = useCallback((view: ViewMode) => {
    guardedSwitch(view !== selectedView, () => setActiveView(view))
  }, [guardedSwitch, selectedView])
  const changeTableViewMode = useCallback((mode: TableViewMode) => {
    guardedSwitch(selectedView === 'table' && mode !== selectedTableMode, () => {
      setDeepLinkSheet(null)
      setNodeFilterFocus(null)
      setMutedFocus(null)
      setTableViewMode(mode)
    })
  }, [guardedSwitch, selectedView, selectedTableMode])

  const [jsReconSearch, setJsReconSearch] = useState('')
  // Held with the project it came from: the toolbar exports it, and a switch made
  // while the JS Recon tab was closed must not export the previous project's rows.
  const [jsRecon, setJsRecon] = useState<{ projectId: string | null; data: JsReconData | null }>({ projectId: null, data: null })
  const jsReconData = jsRecon.projectId === projectId ? jsRecon.data : null
  const handleJsReconLoaded = useCallback((loaded: JsReconData | null) => setJsRecon({ projectId, data: loaded }), [projectId])
  const [activeNodeTypes, setActiveNodeTypes] = useState<Set<string>>(new Set())
  const [tableInitialized, setTableInitialized] = useState(false)

  // Persistent per-project filter for which node types are hidden in the graph
  // bottom-bar chips. Survives reloads and project switches.
  const {
    hiddenTypes: savedHiddenTypes,
    setHiddenTypes: setSavedHiddenTypes,
    isLoading: graphFilterPrefsLoading,
  } = useGraphTypeFilterPrefs(projectId)

  const nodeTypeCounts = useMemo(() => {
    const counts: Record<string, number> = {}
    tableRows.forEach(r => {
      counts[r.node.type] = (counts[r.node.type] || 0) + 1
    })
    return counts
  }, [tableRows])

  const filterNodeTypeCounts = useMemo(() => {
    const counts: Record<string, number> = {}
    filterTableRows.forEach(r => {
      counts[r.node.type] = (counts[r.node.type] || 0) + 1
    })
    return counts
  }, [filterTableRows])

  const effectiveNodeTypeCounts = selectedFilterId ? filterNodeTypeCounts : nodeTypeCounts
  const nodeTypes = useMemo(() => Object.keys(effectiveNodeTypeCounts).sort(), [effectiveNodeTypeCounts])

  // Types we've already observed at least once. Used to distinguish "user
  // deselected this type" (still in seen set, don't re-add) from "type just
  // appeared for the first time" (not in seen set, auto-enable).
  const seenNodeTypesRef = useRef<Set<string>>(new Set())

  // Reset active node types when filter selection changes (Surface filter switch).
  // Saved hidden-types are reapplied so the user's persistent selection survives
  // a Surface flip.
  useEffect(() => {
    if (graphFilterPrefsLoading) return
    const hidden = new Set(savedHiddenTypes)
    seenNodeTypesRef.current = new Set(nodeTypes)
    setActiveNodeTypes(new Set(nodeTypes.filter(t => !hidden.has(t))))
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedFilterId])

  // Re-init when projectId changes so the per-project saved selection takes
  // effect on switch. tableInitialized is reset in a separate effect below.
  useEffect(() => {
    setTableInitialized(false)
    seenNodeTypesRef.current = new Set()
  }, [projectId])

  useEffect(() => {
    // Defer first init until BOTH the graph data has types AND the user prefs
    // have loaded - otherwise we'd briefly show "all visible" and either flicker
    // or overwrite the saved selection.
    if (nodeTypes.length > 0 && !tableInitialized && !graphFilterPrefsLoading) {
      const hidden = new Set(savedHiddenTypes)
      seenNodeTypesRef.current = new Set(nodeTypes)
      setActiveNodeTypes(new Set(nodeTypes.filter(t => !hidden.has(t))))
      setTableInitialized(true)
      return
    }
    if (!tableInitialized) return
    // Auto-enable genuinely new node types (never observed before) so attack
    // chain nodes created mid-session show up. Deselected types stay hidden.
    const genuinelyNew = nodeTypes.filter((t: string) => !seenNodeTypesRef.current.has(t))
    if (genuinelyNew.length === 0) return
    genuinelyNew.forEach((t: string) => seenNodeTypesRef.current.add(t))
    setActiveNodeTypes((prev: Set<string>) => {
      const next = new Set(prev)
      genuinelyNew.forEach((t: string) => next.add(t))
      return next
    })
  }, [nodeTypes, tableInitialized, graphFilterPrefsLoading, savedHiddenTypes])

  const filteredByTypeOnly = useMemo(() => {
    if (activeNodeTypes.size === 0) return []
    return tableRows.filter(r => activeNodeTypes.has(r.node.type))
  }, [tableRows, activeNodeTypes])

  // ── Session (chain) visibility ──────────────────────────────────────
  const CHAIN_NODE_TYPES = useMemo(() => new Set([
    'AttackChain', 'ChainStep', 'ChainDecision', 'ChainFailure', 'ChainFinding',
  ]), [])

  const effectiveBarData = selectedFilterId ? filterGraphData : data

  const sessionChainIds = useMemo(() => {
    if (!effectiveBarData) return []
    const ids = new Set<string>()
    for (const node of effectiveBarData.nodes) {
      const chainId = node.properties?.chain_id as string | undefined
      if (chainId && CHAIN_NODE_TYPES.has(node.type)) {
        ids.add(chainId)
      }
    }
    return Array.from(ids).sort()
  }, [effectiveBarData, CHAIN_NODE_TYPES])

  const sessionTitles = useMemo(() => {
    if (!effectiveBarData) return {} as Record<string, string>
    const titles: Record<string, string> = {}
    for (const node of effectiveBarData.nodes) {
      if (node.type === 'AttackChain') {
        const chainId = node.properties?.chain_id as string | undefined
        const title = node.properties?.title as string | undefined
        if (chainId && title) {
          titles[chainId] = title
        }
      }
    }
    return titles
  }, [effectiveBarData])

  const [hiddenSessions, setHiddenSessions] = useState<Set<string>>(new Set())

  // Auto-show newly discovered sessions
  useEffect(() => {
    setHiddenSessions((prev: Set<string>) => {
      const updated = new Set<string>()
      for (const id of prev) {
        if (sessionChainIds.includes(id)) updated.add(id)
      }
      return updated.size !== prev.size ? updated : prev
    })
  }, [sessionChainIds])

  const handleToggleSession = useCallback((chainId: string) => {
    setHiddenSessions((prev: Set<string>) => {
      const next = new Set(prev)
      if (next.has(chainId)) next.delete(chainId)
      else next.add(chainId)
      return next
    })
  }, [])

  const handleShowAllSessions = useCallback(() => {
    setHiddenSessions(new Set())
  }, [])

  const handleHideAllSessions = useCallback(() => {
    setHiddenSessions(new Set(sessionChainIds))
  }, [sessionChainIds])

  // "Hide other chains" / "Show all" toggle for the AI drawer
  const isOtherChainsHidden = useMemo(() => {
    if (hiddenSessions.size === 0) return false
    const otherChains = sessionChainIds.filter((id: string) => id !== sessionId)
    if (otherChains.length === 0) return false
    return otherChains.every((id: string) => hiddenSessions.has(id))
  }, [hiddenSessions, sessionChainIds, sessionId])

  const handleToggleOtherChains = useCallback(() => {
    const otherChains = sessionChainIds.filter((id: string) => id !== sessionId)
    setHiddenSessions((prev: Set<string>) => {
      const allOthersHidden = otherChains.every((id: string) => prev.has(id))
      if (allOthersHidden) {
        return new Set()
      } else {
        return new Set(otherChains)
      }
    })
  }, [sessionChainIds, sessionId])
  // ── End session visibility ────────────────────────────────────────

  // Table rows filtered by type + hidden sessions
  const filteredByType = useMemo(() => {
    if (hiddenSessions.size === 0) return filteredByTypeOnly
    return filteredByTypeOnly.filter((r: { node: { type: string; properties: Record<string, unknown> } }) => {
      if (CHAIN_NODE_TYPES.has(r.node.type)) {
        const chainId = r.node.properties?.chain_id as string | undefined
        if (chainId && hiddenSessions.has(chainId)) return false
      }
      return true
    })
  }, [filteredByTypeOnly, hiddenSessions, CHAIN_NODE_TYPES])

  // Filtered graph data for GraphCanvas (filter nodes by type + hidden sessions, then prune links)
  const filteredGraphData = useMemo(() => {
    if (!data) return undefined
    const allTypesActive = activeNodeTypes.size === nodeTypes.length
    const noSessionsHidden = hiddenSessions.size === 0
    if (allTypesActive && noSessionsHidden) return data // nothing filtered
    const filteredNodes = data.nodes.filter(n => {
      if (!activeNodeTypes.has(n.type)) return false
      // Hide chain nodes belonging to hidden sessions
      if (hiddenSessions.size > 0 && CHAIN_NODE_TYPES.has(n.type)) {
        const chainId = n.properties?.chain_id as string | undefined
        if (chainId && hiddenSessions.has(chainId)) return false
      }
      return true
    })
    const visibleIds = new Set(filteredNodes.map(n => n.id))
    const filteredLinks = data.links.filter(l => {
      const srcId = typeof l.source === 'string' ? l.source : l.source.id
      const tgtId = typeof l.target === 'string' ? l.target : l.target.id
      return visibleIds.has(srcId) && visibleIds.has(tgtId)
    })
    return { ...data, nodes: filteredNodes, links: filteredLinks }
  }, [data, activeNodeTypes, nodeTypes.length, hiddenSessions, CHAIN_NODE_TYPES])

  // Hard render cap: measured on the node set clustering would actually process
  // (active saved-filter view, or the type/session-filtered set) - not the raw
  // unfiltered graph - so a large project narrowed by a filter still renders.
  const renderSource = filterGraphData ?? filteredGraphData
  const overNodeCap = isOverNodeCap(renderSource?.nodes.length ?? 0)

  // Clustered graph data for GraphCanvas (collapses >30 same-type leaf neighbors sharing a parent).
  // Applied AFTER filtering so hiding a child type also dissolves its clusters.
  // Skipped entirely when over the hard cap - clustering is the expensive step that would freeze the tab.
  const clusteredGraphData = useMemo(() => {
    if (overNodeCap) return undefined
    const src = filterGraphData ?? filteredGraphData
    if (!src) return undefined
    return clusterGraphData(src)
  }, [overNodeCap, filterGraphData, filteredGraphData])

  // Stable graph data for GraphCanvas: preserves node object identity across
  // refetches and pre-resolves link source/target string ids to node refs.
  // Without this, incremental updates (new nodes from recon/partial recon) flash
  // edges drawn to undefined coordinates ("edges to the void") until d3-force
  // finishes resolving ids on its next tick.
  const stableGraphData = useStableGraphData(clusteredGraphData)

  // Clusters count as single nodes for the 3D threshold - use clustered count.
  const displayedNodeCount = stableGraphData?.nodes.length ?? 0
  const effectiveIs3D = is3D && displayedNodeCount <= AUTO_2D_THRESHOLD

  // Effective table rows: use filter data when a data filter is active
  const effectiveTableRows = selectedFilterId ? filterTableRows : filteredByType

  const handleToggleNodeType = useCallback((type: string) => {
    setActiveNodeTypes(prev => {
      const next = new Set(prev)
      if (next.has(type)) next.delete(type)
      else next.add(type)
      // Persist as HIDDEN list (inverse of visible) so newly discovered types
      // default to visible without any DB write.
      setSavedHiddenTypes(nodeTypes.filter(t => !next.has(t)))
      return next
    })
  }, [nodeTypes, setSavedHiddenTypes])

  const handleSelectAllTypes = useCallback(() => {
    setActiveNodeTypes(new Set(nodeTypes))
    setSavedHiddenTypes([])
  }, [nodeTypes, setSavedHiddenTypes])

  const handleClearAllTypes = useCallback(() => {
    setActiveNodeTypes(new Set())
    setSavedHiddenTypes(nodeTypes.slice())
  }, [nodeTypes, setSavedHiddenTypes])

  // Tracks which All-Nodes / JS Recon export format is currently being
  // generated, so the corresponding button can show a spinner instead of
  // the download icon.
  const [allNodesExporting, setAllNodesExporting] = useState<'csv' | 'json' | 'md' | null>(null)
  const [jsReconExporting, setJsReconExporting] = useState<'csv' | 'json' | 'md' | null>(null)

  const handleExportCsv = useCallback(async () => {
    if (allNodesExporting) return
    setAllNodesExporting('csv')
    try {
      await exportToCsv(allNodesView.exportRows(effectiveTableRows))
      toast.success('CSV exported')
    } catch (err) {
      console.error('Failed to export CSV:', err)
      toast.error('Failed to export CSV')
    } finally {
      setAllNodesExporting(null)
    }
  }, [allNodesView, effectiveTableRows, toast, allNodesExporting])

  const handleExportJson = useCallback(async () => {
    if (allNodesExporting) return
    setAllNodesExporting('json')
    try {
      await exportToJson(allNodesView.exportRows(effectiveTableRows))
      toast.success('JSON exported')
    } catch (err) {
      console.error('Failed to export JSON:', err)
      toast.error('Failed to export JSON')
    } finally {
      setAllNodesExporting(null)
    }
  }, [allNodesView, effectiveTableRows, toast, allNodesExporting])

  const handleExportMarkdown = useCallback(async () => {
    if (allNodesExporting) return
    setAllNodesExporting('md')
    try {
      await exportToMarkdown(allNodesView.exportRows(effectiveTableRows))
      toast.success('Markdown exported')
    } catch (err) {
      console.error('Failed to export Markdown:', err)
      toast.error('Failed to export Markdown')
    } finally {
      setAllNodesExporting(null)
    }
  }, [allNodesView, effectiveTableRows, toast, allNodesExporting])

  // ── End table view state ──────────────────────────────────────────────

  // Check if recon data exists
  const checkReconData = useCallback(async () => {
    if (!projectId) return
    const probe = await probeScanData(`/api/recon/${projectId}/download`)
    setHasReconData(probe.has)
    setDataProbeError('recon', probe.error)
  }, [projectId, setDataProbeError])

  // Calculate graph stats when data changes
  useEffect(() => {
    if (data?.nodes) {
      const nodesByType: Record<string, number> = {}
      data.nodes.forEach(node => {
        const type = node.type || 'Unknown'
        nodesByType[type] = (nodesByType[type] || 0) + 1
      })
      setGraphStats({
        totalNodes: data.nodes.length,
        nodesByType,
      })
    } else {
      setGraphStats(null)
    }
  }, [data])

  // Calculate GVM-specific stats from graph data
  useEffect(() => {
    if (data?.nodes) {
      const gvmTypes: Record<string, number> = {}
      let total = 0
      data.nodes.forEach(node => {
        const isGvmVuln = node.type === 'Vulnerability' && node.properties?.source === 'gvm'
        const isGvmTech = node.type === 'Technology' && (node.properties?.detected_by as string[] | undefined)?.includes('gvm')
        if (isGvmVuln || isGvmTech) {
          const type = node.type || 'Unknown'
          gvmTypes[type] = (gvmTypes[type] || 0) + 1
          total++
        }
      })
      setGvmStats(total > 0 ? { totalGvmNodes: total, nodesByType: gvmTypes } : null)
    } else {
      setGvmStats(null)
    }
  }, [data])

  // Check if GVM data exists
  const checkGvmData = useCallback(async () => {
    if (!projectId) return
    const probe = await probeScanData(`/api/gvm/${projectId}/download`)
    setHasGvmData(probe.has)
    setDataProbeError('gvm', probe.error)
  }, [projectId, setDataProbeError])

  // Check if GitHub Hunt data exists
  const checkGithubHuntData = useCallback(async () => {
    if (!projectId) return
    const probe = await probeScanData(`/api/github-hunt/${projectId}/download`)
    setHasGithubHuntData(probe.has)
    setDataProbeError('githubHunt', probe.error)
  }, [projectId, setDataProbeError])

  // Check if TruffleHog data exists
  const checkTrufflehogData = useCallback(async () => {
    if (!projectId) return
    const probe = await probeScanData(`/api/trufflehog/${projectId}/download`)
    setHasTrufflehogData(probe.has)
    setDataProbeError('trufflehog', probe.error)
  }, [projectId, setDataProbeError])

  // Check if Supply-Chain (L1) data exists
  const checkSupplyChainData = useCallback(async () => {
    if (!projectId) return
    const probe = await probeScanData(`/api/supply-chain/${projectId}/download`)
    setHasSupplyChainData(probe.has)
    setDataProbeError('supplyChain', probe.error)
  }, [projectId, setDataProbeError])

  // Check for recon/GVM/GitHub Hunt/TruffleHog/Supply-Chain data on mount and when project changes
  useEffect(() => {
    if (!afterGraph.ready) return
    checkReconData()
    checkGvmData()
    checkGithubHuntData()
    checkTrufflehogData()
    checkSupplyChainData()
  }, [afterGraph.ready, checkReconData, checkGvmData, checkGithubHuntData, checkTrufflehogData, checkSupplyChainData])

  // Bypass all caches and refetch, with a delayed second fetch
  // to catch background graph-DB writes that may still be flushing.
  const refetchAfterCompletion = useCallback(() => {
    refetchFresh()
    invalidateGraphReads()
    const t = setTimeout(() => {
      refetchFresh()
      invalidateGraphReads()
    }, 3000)
    return () => clearTimeout(t)
  }, [refetchFresh, invalidateGraphReads])

  // A scan that ends in error used to change only a badge (and the drawer line,
  // if it happened to be open): say so, with the reason the orchestrator kept.
  // Seen per project: a run seen live in one project must not make another
  // project's old failure read as one that just happened.
  const seenScanStatusRef = useRef<{ projectId: string | null; statuses: Record<string, string | undefined> }>({ projectId, statuses: {} })
  const trufflehogFailureKey = trufflehogRuns.map(r => `${r.source}:${r.status}`).join(',')
  useEffect(() => {
    if (seenScanStatusRef.current.projectId !== projectId) seenScanStatusRef.current = { projectId, statuses: {} }
    const seen = seenScanStatusRef.current.statuses
    const check = (key: string, label: string, status?: string | null, error?: string | null) => {
      const message = scanFailureToast(label, seen[key], status, error)
      if (message) toast.error(message)
      seen[key] = status ?? undefined
    }
    check('gvm', 'GVM scan', statusOf(gvmState, projectId), gvmState?.error)
    check('githubHunt', 'GitHub Secret Hunt', statusOf(githubHuntState, projectId), githubHuntState?.error)
    check('supplyChain', 'Supply-Chain scan', statusOf(supplyChainState, projectId), supplyChainState?.error)
    for (const run of trufflehogRuns) {
      if (run.source) check(`trufflehog:${run.source}`, `Secret Multiscanner ${run.source} scan`, statusOf(run, projectId), run.error)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId, gvmState?.status, githubHuntState?.status, supplyChainState?.status, trufflehogFailureKey, toast])

  // Refresh the graph, and the ended scan's download probe, when a scan ends
  // after the page read the statuses (seen running here, or a run started
  // elsewhere). Each TruffleHog source and partial recon run counts on its
  // own, so a second one finishing still refreshes.
  const scanStatuses: Record<string, LiveScan | undefined> = {
    recon: liveScan(reconState, projectId),
    gvm: liveScan(gvmState, projectId),
    githubHunt: liveScan(githubHuntState, projectId),
    supplyChain: liveScan(supplyChainState, projectId),
  }
  for (const run of trufflehogRuns) {
    if (run.source) scanStatuses[`trufflehog:${run.source}`] = liveScan(run, projectId)
  }
  for (const run of allPartialReconRuns) scanStatuses[`partialRecon:${run.run_id}`] = liveScan(run, projectId)
  useLiveCompletion(projectId, scanStatuses, ended => {
    // A recon run may have saved a version; the list is one small read, so any end asks it.
    refreshScanVersions()
    const kinds = new Set(ended.map(key => key.split(':')[0]))
    if (kinds.has('recon')) void checkReconData()
    if (kinds.has('gvm')) void checkGvmData()
    if (kinds.has('githubHunt')) void checkGithubHuntData()
    if (kinds.has('trufflehog')) void checkTrufflehogData()
    if (kinds.has('supplyChain')) void checkSupplyChainData()
    return refetchAfterCompletion()
  })

  const handleToggleAI = useCallback(async () => {
    // Section 4.2: the agent ALWAYS runs against the current (active) version -
    // it only ever queries the live graph. Say so before opening the drawer over
    // a past-version view, so the user is never confused about what it sees.
    if (!isAIOpen && isViewingPastVersion) {
      const proceed = await confirmModal(
        `The graph is showing an older version (${viewedVersion?.label ?? 'a saved snapshot'}). ` +
        `The agent will run against the active version${activeVersion ? ` (${activeVersion.label})` : ''}. ` +
        'To have the agent work on this older version, activate it first.',
        'Agent runs on the active version'
      )
      if (!proceed) return
    }
    setIsAIOpen((prev) => !prev)
  }, [isAIOpen, isViewingPastVersion, viewedVersion, activeVersion, confirmModal])

  const handleCloseAI = useCallback(() => {
    setIsAIOpen(false)
  }, [])

  // "Ask agent" from a node: close the node drawer, spin up a FRESH session
  // (forces the agent socket to reconnect on the new id), open the AI drawer,
  // and hand it the seed message. The drawer sends it once that socket is up.
  const handleStartAgentSession = useCallback((request: string, context: string, nodeLabel: string) => {
    clearSelection()
    // The drawer shows the refusal; a fresh session and a seeded message would wait there for nothing.
    if (agentRefused) {
      setIsAIOpen(true)
      return
    }
    resetSession()
    setIsAIOpen(true)
    setPendingNodeQuery({ token: Date.now(), nodeLabel, context, request })
  }, [clearSelection, resetSession, agentRefused])

  const handlePendingNodeQueryConsumed = useCallback(() => setPendingNodeQuery(null), [])

  // "Open chat" on an agent finding, or a ?chat= link: the drawer opens that chat
  // from the viewer's own list. Refused agent:chat: the drawer shows the refusal.
  const handleOpenChat = useCallback((sessionId: string) => {
    if (!agentRefused) setPendingChatOpen({ token: Date.now(), sessionId })
    setIsAIOpen(true)
  }, [agentRefused])
  const handlePendingChatOpenConsumed = useCallback(() => setPendingChatOpen(null), [])
  // Re-read on every open and close of the drawer: a chat started there is a new session of the viewer's.
  const isOwnChat = useOwnChatSessions(agentRefused ? null : projectId, isAIOpen)
  const openChat = useMemo(() => ({ isOwn: isOwnChat, onOpen: handleOpenChat }), [isOwnChat, handleOpenChat])
  // Read by the deep-link effect, which must not re-run (and re-open the chat) when it changes.
  const handleOpenChatRef = useRef(handleOpenChat)
  useEffect(() => { handleOpenChatRef.current = handleOpenChat }, [handleOpenChat])

  const saveProjectField = useProjectFieldSave(projectId, currentProject, setCurrentProject)

  const handleToggleStealth = useCallback(
    (newValue: boolean) => saveProjectField('stealthMode', newValue, 'Could not change Stealth Mode'),
    [saveProjectField])

  const handleStartRecon = useCallback(() => {
    setIsReconModalOpen(true)
  }, [])

  // Auto-open recon modal when navigating from project settings with autostart param
  useEffect(() => {
    // A deep link that names a project must not be applied against whichever
    // project the provider still holds: it resolves ?project= with an async
    // fetch, so the first commit here can be the PREVIOUS one. Acting then also
    // rewrites the URL to that other project - a scan modal on the wrong target.
    // Wait for the provider to catch up; this effect re-runs when it does.
    const urlProjectId = searchParams.get('project')
    if (urlProjectId && urlProjectId !== projectId) return

    if (searchParams.get('autostart') === 'true' && projectId) {
      setIsReconModalOpen(true)
      window.history.replaceState(null, '', `/graph?project=${projectId}`)
    }
    const openLogs = searchParams.get('openlogs')
    if (openLogs && projectId) {
      setActiveLogsDrawer(openLogs as 'recon' | 'gvm' | 'githubHunt' | `trufflehog:${string}` | `partialRecon:${string}`)
      window.history.replaceState(null, '', `/graph?project=${projectId}`)
    }
    // Deep-link into a specific Red Zone table (e.g. ?table=aiRisk from the AI
    // Attack Surface page's "Show findings" button).
    // Validated, not cast: an unknown ?table= value used to fall through to All
    // Nodes while looking like the link worked. Legacy names are aliased.
    const tableParam = parseTableViewMode(searchParams.get('table'))
    if (tableParam && projectId) {
      setActiveView('table')
      setTableViewMode(tableParam)
      setDeepLinkSheet(searchParams.get('sheet'))   // optional sub-sheet to open
      setBoardDeepLink(tableParam === 'triage' ? parseBoardDeepLink(searchParams) : null)
      router.replace(`/graph?project=${projectId}`)
    }
    // An exact node (?node=<display id>, falling back to ?find=<stored id>): the Node Inspector opens on it.
    const nodeLink = parseNodeDeepLink(searchParams)
    if (nodeLink && projectId && !tableParam) {
      setActiveView('graph')
      setNodeDeepLink(nodeLink)
      router.replace(`/graph?project=${projectId}`)
    }
    // "Start to Scan" in a project-settings section header: the settings page
    // saved and sent the operator here with the scan's own modal to open.
    const scanParam = parseScanModal(searchParams.get('scan'))
    if (scanParam && projectId) {
      if (scanParam === 'gvm') { setGvmConfirmAttempted(false); setIsGvmModalOpen(true) }
      else setIsOtherScansModalOpen(true)
      router.replace(`/graph?project=${projectId}`)
    }
    // An agent finding's "Open chat" from Insights: the drawer opens it if it is the viewer's own.
    const chatLink = parseChatDeepLink(searchParams)
    if (chatLink && projectId) {
      handleOpenChatRef.current(chatLink)
      router.replace(`/graph?project=${projectId}`)
    }
    // AI Navigator's "Open the AI Agent": the drawer shows its own refusal when the agent is refused.
    if (searchParams.get('agent') === 'open' && projectId) {
      setIsAIOpen(true)
      router.replace(`/graph?project=${projectId}`)
    }
    // The Logs tab, at the entry `log=` names; a malformed or unknown id just opens the tab, and
    // the logs routes decide whether the person may read any of it.
    if (searchParams.get('view') === 'logs' && projectId) {
      setActiveView('logs')
      setLogDeepLink({ id: parseLogParam(searchParams.get('log')) })
      router.replace(`/graph?project=${projectId}`)
    }
  }, [searchParams, projectId, router])

  // The node link opens once the graph it names has loaded. The display id changes when an import or
  // a version activation recreates the node, so a miss falls back to the finding's stored id.
  useEffect(() => {
    if (!nodeDeepLink) return
    if (graphRenderOff) {
      toast.info('The Graph Map is not rendering this project, so the linked node could not be opened.')
      setNodeDeepLink(null)
      return
    }
    if (!data || isLoading) return
    const node = findLinkedNode(data.nodes, nodeDeepLink)
    if (node) handleNodeClick(node)
    else toast.info('The linked node is no longer in this graph: it may have been muted, removed or recreated.')
    setNodeDeepLink(null)
  }, [nodeDeepLink, data, isLoading, graphRenderOff, handleNodeClick, toast])

  const handleConfirmRecon = useCallback(async (mode: ScanMode = 'new') => {
    clearScanLogs('recon')
    const result = await startRecon(mode)
    if (result) {
      refreshScanVersions()
      setIsReconModalOpen(false)
      setActiveLogsDrawer('recon')
      toast.info(mode === 'new'
        ? 'Previous graph saved as a version - recon scan started'
        : 'Recon scan started (previous graph discarded)')
      return
    }
    // Failed to start. On a temporary failure (RAM/hard limit, activation, 409)
    // the shared handler offers Cancel / Add to queue; permanent failures fall
    // back to a single-button error (Scan Queue Phase 3).
    const startErr = getLastStartError?.()
    if (startErr) {
      setIsReconModalOpen(false)
      await handleStartFailure('full_recon', startErr, { mode })
    }
  }, [startRecon, clearScanLogs, toast, getLastStartError, handleStartFailure, refreshScanVersions])

  const handleDownloadJSON = useCallback(async () => {
    if (!projectId) return
    const error = await downloadScanFile(`/api/recon/${projectId}/download`, `recon_${projectId}.json`)
    if (error) toast.error(error, 'Recon JSON not downloaded')
  }, [projectId, toast])

  const handleDeleteNode = useCallback(async (nodeId: string) => {
    if (!projectId) return
    // A past version is an immutable saved snapshot: no mutation affordance may
    // act on it (and node delete would otherwise silently hit the LIVE graph).
    if (isViewingPastVersion) {
      alertError(
        'You are viewing a saved version, which is read-only. Switch back to the active version to delete nodes.',
        'Read-only version'
      )
      return
    }
    let res: Response
    try {
      res = await fetch(`/api/graph?nodeId=${nodeId}&projectId=${projectId}`, {
        method: 'DELETE',
      })
    } catch (err) {
      alertError(toApiError(err, 'Failed to delete node').message)
      return
    }
    if (!res.ok) {
      alertError((await readApiError(res, 'Failed to delete node')).message)
      return
    }
    const notice = await readNodeDeleteNotice(res)
    if (notice.kind === 'warning') toast.warning(notice.message, 'Node deleted')
    else toast.success('Node deleted')
    refetchGraphAndTables()
  }, [projectId, refetchGraphAndTables, toast, isViewingPastVersion, alertError])

  // "View muted" on the mute toast, which the drawer raises from the graph view.
  const viewMutedNodes = useCallback((focus?: MutedNodesFocus) => {
    setActiveView('table')
    setDeepLinkSheet(null)
    setNodeFilterFocus(null)
    setMutedFocus(focus ? { ...focus } : null)
    setTableViewMode('muted')
  }, [])

  const handleToggleLogs = useCallback(() => {
    setActiveLogsDrawer(prev => prev === 'recon' ? null : 'recon')
  }, [])

  const handleStartGvm = useCallback(() => {
    if (isViewingPastVersion) {
      alertError(PAST_VERSION_SCAN_MSG, 'Read-only version')
      return
    }
    setGvmConfirmAttempted(false)
    setIsGvmModalOpen(true)
  }, [isViewingPastVersion, alertError])

  const handleConfirmGvm = useCallback(async () => {
    if (isViewingPastVersion) {
      alertError(PAST_VERSION_SCAN_MSG, 'Read-only version')
      return
    }
    clearScanLogs('gvm')
    setGvmConfirmAttempted(true)
    const result = await startGvm()
    if (result) {
      setIsGvmModalOpen(false)
      setActiveLogsDrawer('gvm')
      toast.info('GVM scan started')
      return
    }
    // Failed to start: temporary -> Cancel / Add to queue; permanent -> error
    // (Scan Queue Phase 3). startGvm keeps its return-null contract.
    const startErr = getGvmStartError?.()
    if (startErr) {
      setIsGvmModalOpen(false)
      await handleStartFailure('gvm', startErr)
    }
  }, [startGvm, clearScanLogs, toast, isViewingPastVersion, alertError, getGvmStartError, handleStartFailure])

  const handleDownloadGvmJSON = useCallback(async () => {
    if (!projectId) return
    window.open(`/api/gvm/${projectId}/download`, '_blank')
  }, [projectId])

  const handleToggleGvmLogs = useCallback(() => {
    setActiveLogsDrawer(prev => prev === 'gvm' ? null : 'gvm')
  }, [])

  const handleStartGithubHunt = useCallback(async () => {
    if (isViewingPastVersion) {
      alertError(PAST_VERSION_SCAN_MSG, 'Read-only version')
      return
    }
    try {
      clearScanLogs('githubHunt')
      const result = await startGithubHunt()
      if (result) {
        setIsOtherScansModalOpen(false)
        setActiveLogsDrawer('githubHunt')
        toast.info('GitHub Hunt started')
      }
    } catch {
      // Temporary -> Cancel / Add to queue; permanent -> error (Scan Queue Phase 3).
      await handleStartFailure('github_hunt', getGithubStartError?.())
    }
  }, [startGithubHunt, clearScanLogs, toast, isViewingPastVersion, alertError, getGithubStartError, handleStartFailure])

  const handleDownloadGithubHuntJSON = useCallback(async () => {
    if (!projectId) return
    window.open(`/api/github-hunt/${projectId}/download`, '_blank')
  }, [projectId])

  const handleToggleGithubHuntLogs = useCallback(() => {
    setActiveLogsDrawer(prev => prev === 'githubHunt' ? null : 'githubHunt')
  }, [])

  const handleStartTrufflehog = useCallback(async (source: string) => {
    if (isViewingPastVersion) return
    try {
      clearScanLogs('trufflehog')
      const result = await startTrufflehog(source)
      if (result) {
        setIsOtherScansModalOpen(false)
        setActiveLogsDrawer(`trufflehog:${source}`)
        toast.info(`Secret Multiscanner ${source} scan started`)
      } else {
        throw new Error('start failed')
      }
    } catch {
      await handleStartFailure('trufflehog', getTrufflehogStartError?.(), { source })
    }
  }, [startTrufflehog, clearScanLogs, toast, isViewingPastVersion, getTrufflehogStartError, handleStartFailure])

  const handleDownloadTrufflehogJSON = useCallback(async () => {
    if (!projectId) return
    window.open(`/api/trufflehog/${projectId}/download`, '_blank')
  }, [projectId])

  const handleDownloadSupplyChainJSON = useCallback(async () => {
    if (!projectId) return
    window.open(`/api/supply-chain/${projectId}/download`, '_blank')
  }, [projectId])

  const handleToggleTrufflehogLogs = useCallback((source: string) => {
    setActiveLogsDrawer(prev => prev === `trufflehog:${source}` ? null : `trufflehog:${source}`)
  }, [])

  // Auto-open partial recon logs drawer when a new run appears or transitions to running
  const prevPartialRunStatusMapRef = useRef<Record<string, string>>({})
  useEffect(() => {
    for (const run of activePartialRecons) {
      const prev = prevPartialRunStatusMapRef.current[run.run_id]
      // Open drawer for newly appeared runs or runs transitioning to 'running'
      if (!prev || (run.status === 'running' && prev !== 'running')) {
        setActiveLogsDrawer(`partialRecon:${run.run_id}`)
        break // Only auto-open one at a time
      }
    }
    const newMap: Record<string, string> = {}
    for (const run of activePartialRecons) {
      newMap[run.run_id] = run.status
    }
    prevPartialRunStatusMapRef.current = newMap
  }, [activePartialRecons])

  // Recon and partial-recon stop/pause resolve to null on failure and keep the
  // reason only in the hook's `error`, which lands on the next render: the toast
  // is raised there, so it carries the reason (code and status) and not a guess.
  type FailedReconAction = { title: string; source: 'recon' | 'partial' }
  const [failedReconActions, setFailedReconActions] = useState<FailedReconAction[]>([])
  const reportReconFailure = useCallback((title: string, source: FailedReconAction['source']) => {
    setFailedReconActions(prev => [...prev, { title, source }])
  }, [])
  useEffect(() => {
    if (failedReconActions.length === 0) return
    for (const failed of failedReconActions) {
      const reason = failed.source === 'recon' ? reconError : partialReconError
      toast.error(reason || 'No reason was given.', failed.title)
    }
    setFailedReconActions([])
  }, [failedReconActions, reconError, partialReconError, toast])

  // The other scan hooks keep the reason of a failed action synchronously.
  const reportAction = useCallback((result: unknown, lastError: () => string | null, fallback: string) => {
    if (result) return true
    toast.error(lastError() ?? fallback)
    return false
  }, [toast])

  // Pause/Resume/Stop handlers
  const handlePauseRecon = useCallback(async () => {
    if (!await pauseRecon()) reportReconFailure('Recon did not pause', 'recon')
  }, [pauseRecon, reportReconFailure])
  // A resume outside the RoE time window is refused and the scan stays paused;
  // say so, or the button just does nothing. An outage is not a refusal, so the
  // wording leaves the reason (with its code and status) to say which it was.
  const handleResumeRecon = useCallback(async () => {
    if (await resumeRecon()) return
    toast.error(`Resume failed: ${getLastResumeError() ?? 'the scan could not be resumed'}. The scan stays paused.`)
  }, [resumeRecon, getLastResumeError, toast])
  const handleStopRecon = useCallback(async () => {
    if (!await stopRecon()) reportReconFailure('Recon did not stop', 'recon')
  }, [stopRecon, reportReconFailure])
  const handlePauseGvm = useCallback(async () => {
    if (reportAction(await pauseGvm(), getGvmActionError, 'Failed to pause GVM scan')) toast.info('GVM scan paused')
  }, [pauseGvm, getGvmActionError, reportAction, toast])
  const handleResumeGvm = useCallback(async () => {
    if (reportAction(await resumeGvm(), getGvmActionError, 'Failed to resume GVM scan')) toast.info('GVM scan resumed')
  }, [resumeGvm, getGvmActionError, reportAction, toast])
  const handleStopGvm = useCallback(async () => {
    if (reportAction(await stopGvm(), getGvmActionError, 'Failed to stop GVM scan')) toast.info('GVM scan stopped')
  }, [stopGvm, getGvmActionError, reportAction, toast])
  const handlePauseGithubHunt = useCallback(async () => {
    reportAction(await pauseGithubHunt(), getGithubActionError, 'Failed to pause GitHub hunt')
  }, [pauseGithubHunt, getGithubActionError, reportAction])
  const handleResumeGithubHunt = useCallback(async () => {
    reportAction(await resumeGithubHunt(), getGithubActionError, 'Failed to resume GitHub hunt')
  }, [resumeGithubHunt, getGithubActionError, reportAction])
  const handleStopGithubHunt = useCallback(async () => {
    reportAction(await stopGithubHunt(), getGithubActionError, 'Failed to stop GitHub Secret Hunt')
  }, [stopGithubHunt, getGithubActionError, reportAction])
  const handleStopTrufflehog = useCallback(async (source: string) => {
    reportAction(await stopTrufflehog(source), getTrufflehogActionError, 'Failed to stop Secret Multiscanner scan')
  }, [stopTrufflehog, getTrufflehogActionError, reportAction])
  const handlePauseSupplyChain = useCallback(async () => {
    reportAction(await pauseSupplyChain(), getSupplyActionError, 'Failed to pause supply-chain')
  }, [pauseSupplyChain, getSupplyActionError, reportAction])
  const handleResumeSupplyChain = useCallback(async () => {
    reportAction(await resumeSupplyChain(), getSupplyActionError, 'Failed to resume supply-chain')
  }, [resumeSupplyChain, getSupplyActionError, reportAction])
  const handleStopSupplyChain = useCallback(async () => {
    reportAction(await stopSupplyChain(), getSupplyActionError, 'Failed to stop Supply-Chain scan')
  }, [stopSupplyChain, getSupplyActionError, reportAction])

  // Partial Recon handlers
  const handleStopPartialRecon = useCallback(async (runId: string) => {
    if (!await stopPartialRecon(runId)) reportReconFailure('Partial recon did not stop', 'partial')
  }, [stopPartialRecon, reportReconFailure])
  const handleTogglePartialReconLogs = useCallback((runId: string) => {
    setActiveLogsDrawer(prev => prev === `partialRecon:${runId}` ? null : `partialRecon:${runId}`)
  }, [])

  // Emergency Pause All - freezes every running pipeline and agent at once
  const isAnyPipelineRunning = isReconRunning || isGvmRunning || isGithubHuntRunning || isTrufflehogRunning || isAgentRunning || isPartialReconRunning
  const [isEmergencyPausing, setIsEmergencyPausing] = useState(false)

  // Auto-clear the pausing state once all pipelines have actually stopped
  useEffect(() => {
    if (isEmergencyPausing && !isAnyPipelineRunning) {
      setIsEmergencyPausing(false)
    }
  }, [isEmergencyPausing, isAnyPipelineRunning])

  // Whose agent runs a press stops (every user's for an admin, otherwise the person's
  // own), for the tooltip. A failed read leaves it unknown and the tooltip says both.
  const [emergencyStopScope, setEmergencyStopScope] = useState<EmergencyStopScope | undefined>()
  useEffect(() => {
    if (!afterGraph.ready) return
    let live = true
    fetch('/api/agent/emergency-stop-all')
      .then(res => (res.ok ? res.json() : null))
      .then(answer => { if (live && isEmergencyStopScope(answer?.scope)) setEmergencyStopScope(answer.scope) })
      .catch(() => {})
    return () => { live = false }
  }, [afterGraph.ready])

  // The Retry of a sandbox stop that did not happen presses again (the stop is idempotent).
  const emergencyPauseRef = useRef<((refreshKali?: () => void) => Promise<void>) | null>(null)
  // `refreshKali` re-reads the sandbox state the toolbar shows (LiveGraphToolbar), once the press is done.
  const handleEmergencyPauseAll = useCallback(async (refreshKali?: () => void) => {
    setIsEmergencyPausing(true)
    // Each target answers with the reason it did not stop, or null when it did:
    // the person pressed the emergency button and must learn which scan or agent
    // is still running.
    const tasks: Array<Promise<string | null>> = []
    const viaHook = (label: string, call: Promise<unknown>, lastError: () => string | null) => tasks.push(
      call.then(
        result => result ? null : `${label}: ${lastError() ?? 'no reason given'}`,
        err => `${label}: ${toApiError(err, 'request failed').message}`,
      ),
    )
    let reconFailed = false
    let partialFailed = false
    if (reconState?.status === 'running' || reconState?.status === 'starting') {
      tasks.push(pauseRecon().then(r => { reconFailed = !r; return null }, () => { reconFailed = true; return null }))
    }
    if (gvmState?.status === 'running' || gvmState?.status === 'starting') {
      viaHook('GVM scan', pauseGvm(), getGvmActionError)
    }
    if (githubHuntState?.status === 'running' || githubHuntState?.status === 'starting') {
      viaHook('GitHub Secret Hunt', pauseGithubHunt(), getGithubActionError)
    }
    // TruffleHog has no pause (dropped with the multi-source migration, matching
    // ai_attack): emergency stop stops each live SOURCE.
    for (const run of trufflehogRuns) {
      if (run.status === 'running' || run.status === 'starting') {
        viaHook(`Secret Multiscanner ${run.source ?? ''}`, stopTrufflehog(run.source ?? ''), getTrufflehogActionError)
      }
    }
    for (const run of activePartialRecons) {
      if (run.status === 'running' || run.status === 'starting') {
        tasks.push(stopPartialRecon(run.run_id).then(r => { if (!r) partialFailed = true; return null }, () => { partialFailed = true; return null }))
      }
    }
    // Stop the AI agent runs the person may stop: every user's, or their own.
    let agentSummary: string | null = null
    let sandboxes: ReturnType<typeof sandboxStopSummary> = null
    const agentLabel = agentStopFailureLabel(emergencyStopScope)
    tasks.push(fetch('/api/agent/emergency-stop-all', { method: 'POST' }).then(
      async res => {
        // The route names the sandbox outcome on a failed agent call too: read it before the error.
        const answer = await res.clone().json().catch(() => null)
        sandboxes = sandboxStopSummary(answer, isEmergencyStopScope(answer?.scope) ? answer.scope : emergencyStopScope)
        if (!res.ok) return `${agentLabel}: ${(await readApiError(res, 'Failed to stop agents')).message}`
        if (isEmergencyStopScope(answer?.scope)) setEmergencyStopScope(answer.scope)
        agentSummary = agentStopSummary(answer)
        return null
      },
      err => `${agentLabel}: ${toApiError(err, 'Failed to stop agents').message}`,
    ))
    const failures = (await Promise.allSettled(tasks))
      .map(r => r.status === 'fulfilled' ? r.value : `${toApiError(r.reason, 'request failed').message}`)
      .filter((f): f is string => !!f)
    const sandboxOutcome = sandboxes as ReturnType<typeof sandboxStopSummary>
    if (failures.length) toast.error(failures.join('; '), 'Emergency pause: not everything stopped')
    if (sandboxOutcome && !sandboxOutcome.ok) {
      // A stop the orchestrator did not do is never retried by itself: the press offers it.
      toast.addToast({
        type: 'error', title: 'Emergency pause: Kali sandboxes not stopped', message: sandboxOutcome.text, duration: 0,
        action: { label: 'Retry', onClick: () => { void emergencyPauseRef.current?.(refreshKali) } },
      })
    }
    const summary = [agentSummary, sandboxOutcome?.ok ? sandboxOutcome.text : null].filter(Boolean).join(' ')
    if (summary) toast.info(summary)
    refreshKali?.()
    // The recon hooks keep their reason for the next render (see reportReconFailure).
    if (reconFailed) reportReconFailure('Emergency pause: recon did not pause', 'recon')
    if (partialFailed) reportReconFailure('Emergency pause: a partial recon did not stop', 'partial')
  }, [reconState?.status, gvmState?.status, githubHuntState?.status, trufflehogRuns, activePartialRecons, pauseRecon, pauseGvm, pauseGithubHunt, stopTrufflehog, stopPartialRecon, getGvmActionError, getGithubActionError, getTrufflehogActionError, reportReconFailure, toast, emergencyStopScope])
  useEffect(() => { emergencyPauseRef.current = handleEmergencyPauseAll }, [handleEmergencyPauseAll])

  // Stable props for the memoized toolbar, drawers and modals.
  const scopeGroups = currentProject?.scopeGroups
  const scopeLines = useMemo(() => (scopeGroups ?? []).map(groupLabel), [scopeGroups])
  const scanStatusErrors = useMemo(
    () => [gvmStatusError, githubHuntStatusError, trufflehogStatusError, supplyChainStatusError],
    [gvmStatusError, githubHuntStatusError, trufflehogStatusError, supplyChainStatusError],
  )
  const toggleOtherScansModal = useCallback(() => setIsOtherScansModalOpen(prev => !prev), [])
  const closeOtherScansModal = useCallback(() => setIsOtherScansModalOpen(false), [])
  const openVersionManager = useCallback(() => setIsVersionManagerOpen(true), [])
  const closeVersionManager = useCallback(() => setIsVersionManagerOpen(false), [])
  const closeFileSystemDrawer = useCallback(() => setIsFileSystemOpen(false), [])
  const closeReconModal = useCallback(() => setIsReconModalOpen(false), [])
  const closeGvmModal = useCallback(() => setIsGvmModalOpen(false), [])
  const handleVersionActivated = useCallback(() => {
    refetchFresh()
    refetchGraph()
    invalidateGraphReads()
  }, [refetchFresh, refetchGraph, invalidateGraphReads])
  const runJsReconExport = useCallback(async (format: JsReconExportFormat) => {
    if (jsReconExporting || !jsReconData) return
    setJsReconExporting(format)
    try {
      await exportJsRecon(format, jsReconData, message => toast.error(message))
    } finally {
      setJsReconExporting(null)
    }
  }, [jsReconExporting, jsReconData, toast])
  const handleJsReconExportCsv = useCallback(() => runJsReconExport('csv'), [runJsReconExport])
  const handleJsReconExportJson = useCallback(() => runJsReconExport('json'), [runJsReconExport])
  const handleJsReconExportMarkdown = useCallback(() => runJsReconExport('md'), [runJsReconExport])
  const openMutedFromBoard = useCallback(() => {
    setDeepLinkSheet(null)
    setTableViewMode('muted')
  }, [])
  const clearBoardDeepLink = useCallback(() => setBoardDeepLink(null), [])

  // Show message if no project is selected
  if (!projectLoading && !projectId) {
    return (
      <div className={styles.page}>
        <div className={styles.noProject}>
          <h2>No Project Selected</h2>
          <p>Select a project from the dropdown in the header or create a new one.</p>
          <button className="primaryButton" onClick={() => router.push('/projects')}>
            Go to Projects
          </button>
        </div>
      </div>
    )
  }

  // Reads the raw payload, not the filtered one: a graph whose nodes are all
  // hidden by a filter is not an empty graph.
  const emptyGraphState = resolveEmptyGraphState({
    nodeCount: data?.nodes.length,
    isLoading,
    hasError: !!error,
    reconStatus: reconState?.status || 'idle',
    hasActivePartialRecons: activePartialRecons.length > 0,
    viewingPastVersion: isViewingPastVersion,
    isActivatingVersion,
  })

  // Bound to a name rather than wrapped inline so the provider does not
  // re-indent the whole page.
  const activeVersionOnly = (
    <div className={styles.pastVersionPanel}>
      <ActiveVersionOnlyNotice
        activeVersionLabel={activeVersion?.label ?? 'the active version'}
        viewedVersionLabel={viewedVersion?.label ?? 'a saved snapshot'}
        onOpenManager={openVersionManager}
      />
    </div>
  )

  const page = (
    <div className={styles.page}>
      <LiveGraphToolbar
        projectId={projectId || ''}
        userId={userId}
        afterGraphReady={afterGraph.ready}
        is3D={is3D}
        showLabels={showLabels}
        onToggle3D={setIs3D}
        onToggleLabels={setShowLabels}
        onToggleAI={handleToggleAI}
        onAIIntent={prefetchAgentDrawer}
        isAIOpen={isAIOpen}
        onOpenFileSystem={toggleFileSystemDrawer}
        isFileSystemOpen={isFileSystemOpen}
        // Target info
        targetLabel={currentProject?.targetLabel || currentProject?.targetDomain}
        scopeLines={scopeLines}
        // Recon props
        onStartRecon={handleStartRecon}
        onPauseRecon={handlePauseRecon}
        onResumeRecon={handleResumeRecon}
        onStopRecon={handleStopRecon}
        onDownloadJSON={handleDownloadJSON}
        onToggleLogs={handleToggleLogs}
        reconStatus={reconState?.status || 'idle'}
        hasReconData={hasReconData}
        reconDataError={dataProbeErrors.recon}
        isLogsOpen={activeLogsDrawer === 'recon'}
        // GVM props
        gvmAvailable={gvmAvailability.available}
        gvmUnavailableReason={gvmAvailability.reason}
        onStartGvm={handleStartGvm}
        onPauseGvm={handlePauseGvm}
        onResumeGvm={handleResumeGvm}
        onStopGvm={handleStopGvm}
        onDownloadGvmJSON={handleDownloadGvmJSON}
        onToggleGvmLogs={handleToggleGvmLogs}
        gvmStatus={gvmState?.status || 'idle'}
        hasGvmData={hasGvmData}
        gvmDataError={dataProbeErrors.gvm}
        isGvmLogsOpen={activeLogsDrawer === 'gvm'}
        scanStatusErrors={scanStatusErrors}
        // GitHub Hunt props
        onStartGithubHunt={handleStartGithubHunt}
        onPauseGithubHunt={handlePauseGithubHunt}
        onResumeGithubHunt={handleResumeGithubHunt}
        onStopGithubHunt={handleStopGithubHunt}
        onDownloadGithubHuntJSON={handleDownloadGithubHuntJSON}
        onToggleGithubHuntLogs={handleToggleGithubHuntLogs}
        githubHuntStatus={githubHuntState?.status || 'idle'}
        hasGithubHuntData={hasGithubHuntData}
        isGithubHuntLogsOpen={activeLogsDrawer === 'githubHunt'}
        // TruffleHog props: the toolbar only shows whether a source is live;
        // the per-source controls are in the Other Scans modal.
        isTrufflehogRunning={isTrufflehogRunning}
        hasTrufflehogData={hasTrufflehogData}
        // Partial Recon props (multi-run)
        activePartialRecons={activePartialRecons}
        activePartialReconLogsDrawer={activePartialReconRunId}
        onStopPartialRecon={handleStopPartialRecon}
        onTogglePartialReconLogs={handleTogglePartialReconLogs}
        // Other Scans modal
        onToggleOtherScansModal={toggleOtherScansModal}
        // Stealth mode
        stealthMode={currentProject?.stealthMode}
        // RoE
        engagementLimitsActive={deriveRoeEnabled(currentProject)}
        // Emergency Pause All
        onEmergencyPauseAll={handleEmergencyPauseAll}
        isAnyPipelineRunning={isAnyPipelineRunning}
        isEmergencyPausing={isEmergencyPausing}
        emergencyStopScope={emergencyStopScope}
        // Scan Timeline (version switch)
        scanVersions={scanVersions}
        selectedVersionId={selectedVersionId}
        onSelectVersion={setSelectedVersionId}
        onManageVersions={openVersionManager}
        isActivatingVersion={isActivatingVersion}
        viewingPastVersion={isViewingPastVersion}
        // Agent status
        agentActiveCount={agentSummary.activeCount}
        agentConversations={agentSummary.conversations}
      />

      <OwnerCatalogContext.Provider value={ownerCatalog}>
      <OtherScansModal
        isOpen={isOtherScansModalOpen}
        onClose={closeOtherScansModal}
        hasReconData={hasReconData}
        hasGithubToken={githubTokenSet}
        // Scan Timeline: past versions are read-only; the raw JSON is latest-only.
        viewingPastVersion={isViewingPastVersion}
        isActivatingVersion={isActivatingVersion}
        // GitHub Hunt
        onStartGithubHunt={handleStartGithubHunt}
        onPauseGithubHunt={handlePauseGithubHunt}
        onResumeGithubHunt={handleResumeGithubHunt}
        onStopGithubHunt={handleStopGithubHunt}
        onDownloadGithubHuntJSON={handleDownloadGithubHuntJSON}
        onToggleGithubHuntLogs={handleToggleGithubHuntLogs}
        githubHuntStatus={githubHuntState?.status || 'idle'}
        githubHuntError={githubHuntState?.error}
        githubHuntStatusError={githubHuntStatusError}
        hasGithubHuntData={hasGithubHuntData}
        githubHuntDataError={dataProbeErrors.githubHunt}
        isGithubHuntLogsOpen={activeLogsDrawer === 'githubHunt'}
        // TruffleHog
        onStartTrufflehog={handleStartTrufflehog}
        onStopTrufflehog={handleStopTrufflehog}
        onDownloadTrufflehogJSON={handleDownloadTrufflehogJSON}
        onToggleTrufflehogLogs={handleToggleTrufflehogLogs}
        trufflehogProfiles={trufflehogProfiles}
        trufflehogProfilesError={trufflehogProfilesError}
        trufflehogRunsBySource={trufflehogRunsBySource}
        trufflehogStatusError={trufflehogStatusError}
        hasTrufflehogData={hasTrufflehogData}
        trufflehogDataError={dataProbeErrors.trufflehog}
        openTrufflehogLogsSource={openTrufflehogLogsSource}
        // Supply Chain (L1)
        onStartSupplyChain={handleStartSupplyChain}
        onPauseSupplyChain={handlePauseSupplyChain}
        onResumeSupplyChain={handleResumeSupplyChain}
        onStopSupplyChain={handleStopSupplyChain}
        onDownloadSupplyChainJSON={handleDownloadSupplyChainJSON}
        onToggleSupplyChainLogs={handleToggleSupplyChainLogs}
        supplyChainStatus={supplyChainState?.status || 'idle'}
        supplyChainError={supplyChainState?.error}
        supplyChainStatusError={supplyChainStatusError}
        hasSupplyChainData={hasSupplyChainData}
        supplyChainDataError={dataProbeErrors.supplyChain}
        projectId={projectId || undefined}
        isSupplyChainLogsOpen={activeLogsDrawer === 'supplyChain'}
      />
      </OwnerCatalogContext.Provider>

      <ProjectWriters projectId={projectId} />

      <LiveViewTabs
        projectId={projectId}
        afterGraphReady={afterGraph.ready}
        activeView={selectedView}
        onViewChange={changeView}
        allNodesView={allNodesView}
        allNodesRows={effectiveTableRows}
        onExport={handleExportCsv}
        onExportJson={handleExportJson}
        onExportMarkdown={handleExportMarkdown}
        allNodesExporting={allNodesExporting}
        totalRows={effectiveTableRows.length}
        dataFilters={dataFilterViews}
        selectedFilterId={selectedFilterId}
        onSelectFilter={setSelectedFilterId}
        onDeleteFilter={handleDeleteFilter}
        tableViewMode={selectedTableMode}
        onTableViewModeChange={changeTableViewMode}
        nodeFilterStatus={nodeFilterStatus}
        jsReconSearch={jsReconSearch}
        onJsReconSearchChange={setJsReconSearch}
        onJsReconExportCsv={jsReconData ? handleJsReconExportCsv : undefined}
        onJsReconExportJson={jsReconData ? handleJsReconExportJson : undefined}
        onJsReconExportMarkdown={jsReconData ? handleJsReconExportMarkdown : undefined}
        jsReconExporting={jsReconExporting}
        jsReconMeta={jsReconData ? `${jsReconData.scan_metadata?.js_files_analyzed || 0} files${jsReconData.summary?.validated_keys?.live ? ` | ${jsReconData.summary.validated_keys.live} LIVE` : ''}` : undefined}
        is3D={effectiveIs3D}
        showLabels={showLabels}
        onToggle3D={setIs3D}
        onToggleLabels={setShowLabels}
        renderEnabled={!graphRenderOff}
        onToggleRender={setGraphRenderEnabled}
        nodeCount={displayedNodeCount}
      />

      <div ref={bodyRef} className={styles.body}>
        {activeView === 'graph' && (
          <NodeDrawer
            node={selectedNode}
            isOpen={drawerOpen}
            onClose={clearSelection}
            onDeleteNode={isViewingPastVersion || graphEditRefused ? undefined : handleDeleteNode}
            expandedChild={expandedChild}
            onExpandChild={expandChild}
            onCollapseChild={collapseChild}
            graphData={data}
            projectName={currentProject?.name}
            targetDomain={currentProject?.targetDomain}
            scopeGroups={isViewingPastVersion ? undefined : currentProject?.scopeGroups}
            onStartAgentSession={isViewingPastVersion ? undefined : handleStartAgentSession}
            openChat={isViewingPastVersion ? undefined : openChat}
          />
        )}

        <div ref={contentRef} className={styles.content}>
          <GraphCanvasHost
            show={activeView === 'graph' && !graphRenderOff && !overNodeCap && !emptyGraphState}
            mountable={!graphRenderOff && !overNodeCap}
            data={stableGraphData}
            isLoading={filterLoading || isLoading}
            error={error}
            projectId={projectId || ''}
            layoutCacheKey={projectId || undefined}
            is3D={effectiveIs3D}
            width={dimensions.width}
            height={dimensions.height}
            showLabels={showLabels}
            selectedNode={selectedNode}
            onNodeClick={handleNodeClick}
            isDark={isDark}
            activeChainId={sessionId}
          />
          {activeView === 'graph' ? (
            graphRenderOff ? (
              <div className={styles.nodeCap}>
                <h2>Graph rendering is off</h2>
                <p>
                  Rendering is usually switched off once a graph has grown large enough that
                  laying it out makes the tab sluggish.
                </p>
                <p>
                  Your data is untouched: open the Node inspector section to browse every
                  node and its properties, or turn rendering back on with the Render switch
                  at the top right.
                </p>
                <button className="primaryButton" onClick={() => setGraphRenderEnabled(true)}>
                  Turn rendering on
                </button>
              </div>
            ) : overNodeCap ? (
              <div className={styles.nodeCap}>
                <h2>Graph too large to render</h2>
                <p>
                  This graph has more than 100,000 nodes. Rendering is disabled to keep your
                  browser responsive. To review the recon data, consult the Node inspector section instead.
                </p>
              </div>
            ) : emptyGraphState ? (
              <GraphEmptyState
                state={emptyGraphState}
                onStartRecon={handleStartRecon}
                onResumeRecon={handleResumeRecon}
              />
            ) : null
          ) : activeView === 'graphViews' ? (
            <GraphViews
              projectId={projectId || ''}
              userId={userId || ''}
              modelConfigured={!!currentProject?.agentOpenaiModel}
              is3D={is3D}
              showLabels={showLabels}
              isDark={isDark}
              onFilterCreated={handleFilterCreated}
              onFilterCreatedAndSelect={handleFilterCreatedAndSelect}
            />
          ) : activeView === 'table' ? (
            // F0: the graph map, Node Inspector and All Nodes render the SELECTED
            // version's payload; every analytics/RedZone panel below runs Cypher
            // against the live graph, so it always reflects the ACTIVE version.
            tableViewMode === 'scanSchedule' ? (
              // Schedules + run history are project-level, not version-scoped.
              <ScanScheduleTable projectId={projectId} />
            ) : tableViewMode === 'reconDelta' ? (
              // Recon Delta compares two stored versions, so it works regardless
              // of which version is being viewed.
              <ReconDeltaTable projectId={projectId} versions={scanVersions} isDark={isDark} />
            ) : tableViewMode === 'nodeFilters' ? (
              // The rules are project settings, not version state, so they are
              // editable while a past version is viewed; the view itself refuses
              // "apply to the current graph" then, and says why.
              <NodeFiltersView
                projectId={projectId}
                isViewingPastVersion={isViewingPastVersion}
                viewedVersionLabel={viewedVersion?.label}
                viewedVersionId={viewedVersion?.id ?? null}
                focus={nodeFilterFocus ?? (deepLinkSheet ? { kind: deepLinkSheet } : null)}
                onStatusChange={refreshNodeFilterStatus}
                onGraphChanged={refetchGraphAndTables}
              />
            ) : isViewingPastVersion && tableViewMode !== 'nodeDetails' && tableViewMode !== 'all' ? (
              activeVersionOnly
            ) : tableViewMode === 'triage' ? (
              // Verdicts and mute state are LIVE, never version-scoped, so this
              // sits BELOW the past-version guard: viewing an old snapshot shows
              // the same "active version only" notice the RedZone panels show,
              // rather than silently rendering current data under an old label.
              <TriageTable
                projectId={projectId}
                onViewMuted={openMutedFromBoard}
                deepLink={boardDeepLink}
                onDeepLinkApplied={clearBoardDeepLink}
                openChat={openChat}
              />
            ) : tableViewMode === 'muted' ? (
              // Mute state is live, like triage, so this also sits below the guard.
              <MutedNodesTable projectId={projectId} onOpenRule={openNodeFilterRule} focus={mutedFocus} />
            ) : tableViewMode === 'nodeDetails' ? (
              <NodeDetailsTable
                data={filterGraphData ?? data}
                isLoading={filterLoading || isLoading}
                error={error}
                projectId={projectId}
              />
            ) : tableViewMode === 'jsRecon' ? (
              <JsReconTable projectId={projectId} search={jsReconSearch} onDataLoaded={handleJsReconLoaded} />
            ) : tableViewMode === 'aiSurface' ? (
              <AiSurfaceTable projectId={projectId} />
            ) : tableViewMode === 'aiRisk' ? (
              <AiRiskTable projectId={projectId} initialSheet={deepLinkSheet} />
            ) : tableViewMode === 'killChain' ? (
              <KillChainTable projectId={projectId} />
            ) : tableViewMode === 'blastRadius' ? (
              <BlastRadiusTable projectId={projectId} />
            ) : tableViewMode === 'takeover' ? (
              <TakeoverTable projectId={projectId} />
            ) : tableViewMode === 'secrets' ? (
              <SecretsTable projectId={projectId} />
            ) : tableViewMode === 'netInitAccess' ? (
              <NetInitAccessTable projectId={projectId} />
            ) : tableViewMode === 'graphql' ? (
              <GraphqlLedgerTable projectId={projectId} />
            ) : tableViewMode === 'webInitAccess' ? (
              <WebInitAccessTable projectId={projectId} />
            ) : tableViewMode === 'paramMatrix' ? (
              <ParamMatrixTable projectId={projectId} />
            ) : tableViewMode === 'sharedInfra' ? (
              <SharedInfraTable projectId={projectId} />
            ) : tableViewMode === 'dnsEmail' ? (
              <DnsEmailTable projectId={projectId} />
            ) : tableViewMode === 'threatIntel' ? (
              <ThreatIntelTable projectId={projectId} />
            ) : tableViewMode === 'jsDepSignals' ? (
              <JsDepSignalsTable projectId={projectId} />
            ) : tableViewMode === 'supplyChainSca' ? (
              <SupplyChainScaTable projectId={projectId} initialSheet={deepLinkSheet} />
            ) : tableViewMode === 'dnsDrift' ? (
              <DnsDriftTable projectId={projectId} />
            ) : tableViewMode === 'webCachePoison' ? (
              <WebCachePoisonTable projectId={projectId} />
            ) : tableViewMode === 'routeExposure' ? (
              <RouteExposureTable projectId={projectId} />
            ) : tableViewMode === 'injectionPoints' ? (
              <InjectionPointTable projectId={projectId} />
            ) : (
              <AllNodesTable
                data={filterGraphData ?? data}
                isLoading={filterLoading || isLoading}
                error={error}
                rows={effectiveTableRows}
                projectId={projectId}
                view={allNodesView}
              />
            )
          ) : activeView === 'sessions' ? (
            <LiveSessionsView projectId={projectId || ''} />
          ) : activeView === 'terminal' ? (
            <KaliTerminal userId={userId} projectId={projectId} />
          ) : activeView === 'roe' ? (
            <RoeViewer
              projectId={projectId || ''}
              project={fullProject || NO_PROJECT_ROW}
            />
          ) : activeView === 'logs' && projectId ? (
            <LogsView projectId={projectId} initialLog={logDeepLink} />
          ) : isPluginView(activeView) && projectId ? (
            isViewingPastVersion && slotEntry(activeView)?.slot === 'redZone.sections'
              ? activeVersionOnly
              : <CoreSlotScreen id={activeView} projectId={projectId} />
          ) : null}
        </div>

      </div>

      <ReconLogs
        projectId={projectId}
        isOpen={activeLogsDrawer === 'recon'}
        onClose={closeLogsDrawer}
        status={reconState?.status}
        errorMessage={reconState?.error}
        statusError={reconError}
        registerClear={registerLogClear}
        onGraphChanged={triggerGraphRefetch}
        onPause={handlePauseRecon}
        onResume={handleResumeRecon}
        onStop={handleStopRecon}
      />

      <GvmLogs
        projectId={projectId}
        isOpen={activeLogsDrawer === 'gvm'}
        onClose={closeLogsDrawer}
        status={gvmState?.status}
        errorMessage={gvmState?.error}
        statusError={gvmStatusError}
        registerClear={registerLogClear}
        onPause={handlePauseGvm}
        onResume={handleResumeGvm}
        onStop={handleStopGvm}
      />

      <GithubHuntLogs
        projectId={projectId}
        isOpen={activeLogsDrawer === 'githubHunt'}
        onClose={closeLogsDrawer}
        status={githubHuntState?.status}
        errorMessage={githubHuntState?.error}
        statusError={githubHuntStatusError}
        registerClear={registerLogClear}
        onPause={handlePauseGithubHunt}
        onResume={handleResumeGithubHunt}
        onStop={handleStopGithubHunt}
      />

      <TrufflehogLogs
        projectId={projectId}
        source={openTrufflehogLogsSource}
        runStatus={openTrufflehogRun?.status}
        runError={openTrufflehogRun?.error}
        statusError={trufflehogStatusError}
        registerClear={registerLogClear}
        onClose={closeLogsDrawer}
        onStopSource={handleStopTrufflehog}
      />

      <SupplyChainLogs
        projectId={projectId}
        isOpen={activeLogsDrawer === 'supplyChain'}
        onClose={closeLogsDrawer}
        status={supplyChainState?.status}
        errorMessage={supplyChainState?.error}
        statusError={supplyChainStatusError}
        registerClear={registerLogClear}
        onPause={handlePauseSupplyChain}
        onResume={handleResumeSupplyChain}
        onStop={handleStopSupplyChain}
      />

      <PartialReconLogs
        projectId={projectId}
        runs={allPartialReconRuns}
        activeRunId={activePartialReconRunId}
        statusError={partialReconError}
        onClose={closeLogsDrawer}
        onStopRun={handleStopPartialRecon}
        onGraphChanged={triggerGraphRefetch}
      />

      <OwnerCatalogContext.Provider value={ownerCatalog}>
      <MemoAgentDrawer
        isOpen={isAIOpen}
        ownRunActive={agentSummary.ownRunning}
        onClose={handleCloseAI}
        userId={userId || ''}
        projectId={projectId || ''}
        sessionId={sessionId || ''}
        onResetSession={resetSession}
        onSwitchSession={switchSession}
        modelName={currentProject?.agentOpenaiModel}
        toolPhaseMap={currentProject?.agentToolPhaseMap}
        stealthMode={currentProject?.stealthMode}
        onToggleStealth={handleToggleStealth}
        onRefetchGraph={refreshAfterAgentWrite}
        isOtherChainsHidden={isOtherChainsHidden}
        onToggleOtherChains={handleToggleOtherChains}
        hasOtherChains={sessionChainIds.length > 1 || (sessionChainIds.length === 1 && sessionChainIds[0] !== sessionId)}
        requireToolConfirmation={currentProject?.agentRequireToolConfirmation ?? true}
        graphViewCypher={selectedFilterCypher}
        onOpenFileSystem={toggleFileSystemDrawer}
        pendingNodeQuery={pendingNodeQuery}
        onPendingNodeQueryConsumed={handlePendingNodeQueryConsumed}
        pendingChatOpen={pendingChatOpen}
        onPendingChatOpenConsumed={handlePendingChatOpenConsumed}
      />
      </OwnerCatalogContext.Provider>

      <FileSystemDrawer
        isOpen={isFileSystemOpen}
        onClose={closeFileSystemDrawer}
        projectId={projectId || ''}
        projectName={currentProject?.name ?? null}
      />

      <ReconConfirmModal
        isOpen={isReconModalOpen && !reconRefused}
        onClose={closeReconModal}
        onConfirm={handleConfirmRecon}
        projectName={currentProject?.name || 'Unknown'}
        targetDomain={currentProject?.targetDomain || 'Unknown'}
        ipMode={currentProject?.ipMode}
        targetIps={currentProject?.targetIps}
        batchGroups={currentProject?.domainBatchMode ? currentProject.scopeGroups : undefined}
        stats={graphStats}
        isLoading={isReconLoading}
        currentVersionLabel={activeVersion?.label ?? null}
      />

      <VersionManager
        isOpen={isVersionManagerOpen}
        onClose={closeVersionManager}
        projectId={projectId || ''}
        versions={scanVersions}
        onChanged={refreshScanVersions}
        onActivated={handleVersionActivated}
        selectedVersionId={selectedVersionId}
        onSelectVersion={setSelectedVersionId}
        liveScanStatus={reconState?.status}
      />

      <GvmConfirmModal
        isOpen={isGvmModalOpen && !gvmRefused}
        onClose={closeGvmModal}
        onConfirm={handleConfirmGvm}
        projectName={currentProject?.name || 'Unknown'}
        targetDomain={currentProject?.targetLabel || currentProject?.targetDomain || currentProject?.targetIps?.join(', ') || 'Unknown'}
        stats={gvmStats}
        isLoading={isGvmLoading}
        // Only the start's own failure: the status poll and pause/stop have their
        // own surfaces, and their errors here read as a reason not to start.
        error={gvmConfirmAttempted ? gvmStartError : null}
      />

      <GitHubStarBanner hasAttackChain={(graphStats?.nodesByType?.['AttackChain'] ?? 0) > 0} />

      <PageBottomBar
        data={effectiveBarData ?? undefined}
        is3D={is3D}
        showLabels={showLabels}
        activeView={activeView}
        tableViewMode={tableViewMode}
        activeNodeTypes={activeNodeTypes}
        nodeTypeCounts={effectiveNodeTypeCounts}
        onToggleNodeType={handleToggleNodeType}
        onSelectAllTypes={handleSelectAllTypes}
        onClearAllTypes={handleClearAllTypes}
        sessionChainIds={sessionChainIds}
        sessionTitles={sessionTitles}
        hiddenSessions={hiddenSessions}
        onToggleSession={handleToggleSession}
        onShowAllSessions={handleShowAllSessions}
        onHideAllSessions={handleHideAllSessions}
      />
    </div>
  )

  return (
    <MuteNodeProvider
      projectId={projectId}
      readOnly={isViewingPastVersion || muteRefusal !== null}
      readOnlyReason={isViewingPastVersion ? undefined : muteRefusal?.text}
      onViewMuted={viewMutedNodes}
      onGraphChanged={refetchGraphAndTables}
      onOpenMuteRules={openMuteRulesKind}
    >
      {page}
    </MuteNodeProvider>
  )
}
