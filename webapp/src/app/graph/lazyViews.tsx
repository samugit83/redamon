'use client'

/**
 * The graph page's views other than the map, each a chunk of its own, fetched the first time its
 * tab is opened: the page's first load carries none of them. A chunk that fails to load shows a
 * Retry where the view was (loadChunk), never the route's error page. Each is memoized, so a render
 * of the page re-renders the view on screen only when its props changed. usePrefetchViewsWhenIdle
 * fetches them all once the graph has answered, so a tab's first open rarely waits for its chunk.
 */
import { memo, useEffect } from 'react'
import dynamic from 'next/dynamic'
import { loadChunk } from '@/components/ui/LazyChunk/LazyChunk'

/**
 * One loader per view, shared by its next/dynamic below and by the warm-up: the bundler gives an
 * import() written inside dynamic() a chunk of its own, so warming a second import() of the same
 * module left the tab's first open fetching anyway.
 */
const loadNodeDetailsTable = () => import('./components/NodeDetailsTable/NodeDetailsTable')
const loadAllNodesTable = () => import('./components/AllNodesTable/AllNodesTable')
const loadTriageTable = () => import('./components/Triage/TriageTable')
const loadReconDeltaTable = () => import('./components/ReconDelta/ReconDeltaTable')
const loadScanScheduleTable = () => import('./components/ScanSchedule/ScanScheduleTable')
const loadNodeFiltersView = () => import('./components/NodeFilters/NodeFiltersView')
const loadMutedNodesTable = () => import('./components/MutedNodes/MutedNodesTable')
const loadLogsView = () => import('./components/LogsView/LogsView')
const loadRoeViewer = () => import('./components/RoeViewer/RoeViewer')
const loadLiveSessionsView = () => import('./components/LiveSessionsView/LiveSessionsView')
const loadKaliTerminal = () => import('./components/KaliTerminal/KaliTerminal')
const loadGraphViews = () => import('./components/GraphViews/GraphViews')
const loadJsReconTable = () => import('./components/JsReconTable/JsReconTable')
const loadKillChainTable = () => import('./components/RedZoneTables/KillChainTable')
const loadBlastRadiusTable = () => import('./components/RedZoneTables/BlastRadiusTable')
const loadTakeoverTable = () => import('./components/RedZoneTables/TakeoverTable')
const loadSecretsTable = () => import('./components/RedZoneTables/SecretsTable')
const loadNetInitAccessTable = () => import('./components/RedZoneTables/NetInitAccessTable')
const loadGraphqlLedgerTable = () => import('./components/RedZoneTables/GraphqlLedgerTable')
const loadWebInitAccessTable = () => import('./components/RedZoneTables/WebInitAccessTable')
const loadParamMatrixTable = () => import('./components/RedZoneTables/ParamMatrixTable')
const loadSharedInfraTable = () => import('./components/RedZoneTables/SharedInfraTable')
const loadDnsEmailTable = () => import('./components/RedZoneTables/DnsEmailTable')
const loadThreatIntelTable = () => import('./components/RedZoneTables/ThreatIntelTable')
const loadJsDepSignalsTable = () => import('./components/RedZoneTables/JsDepSignalsTable')
const loadSupplyChainScaTable = () => import('./components/RedZoneTables/SupplyChainScaTable')
const loadDnsDriftTable = () => import('./components/RedZoneTables/DnsDriftTable')
const loadAiTables = () => import('./components/RedZoneTables/AiTables')
const loadWebCachePoisonTable = () => import('./components/RedZoneTables/WebCachePoisonTable')
const loadRouteExposureTable = () => import('./components/RedZoneTables/RouteExposureTable')
const loadInjectionPointTable = () => import('./components/RedZoneTables/InjectionPointTable')

/** The warm-up's order: the tab bar's own views first. lazyViews.test.ts keeps it complete. */
const VIEW_CHUNKS: ReadonlyArray<() => Promise<unknown>> = [
  loadNodeDetailsTable,
  loadAllNodesTable,
  loadTriageTable,
  loadReconDeltaTable,
  loadScanScheduleTable,
  loadNodeFiltersView,
  loadMutedNodesTable,
  loadLogsView,
  loadRoeViewer,
  loadLiveSessionsView,
  loadKaliTerminal,
  loadGraphViews,
  loadJsReconTable,
  loadKillChainTable,
  loadBlastRadiusTable,
  loadTakeoverTable,
  loadSecretsTable,
  loadNetInitAccessTable,
  loadGraphqlLedgerTable,
  loadWebInitAccessTable,
  loadParamMatrixTable,
  loadSharedInfraTable,
  loadDnsEmailTable,
  loadThreatIntelTable,
  loadJsDepSignalsTable,
  loadSupplyChainScaTable,
  loadDnsDriftTable,
  loadAiTables,
  loadWebCachePoisonTable,
  loadRouteExposureTable,
  loadInjectionPointTable,
]

/** Where requestIdleCallback is missing (Safari): long enough for the graph's first render to go first. */
const IDLE_FALLBACK_MS = 1_500
/** The longest the warm-up waits behind a page that never goes idle (the 3D layout's first seconds). */
const IDLE_TIMEOUT_MS = 5_000

function whenIdle(run: () => void): () => void {
  if (typeof window.requestIdleCallback === 'function') {
    const id = window.requestIdleCallback(run, { timeout: IDLE_TIMEOUT_MS })
    return () => window.cancelIdleCallback(id)
  }
  const id = window.setTimeout(run, IDLE_FALLBACK_MS)
  return () => window.clearTimeout(id)
}

const warmedLists = new WeakSet<ReadonlyArray<() => Promise<unknown>>>()

/**
 * Fetches the views' chunks once `ready` (the graph read has answered) and the page first goes
 * idle: one at a time, each after the last arrived, so the page never has more than one in flight.
 * One idle callback per chunk would take over 10 s: the 3D layout leaves few idle moments.
 * The code only: nothing mounts or reads. A failed fetch is skipped; the tab's own load tries again.
 */
export function usePrefetchViewsWhenIdle(ready: boolean, chunks: ReadonlyArray<() => Promise<unknown>> = VIEW_CHUNKS): void {
  useEffect(() => {
    if (!ready || warmedLists.has(chunks)) return
    let stopped = false
    const cancel = whenIdle(() => {
      void (async () => {
        for (const load of chunks) {
          if (stopped) return
          await load().catch(() => {})
        }
        warmedLists.add(chunks)
      })()
    })
    return () => {
      stopped = true
      cancel()
    }
  }, [ready, chunks])
}

// No options, so no Suspense boundary of the view's own (next/dynamic adds one for ssr: false or a
// loading component). React.lazy suspends on a view's first render even when its chunk is cached,
// and a new boundary would commit its fallback and hold it on screen for at least 300 ms. Without
// one, the page's deferred view switch (activeView) keeps the old view up until the chunk is in,
// a few ms once warmed, and draws the new one in its place. Every render of a view goes through
// that switch: none is on the page's first render, which is always the map.
export const GraphViews = memo(dynamic(
  () => loadChunk(() => loadGraphViews().then(m => m.GraphViews), { label: 'the Data filters' }),
))

export const AllNodesTable = memo(dynamic(
  () => loadChunk(() => loadAllNodesTable().then(m => m.AllNodesTable), { label: 'All Nodes' }),
))

export const NodeDetailsTable = memo(dynamic(
  () => loadChunk(() => loadNodeDetailsTable().then(m => m.NodeDetailsTable), { label: 'the Node Inspector' }),
))

export const JsReconTable = memo(dynamic(
  () => loadChunk(() => loadJsReconTable().then(m => m.JsReconTable), { label: 'JS Recon' }),
))

export const KillChainTable = memo(dynamic(
  () => loadChunk(() => loadKillChainTable().then(m => m.KillChainTable), { label: 'this table' }),
))

export const BlastRadiusTable = memo(dynamic(
  () => loadChunk(() => loadBlastRadiusTable().then(m => m.BlastRadiusTable), { label: 'this table' }),
))

export const TakeoverTable = memo(dynamic(
  () => loadChunk(() => loadTakeoverTable().then(m => m.TakeoverTable), { label: 'this table' }),
))

export const SecretsTable = memo(dynamic(
  () => loadChunk(() => loadSecretsTable().then(m => m.SecretsTable), { label: 'this table' }),
))

export const NetInitAccessTable = memo(dynamic(
  () => loadChunk(() => loadNetInitAccessTable().then(m => m.NetInitAccessTable), { label: 'this table' }),
))

export const GraphqlLedgerTable = memo(dynamic(
  () => loadChunk(() => loadGraphqlLedgerTable().then(m => m.GraphqlLedgerTable), { label: 'this table' }),
))

export const WebInitAccessTable = memo(dynamic(
  () => loadChunk(() => loadWebInitAccessTable().then(m => m.WebInitAccessTable), { label: 'this table' }),
))

export const ParamMatrixTable = memo(dynamic(
  () => loadChunk(() => loadParamMatrixTable().then(m => m.ParamMatrixTable), { label: 'this table' }),
))

export const SharedInfraTable = memo(dynamic(
  () => loadChunk(() => loadSharedInfraTable().then(m => m.SharedInfraTable), { label: 'this table' }),
))

export const DnsEmailTable = memo(dynamic(
  () => loadChunk(() => loadDnsEmailTable().then(m => m.DnsEmailTable), { label: 'this table' }),
))

export const ThreatIntelTable = memo(dynamic(
  () => loadChunk(() => loadThreatIntelTable().then(m => m.ThreatIntelTable), { label: 'this table' }),
))

export const JsDepSignalsTable = memo(dynamic(
  () => loadChunk(() => loadJsDepSignalsTable().then(m => m.JsDepSignalsTable), { label: 'this table' }),
))

export const SupplyChainScaTable = memo(dynamic(
  () => loadChunk(() => loadSupplyChainScaTable().then(m => m.SupplyChainScaTable), { label: 'this table' }),
))

export const DnsDriftTable = memo(dynamic(
  () => loadChunk(() => loadDnsDriftTable().then(m => m.DnsDriftTable), { label: 'this table' }),
))

export const AiSurfaceTable = memo(dynamic(
  () => loadChunk(() => loadAiTables().then(m => m.AiSurfaceTable), { label: 'this table' }),
))

export const AiRiskTable = memo(dynamic(
  () => loadChunk(() => loadAiTables().then(m => m.AiRiskTable), { label: 'this table' }),
))

export const WebCachePoisonTable = memo(dynamic(
  () => loadChunk(() => loadWebCachePoisonTable().then(m => m.WebCachePoisonTable), { label: 'this table' }),
))

export const RouteExposureTable = memo(dynamic(
  () => loadChunk(() => loadRouteExposureTable().then(m => m.RouteExposureTable), { label: 'this table' }),
))

export const InjectionPointTable = memo(dynamic(
  () => loadChunk(() => loadInjectionPointTable().then(m => m.InjectionPointTable), { label: 'this table' }),
))

export const ReconDeltaTable = memo(dynamic(
  () => loadChunk(() => loadReconDeltaTable().then(m => m.ReconDeltaTable), { label: 'Recon Delta' }),
))

export const TriageTable = memo(dynamic(
  () => loadChunk(() => loadTriageTable().then(m => m.TriageTable), { label: 'the Priority Board' }),
))

export const MutedNodesTable = memo(dynamic(
  () => loadChunk(() => loadMutedNodesTable().then(m => m.MutedNodesTable), { label: 'Muted Nodes' }),
))

export const NodeFiltersView = memo(dynamic(
  () => loadChunk(() => loadNodeFiltersView().then(m => m.NodeFiltersView), { label: 'Mute Rules' }),
))

export const ScanScheduleTable = memo(dynamic(
  () => loadChunk(() => loadScanScheduleTable().then(m => m.ScanScheduleTable), { label: 'Scans' }),
))

export const LiveSessionsView = memo(dynamic(
  () => loadChunk(() => loadLiveSessionsView().then(m => m.LiveSessionsView), { label: 'the sessions' }),
))

export const KaliTerminal = memo(dynamic(
  () => loadChunk(() => loadKaliTerminal().then(m => m.KaliTerminal), { label: 'the terminal' }),
))

export const RoeViewer = memo(dynamic(
  () => loadChunk(() => loadRoeViewer().then(m => m.RoeViewer), { label: 'the Rules of Engagement' }),
))

export const LogsView = memo(dynamic(
  () => loadChunk(() => loadLogsView().then(m => m.LogsView), { label: 'the logs' }),
))
