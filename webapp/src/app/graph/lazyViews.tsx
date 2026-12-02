'use client'

/**
 * The graph page's views other than the map, each a chunk of its own, fetched the first time its
 * tab is opened: the page's first load carries none of them. A chunk that fails to load shows a
 * Retry where the view was (loadChunk), never the route's error page. Each is memoized, so a render
 * of the page re-renders the view on screen only when its props changed.
 */
import { memo } from 'react'
import dynamic from 'next/dynamic'
import { loadChunk } from '@/components/ui/LazyChunk/LazyChunk'
import styles from './lazyViews.module.css'

function ViewLoading() {
  return <div className={styles.loading} role="status">Loading…</div>
}

// next/dynamic takes its options only as an object literal, so each call spells them out.
export const GraphViews = memo(dynamic(
  () => loadChunk(() => import('./components/GraphViews/GraphViews').then(m => m.GraphViews), { label: 'the Data filters' }),
  { ssr: false, loading: ViewLoading },
))

export const AllNodesTable = memo(dynamic(
  () => loadChunk(() => import('./components/AllNodesTable/AllNodesTable').then(m => m.AllNodesTable), { label: 'All Nodes' }),
  { ssr: false, loading: ViewLoading },
))

export const NodeDetailsTable = memo(dynamic(
  () => loadChunk(() => import('./components/NodeDetailsTable/NodeDetailsTable').then(m => m.NodeDetailsTable), { label: 'the Node Inspector' }),
  { ssr: false, loading: ViewLoading },
))

export const JsReconTable = memo(dynamic(
  () => loadChunk(() => import('./components/JsReconTable/JsReconTable').then(m => m.JsReconTable), { label: 'JS Recon' }),
  { ssr: false, loading: ViewLoading },
))

export const KillChainTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/KillChainTable').then(m => m.KillChainTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const BlastRadiusTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/BlastRadiusTable').then(m => m.BlastRadiusTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const TakeoverTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/TakeoverTable').then(m => m.TakeoverTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const SecretsTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/SecretsTable').then(m => m.SecretsTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const NetInitAccessTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/NetInitAccessTable').then(m => m.NetInitAccessTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const GraphqlLedgerTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/GraphqlLedgerTable').then(m => m.GraphqlLedgerTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const WebInitAccessTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/WebInitAccessTable').then(m => m.WebInitAccessTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const ParamMatrixTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/ParamMatrixTable').then(m => m.ParamMatrixTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const SharedInfraTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/SharedInfraTable').then(m => m.SharedInfraTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const DnsEmailTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/DnsEmailTable').then(m => m.DnsEmailTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const ThreatIntelTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/ThreatIntelTable').then(m => m.ThreatIntelTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const JsDepSignalsTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/JsDepSignalsTable').then(m => m.JsDepSignalsTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const SupplyChainScaTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/SupplyChainScaTable').then(m => m.SupplyChainScaTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const DnsDriftTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/DnsDriftTable').then(m => m.DnsDriftTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const AiSurfaceTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/AiTables').then(m => m.AiSurfaceTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const AiRiskTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/AiTables').then(m => m.AiRiskTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const WebCachePoisonTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/WebCachePoisonTable').then(m => m.WebCachePoisonTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const RouteExposureTable = memo(dynamic(
  () => loadChunk(() => import('./components/RedZoneTables/RouteExposureTable').then(m => m.RouteExposureTable), { label: 'this table' }),
  { ssr: false, loading: ViewLoading },
))

export const ReconDeltaTable = memo(dynamic(
  () => loadChunk(() => import('./components/ReconDelta/ReconDeltaTable').then(m => m.ReconDeltaTable), { label: 'Recon Delta' }),
  { ssr: false, loading: ViewLoading },
))

export const TriageTable = memo(dynamic(
  () => loadChunk(() => import('./components/Triage/TriageTable').then(m => m.TriageTable), { label: 'the Priority Board' }),
  { ssr: false, loading: ViewLoading },
))

export const MutedNodesTable = memo(dynamic(
  () => loadChunk(() => import('./components/MutedNodes/MutedNodesTable').then(m => m.MutedNodesTable), { label: 'Muted Nodes' }),
  { ssr: false, loading: ViewLoading },
))

export const NodeFiltersView = memo(dynamic(
  () => loadChunk(() => import('./components/NodeFilters/NodeFiltersView').then(m => m.NodeFiltersView), { label: 'Mute Rules' }),
  { ssr: false, loading: ViewLoading },
))

export const ScanScheduleTable = memo(dynamic(
  () => loadChunk(() => import('./components/ScanSchedule/ScanScheduleTable').then(m => m.ScanScheduleTable), { label: 'Scans' }),
  { ssr: false, loading: ViewLoading },
))

export const LiveSessionsView = memo(dynamic(
  () => loadChunk(() => import('./components/LiveSessionsView/LiveSessionsView').then(m => m.LiveSessionsView), { label: 'the sessions' }),
  { ssr: false, loading: ViewLoading },
))

export const KaliTerminal = memo(dynamic(
  () => loadChunk(() => import('./components/KaliTerminal/KaliTerminal').then(m => m.KaliTerminal), { label: 'the terminal' }),
  { ssr: false, loading: ViewLoading },
))

export const RoeViewer = memo(dynamic(
  () => loadChunk(() => import('./components/RoeViewer/RoeViewer').then(m => m.RoeViewer), { label: 'the Rules of Engagement' }),
  { ssr: false, loading: ViewLoading },
))

export const LogsView = memo(dynamic(
  () => loadChunk(() => import('./components/LogsView/LogsView').then(m => m.LogsView), { label: 'the logs' }),
  { ssr: false, loading: ViewLoading },
))
