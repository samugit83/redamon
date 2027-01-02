'use client'

/**
 * The form's sections, each memoized on the columns it reads (sliceMemo): a keystroke renders the
 * section it was typed in, not every section of the tab or every section of the workflow dialog.
 * ProjectForm's tabs and WorkflowNodeModal both draw them from here, so a section is one chunk for
 * both.
 *
 * Each is a chunk of its own, fetched when its tab or its node's dialog first shows it (P5-2): the
 * form's first paint carries only the Target & Modules sections, which the default tab and the new
 * project's first dialog draw. A chunk that does not load shows a Retry where the section would be
 * (loadChunk), never the page's error boundary.
 */
import type { ComponentType } from 'react'
import dynamic from 'next/dynamic'
import { loadChunk } from '@/components/ui/LazyChunk/LazyChunk'
import { sliceMemo } from './sliceMemo'
import styles from './ProjectForm.module.css'
import { TargetSection as TargetRaw } from './sections/TargetSection'
import { AuthenticationSection as AuthenticationRaw } from './sections/AuthenticationSection'
import { ScanModulesSection as ScanModulesRaw } from './sections/ScanModulesSection'

/** Each lazy section's code, by its export name. */
export const SECTION_LOADERS = {
  NaabuSection: () => import('./sections/NaabuSection').then(m => m.NaabuSection),
  MasscanSection: () => import('./sections/MasscanSection').then(m => m.MasscanSection),
  NmapSection: () => import('./sections/NmapSection').then(m => m.NmapSection),
  TlsxSection: () => import('./sections/TlsxSection').then(m => m.TlsxSection),
  HttpxSection: () => import('./sections/HttpxSection').then(m => m.HttpxSection),
  IpAttributionSection: () => import('./sections/IpAttributionSection').then(m => m.IpAttributionSection),
  NucleiSection: () => import('./sections/NucleiSection').then(m => m.NucleiSection),
  KatanaSection: () => import('./sections/KatanaSection').then(m => m.KatanaSection),
  OpenApiSection: () => import('./sections/OpenApiSection').then(m => m.OpenApiSection),
  ZapAjaxSpiderSection: () => import('./sections/ZapAjaxSpiderSection').then(m => m.ZapAjaxSpiderSection),
  HakrawlerSection: () => import('./sections/HakrawlerSection').then(m => m.HakrawlerSection),
  ResourceEnumAiSection: () => import('./sections/ResourceEnumAiSection').then(m => m.ResourceEnumAiSection),
  AiSurfaceReconSection: () => import('./sections/AiSurfaceReconSection').then(m => m.AiSurfaceReconSection),
  JsluiceSection: () => import('./sections/JsluiceSection').then(m => m.JsluiceSection),
  FfufSection: () => import('./sections/FfufSection').then(m => m.FfufSection),
  GauSection: () => import('./sections/GauSection').then(m => m.GauSection),
  ParamSpiderSection: () => import('./sections/ParamSpiderSection').then(m => m.ParamSpiderSection),
  KiterunnerSection: () => import('./sections/KiterunnerSection').then(m => m.KiterunnerSection),
  ArjunSection: () => import('./sections/ArjunSection').then(m => m.ArjunSection),
  CveLookupSection: () => import('./sections/CveLookupSection').then(m => m.CveLookupSection),
  MitreSection: () => import('./sections/MitreSection').then(m => m.MitreSection),
  SecurityChecksSection: () => import('./sections/SecurityChecksSection').then(m => m.SecurityChecksSection),
  GithubSection: () => import('./sections/GithubSection').then(m => m.GithubSection),
  SourceCodeSection: () => import('./sections/SourceCodeSection').then(m => m.SourceCodeSection),
  TrufflehogSection: () => import('./sections/TrufflehogSection').then(m => m.TrufflehogSection),
  SupplyChainReconSection: () => import('./sections/SupplyChainReconSection').then(m => m.SupplyChainReconSection),
  SupplyChainScanSection: () => import('./sections/SupplyChainScanSection').then(m => m.SupplyChainScanSection),
  AgentBehaviourSection: () => import('./sections/AgentBehaviourSection').then(m => m.AgentBehaviourSection),
  AttackSkillsSection: () => import('./sections/AttackSkillsSection').then(m => m.AttackSkillsSection),
  ShodanSection: () => import('./sections/ShodanSection').then(m => m.ShodanSection),
  UrlscanSection: () => import('./sections/UrlscanSection').then(m => m.UrlscanSection),
  SubdomainDiscoverySection: () => import('./sections/SubdomainDiscoverySection').then(m => m.SubdomainDiscoverySection),
  OriginDiscoverySection: () => import('./sections/OriginDiscoverySection').then(m => m.OriginDiscoverySection),
  ToolMatrixSection: () => import('./sections/ToolMatrixSection').then(m => m.ToolMatrixSection),
  GvmScanSection: () => import('./sections/GvmScanSection').then(m => m.GvmScanSection),
  CypherFixSettingsSection: () => import('./sections/CypherFixSettingsSection').then(m => m.CypherFixSettingsSection),
  LoggingSection: () => import('./sections/LoggingSection').then(m => m.LoggingSection),
  RoeSection: () => import('./sections/RoeSection').then(m => m.RoeSection),
  OsintEnrichmentSection: () => import('./sections/OsintEnrichmentSection').then(m => m.OsintEnrichmentSection),
  JsReconSection: () => import('./sections/JsReconSection').then(m => m.JsReconSection),
  SerializedScanSection: () => import('./sections/SerializedScanSection').then(m => m.SerializedScanSection),
  GraphqlScanSection: () => import('./sections/GraphqlScanSection').then(m => m.GraphqlScanSection),
  TakeoverSection: () => import('./sections/TakeoverSection').then(m => m.TakeoverSection),
  VhostSniSection: () => import('./sections/VhostSniSection').then(m => m.VhostSniSection),
  WebCachePoisonSection: () => import('./sections/WebCachePoisonSection').then(m => m.WebCachePoisonSection),
  RouteExposureSection: () => import('./sections/RouteExposureSection').then(m => m.RouteExposureSection),
  InjectionPointScanSection: () => import('./sections/InjectionPointScanSection').then(m => m.InjectionPointScanSection),
}

function SectionLoading() {
  return <div className={styles.sectionLoading}>Loading settings...</div>
}

function lazySection<P extends { data: object }>(load: () => Promise<ComponentType<P>>, label: string): ComponentType<P> {
  return sliceMemo(dynamic(() => loadChunk(load, { label }), { loading: SectionLoading }))
}

export const TargetSection = sliceMemo(TargetRaw)
export const AuthenticationSection = sliceMemo(AuthenticationRaw)
export const ScanModulesSection = sliceMemo(ScanModulesRaw)
export const NaabuSection = lazySection(SECTION_LOADERS.NaabuSection, 'the Naabu settings')
export const MasscanSection = lazySection(SECTION_LOADERS.MasscanSection, 'the Masscan settings')
export const NmapSection = lazySection(SECTION_LOADERS.NmapSection, 'the Nmap settings')
export const TlsxSection = lazySection(SECTION_LOADERS.TlsxSection, 'the TLSX settings')
export const HttpxSection = lazySection(SECTION_LOADERS.HttpxSection, 'the Httpx settings')
export const IpAttributionSection = lazySection(SECTION_LOADERS.IpAttributionSection, 'the IP Attribution settings')
export const NucleiSection = lazySection(SECTION_LOADERS.NucleiSection, 'the Nuclei settings')
export const KatanaSection = lazySection(SECTION_LOADERS.KatanaSection, 'the Katana settings')
export const OpenApiSection = lazySection(SECTION_LOADERS.OpenApiSection, 'the Open API settings')
export const ZapAjaxSpiderSection = lazySection(SECTION_LOADERS.ZapAjaxSpiderSection, 'the ZAP Ajax Spider settings')
export const HakrawlerSection = lazySection(SECTION_LOADERS.HakrawlerSection, 'the Hakrawler settings')
export const ResourceEnumAiSection = lazySection(SECTION_LOADERS.ResourceEnumAiSection, 'the Resource Enum AI settings')
export const AiSurfaceReconSection = lazySection(SECTION_LOADERS.AiSurfaceReconSection, 'the AI Surface Recon settings')
export const JsluiceSection = lazySection(SECTION_LOADERS.JsluiceSection, 'the Jsluice settings')
export const FfufSection = lazySection(SECTION_LOADERS.FfufSection, 'the FFuf settings')
export const GauSection = lazySection(SECTION_LOADERS.GauSection, 'the GAU settings')
export const ParamSpiderSection = lazySection(SECTION_LOADERS.ParamSpiderSection, 'the Param Spider settings')
export const KiterunnerSection = lazySection(SECTION_LOADERS.KiterunnerSection, 'the Kiterunner settings')
export const ArjunSection = lazySection(SECTION_LOADERS.ArjunSection, 'the Arjun settings')
export const CveLookupSection = lazySection(SECTION_LOADERS.CveLookupSection, 'the CVE Lookup settings')
export const MitreSection = lazySection(SECTION_LOADERS.MitreSection, 'the MITRE settings')
export const SecurityChecksSection = lazySection(SECTION_LOADERS.SecurityChecksSection, 'the Security Checks settings')
export const GithubSection = lazySection(SECTION_LOADERS.GithubSection, 'the GitHub settings')
export const SourceCodeSection = lazySection(SECTION_LOADERS.SourceCodeSection, 'the Source Code settings')
export const TrufflehogSection = lazySection(SECTION_LOADERS.TrufflehogSection, 'the Trufflehog settings')
export const SupplyChainReconSection = lazySection(SECTION_LOADERS.SupplyChainReconSection, 'the Supply Chain Recon settings')
export const SupplyChainScanSection = lazySection(SECTION_LOADERS.SupplyChainScanSection, 'the Supply Chain Scan settings')
export const AgentBehaviourSection = lazySection(SECTION_LOADERS.AgentBehaviourSection, 'the Agent Behaviour settings')
export const AttackSkillsSection = lazySection(SECTION_LOADERS.AttackSkillsSection, 'the Attack Skills settings')
export const ShodanSection = lazySection(SECTION_LOADERS.ShodanSection, 'the Shodan settings')
export const UrlscanSection = lazySection(SECTION_LOADERS.UrlscanSection, 'the URLScan settings')
export const SubdomainDiscoverySection = lazySection(SECTION_LOADERS.SubdomainDiscoverySection, 'the Subdomain Discovery settings')
export const OriginDiscoverySection = lazySection(SECTION_LOADERS.OriginDiscoverySection, 'the Origin Discovery settings')
export const ToolMatrixSection = lazySection(SECTION_LOADERS.ToolMatrixSection, 'the Tool Matrix settings')
export const GvmScanSection = lazySection(SECTION_LOADERS.GvmScanSection, 'the GVM Scan settings')
export const CypherFixSettingsSection = lazySection(SECTION_LOADERS.CypherFixSettingsSection, 'the CypherFix settings')
export const LoggingSection = lazySection(SECTION_LOADERS.LoggingSection, 'the Logging settings')
export const RoeSection = lazySection(SECTION_LOADERS.RoeSection, 'the RoE settings')
export const OsintEnrichmentSection = lazySection(SECTION_LOADERS.OsintEnrichmentSection, 'the OSINT Enrichment settings')
export const JsReconSection = lazySection(SECTION_LOADERS.JsReconSection, 'the JS Recon settings')
export const SerializedScanSection = lazySection(SECTION_LOADERS.SerializedScanSection, 'the Serialized Scan settings')
export const GraphqlScanSection = lazySection(SECTION_LOADERS.GraphqlScanSection, 'the GraphQL Scan settings')
export const TakeoverSection = lazySection(SECTION_LOADERS.TakeoverSection, 'the Takeover settings')
export const VhostSniSection = lazySection(SECTION_LOADERS.VhostSniSection, 'the VHost SNI settings')
export const WebCachePoisonSection = lazySection(SECTION_LOADERS.WebCachePoisonSection, 'the Web Cache Poison settings')
export const RouteExposureSection = lazySection(SECTION_LOADERS.RouteExposureSection, 'the Route Exposure settings')
export const InjectionPointScanSection = lazySection(SECTION_LOADERS.InjectionPointScanSection, 'the Injection Point Scan settings')
