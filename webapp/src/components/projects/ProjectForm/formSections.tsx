'use client'

/**
 * The form's sections, each memoized on the columns it reads (sliceMemo): a keystroke renders the
 * section it was typed in, not every section of the tab or every section of the workflow dialog.
 * ProjectForm's tabs and WorkflowNodeModal both draw them from here, so one component per section
 * serves both.
 */
import { sliceMemo } from './sliceMemo'
import { TargetSection as TargetRaw } from './sections/TargetSection'
import { AuthenticationSection as AuthenticationRaw } from './sections/AuthenticationSection'
import { ScanModulesSection as ScanModulesRaw } from './sections/ScanModulesSection'
import { NaabuSection as NaabuRaw } from './sections/NaabuSection'
import { MasscanSection as MasscanRaw } from './sections/MasscanSection'
import { NmapSection as NmapRaw } from './sections/NmapSection'
import { TlsxSection as TlsxRaw } from './sections/TlsxSection'
import { HttpxSection as HttpxRaw } from './sections/HttpxSection'
import { IpAttributionSection as IpAttributionRaw } from './sections/IpAttributionSection'
import { NucleiSection as NucleiRaw } from './sections/NucleiSection'
import { KatanaSection as KatanaRaw } from './sections/KatanaSection'
import { OpenApiSection as OpenApiRaw } from './sections/OpenApiSection'
import { ZapAjaxSpiderSection as ZapAjaxSpiderRaw } from './sections/ZapAjaxSpiderSection'
import { HakrawlerSection as HakrawlerRaw } from './sections/HakrawlerSection'
import { ResourceEnumAiSection as ResourceEnumAiRaw } from './sections/ResourceEnumAiSection'
import { AiSurfaceReconSection as AiSurfaceReconRaw } from './sections/AiSurfaceReconSection'
import { JsluiceSection as JsluiceRaw } from './sections/JsluiceSection'
import { FfufSection as FfufRaw } from './sections/FfufSection'
import { GauSection as GauRaw } from './sections/GauSection'
import { ParamSpiderSection as ParamSpiderRaw } from './sections/ParamSpiderSection'
import { KiterunnerSection as KiterunnerRaw } from './sections/KiterunnerSection'
import { ArjunSection as ArjunRaw } from './sections/ArjunSection'
import { CveLookupSection as CveLookupRaw } from './sections/CveLookupSection'
import { MitreSection as MitreRaw } from './sections/MitreSection'
import { SecurityChecksSection as SecurityChecksRaw } from './sections/SecurityChecksSection'
import { GithubSection as GithubRaw } from './sections/GithubSection'
import { SourceCodeSection as SourceCodeRaw } from './sections/SourceCodeSection'
import { TrufflehogSection as TrufflehogRaw } from './sections/TrufflehogSection'
import { SupplyChainReconSection as SupplyChainReconRaw } from './sections/SupplyChainReconSection'
import { SupplyChainScanSection as SupplyChainScanRaw } from './sections/SupplyChainScanSection'
import { AgentBehaviourSection as AgentBehaviourRaw } from './sections/AgentBehaviourSection'
import { AttackSkillsSection as AttackSkillsRaw } from './sections/AttackSkillsSection'
import { ShodanSection as ShodanRaw } from './sections/ShodanSection'
import { UrlscanSection as UrlscanRaw } from './sections/UrlscanSection'
import { SubdomainDiscoverySection as SubdomainDiscoveryRaw } from './sections/SubdomainDiscoverySection'
import { OriginDiscoverySection as OriginDiscoveryRaw } from './sections/OriginDiscoverySection'
import { ToolMatrixSection as ToolMatrixRaw } from './sections/ToolMatrixSection'
import { GvmScanSection as GvmScanRaw } from './sections/GvmScanSection'
import { CypherFixSettingsSection as CypherFixSettingsRaw } from './sections/CypherFixSettingsSection'
import { LoggingSection as LoggingRaw } from './sections/LoggingSection'
import { RoeSection as RoeRaw } from './sections/RoeSection'
import { OsintEnrichmentSection as OsintEnrichmentRaw } from './sections/OsintEnrichmentSection'
import { JsReconSection as JsReconRaw } from './sections/JsReconSection'
import { SerializedScanSection as SerializedScanRaw } from './sections/SerializedScanSection'
import { GraphqlScanSection as GraphqlScanRaw } from './sections/GraphqlScanSection'
import { TakeoverSection as TakeoverRaw } from './sections/TakeoverSection'
import { VhostSniSection as VhostSniRaw } from './sections/VhostSniSection'
import { WebCachePoisonSection as WebCachePoisonRaw } from './sections/WebCachePoisonSection'
import { RouteExposureSection as RouteExposureRaw } from './sections/RouteExposureSection'

export const TargetSection = sliceMemo(TargetRaw)
export const AuthenticationSection = sliceMemo(AuthenticationRaw)
export const ScanModulesSection = sliceMemo(ScanModulesRaw)
export const NaabuSection = sliceMemo(NaabuRaw)
export const MasscanSection = sliceMemo(MasscanRaw)
export const NmapSection = sliceMemo(NmapRaw)
export const TlsxSection = sliceMemo(TlsxRaw)
export const HttpxSection = sliceMemo(HttpxRaw)
export const IpAttributionSection = sliceMemo(IpAttributionRaw)
export const NucleiSection = sliceMemo(NucleiRaw)
export const KatanaSection = sliceMemo(KatanaRaw)
export const OpenApiSection = sliceMemo(OpenApiRaw)
export const ZapAjaxSpiderSection = sliceMemo(ZapAjaxSpiderRaw)
export const HakrawlerSection = sliceMemo(HakrawlerRaw)
export const ResourceEnumAiSection = sliceMemo(ResourceEnumAiRaw)
export const AiSurfaceReconSection = sliceMemo(AiSurfaceReconRaw)
export const JsluiceSection = sliceMemo(JsluiceRaw)
export const FfufSection = sliceMemo(FfufRaw)
export const GauSection = sliceMemo(GauRaw)
export const ParamSpiderSection = sliceMemo(ParamSpiderRaw)
export const KiterunnerSection = sliceMemo(KiterunnerRaw)
export const ArjunSection = sliceMemo(ArjunRaw)
export const CveLookupSection = sliceMemo(CveLookupRaw)
export const MitreSection = sliceMemo(MitreRaw)
export const SecurityChecksSection = sliceMemo(SecurityChecksRaw)
export const GithubSection = sliceMemo(GithubRaw)
export const SourceCodeSection = sliceMemo(SourceCodeRaw)
export const TrufflehogSection = sliceMemo(TrufflehogRaw)
export const SupplyChainReconSection = sliceMemo(SupplyChainReconRaw)
export const SupplyChainScanSection = sliceMemo(SupplyChainScanRaw)
export const AgentBehaviourSection = sliceMemo(AgentBehaviourRaw)
export const AttackSkillsSection = sliceMemo(AttackSkillsRaw)
export const ShodanSection = sliceMemo(ShodanRaw)
export const UrlscanSection = sliceMemo(UrlscanRaw)
export const SubdomainDiscoverySection = sliceMemo(SubdomainDiscoveryRaw)
export const OriginDiscoverySection = sliceMemo(OriginDiscoveryRaw)
export const ToolMatrixSection = sliceMemo(ToolMatrixRaw)
export const GvmScanSection = sliceMemo(GvmScanRaw)
export const CypherFixSettingsSection = sliceMemo(CypherFixSettingsRaw)
export const LoggingSection = sliceMemo(LoggingRaw)
export const RoeSection = sliceMemo(RoeRaw)
export const OsintEnrichmentSection = sliceMemo(OsintEnrichmentRaw)
export const JsReconSection = sliceMemo(JsReconRaw)
export const SerializedScanSection = sliceMemo(SerializedScanRaw)
export const GraphqlScanSection = sliceMemo(GraphqlScanRaw)
export const TakeoverSection = sliceMemo(TakeoverRaw)
export const VhostSniSection = sliceMemo(VhostSniRaw)
export const WebCachePoisonSection = sliceMemo(WebCachePoisonRaw)
export const RouteExposureSection = sliceMemo(RouteExposureRaw)
