import { z } from 'zod/v4'

// ---------------------------------------------------------------------------
// Zod schema covering every recon-pipeline parameter from the Prisma Project
// model.  All fields are optional (presets are Partial<ProjectFormData>).
// Unknown keys are stripped so the LLM cannot inject garbage.
// ---------------------------------------------------------------------------

const bool = z.boolean().optional()
const int = z.coerce.number().int().optional()
const float = z.coerce.number().optional()
const str = z.string().optional()
const strArr = z.array(z.string()).optional()
const intArr = z.array(z.coerce.number().int()).optional()

export const reconPresetSchema = z.object({
  // -- Global --
  scanModules: strArr,
  stealthMode: bool,
  aiInPipeline: bool,
  aiPipelineModel: str,
  // `updateGraphDb` is deliberately absent. Off, a scan still runs and still
  // reaches the target and writes nothing, so every later read says "nothing
  // found" where the truth is "nothing was written". A preset that turned it off
  // would produce a scan that looks clean rather than one that is.
  useBruteforceForSubdomains: bool,

  // -- WHOIS / DNS --
  whoisEnabled: bool,
  whoisMaxRetries: int,
  dnsEnabled: bool,
  dnsMaxRetries: int,
  dnsMaxWorkers: int,
  dnsRecordParallelism: bool,

  // -- Subdomain Discovery --
  subdomainDiscoveryEnabled: bool,
  // AI surface recon hooks inside domain_recon (TXT/NS hint annotation during DNS pass)
  domainReconAiTxtHintEnabled: bool,
  domainReconAiNsHintEnabled: bool,
  crtshEnabled: bool,
  crtshMaxResults: int,
  hackerTargetEnabled: bool,
  hackerTargetMaxResults: int,
  knockpyReconEnabled: bool,
  knockpyReconMaxResults: int,
  subfinderEnabled: bool,
  subfinderMaxResults: int,
  amassEnabled: bool,
  amassMaxResults: int,
  amassTimeout: int,
  amassActive: bool,
  amassBrute: bool,
  purednsEnabled: bool,
  purednsThreads: int,
  purednsRateLimit: int,
  purednsWildcardBatch: int,
  purednsSkipValidation: bool,

  // -- Port Scanning: Naabu --
  naabuEnabled: bool,
  naabuTopPorts: str,
  naabuCustomPorts: str,
  naabuRateLimit: int,
  naabuThreads: int,
  naabuTimeout: int,
  naabuRetries: int,
  naabuRunTimeout: int,
  naabuScanType: str,
  naabuExcludeCdn: bool,
  naabuDisplayCdn: bool,
  naabuSkipHostDiscovery: bool,
  naabuVerifyPorts: bool,
  naabuPassiveMode: bool,
  // AI surface recon - annotate AI-bearing ports on naabu output
  portScanAiPortCatalogEnabled: bool,

  // -- Port Scanning: Masscan --
  masscanEnabled: bool,
  masscanTopPorts: str,
  masscanCustomPorts: str,
  masscanRate: int,
  masscanBanners: bool,
  masscanWait: int,
  masscanRetries: int,
  masscanExcludeTargets: str,
  // AI surface recon - same AI port catalogue applied to masscan output
  masscanAiPortCatalogEnabled: bool,

  // -- Port Scanning: Nmap --
  nmapEnabled: bool,
  nmapVersionDetection: bool,
  nmapScriptScan: bool,
  nmapTimingTemplate: str,
  nmapTimeout: int,
  nmapHostTimeout: int,
  nmapParallelism: int,
  // AI surface recon - regex nmap product/version strings against AI runtimes
  nmapAiVersionRegexEnabled: bool,

  // -- HTTP Probing: httpx --
  httpxEnabled: bool,
  httpxThreads: int,
  httpxTimeout: int,
  httpxRetries: int,
  httpxRateLimit: int,
  httpxFollowRedirects: bool,
  httpxMaxRedirects: int,
  httpxProbeStatusCode: bool,
  httpxProbeContentLength: bool,
  httpxProbeContentType: bool,
  httpxProbeTitle: bool,
  httpxProbeServer: bool,
  httpxProbeResponseTime: bool,
  httpxProbeWordCount: bool,
  httpxProbeLineCount: bool,
  httpxProbeTechDetect: bool,
  httpxProbeIp: bool,
  httpxProbeCname: bool,
  httpxProbeTlsInfo: bool,
  httpxProbeTlsGrab: bool,
  httpxProbeFavicon: bool,
  httpxProbeJarm: bool,
  httpxProbeHash: str,
  httpxIncludeResponse: bool,
  httpxIncludeResponseHeaders: bool,
  httpxJevPageType: bool,
  httpxProbeAsn: bool,
  httpxProbeCdn: bool,
  httpxPaths: strArr,
  httpxCustomHeaders: strArr,
  httpxMatchCodes: strArr,
  httpxFilterCodes: strArr,
  // AI surface recon - annotate captured response data against AI vendor catalogues
  httpProbeAiHeaderScanEnabled: bool,
  httpProbeAiFaviconHashEnabled: bool,
  httpProbeAiTitleDetectionEnabled: bool,
  httpProbeAiWappalyzerEnabled: bool,

  // -- IP attribution (shared edge / dedicated / unknown per IP) --
  ipAttributionEnabled: bool,
  ipAttributionTlsMaxProbes: int,

  // -- Wappalyzer --
  wappalyzerEnabled: bool,
  wappalyzerMinConfidence: int,
  wappalyzerRequireHtml: bool,
  wappalyzerAutoUpdate: bool,
  wappalyzerCacheTtlHours: int,

  // -- Banner Grabbing --
  bannerGrabEnabled: bool,
  bannerGrabTimeout: int,
  bannerGrabThreads: int,
  bannerGrabMaxLength: int,

  // -- Resource Enum AI Classifier (cross-cutting endpoint + parameter tagging) --
  resourceEnumAiClassifierEnabled: bool,
  resourceEnumAiPathClassifierEnabled: bool,
  resourceEnumAiRagPathFlagEnabled: bool,
  resourceEnumAiParamInjectableFlagEnabled: bool,
  resourceEnumJevToolHealth: bool,

  // -- AI Surface Recon (central module: active AI/LLM/MCP fingerprinting) --
  aiSurfaceReconEnabled: bool,
  aiSurfaceReconTimeout: int,
  aiSurfaceReconMaxWorkers: int,
  aiSurfaceReconUserAgent: str,
  aiSurfaceReconChatShapeProbeEnabled: bool,
  aiSurfaceReconMcpHandshakeEnabled: bool,
  aiSurfaceReconMcpListToolsEnabled: bool,
  aiSurfaceReconMcpYaraEnabled: bool,
  aiSurfaceReconOpenapiDiscoveryEnabled: bool,
  aiSurfaceReconModelListEnabled: bool,
  aiSurfaceReconVectorDbReadEnabled: bool,
  aiSurfaceReconJuliusProbePackEnabled: bool,
  aiSurfaceReconLatencyBaselineEnabled: bool,
  aiSurfaceReconProbePackVersion: str,

  // -- Web Crawling: Katana --
  katanaEnabled: bool,
  katanaDepth: int,
  katanaMaxUrls: int,
  katanaRateLimit: int,
  katanaTimeout: int,
  katanaJsCrawl: bool,
  katanaParamsOnly: bool,
  katanaExcludePatterns: strArr,
  katanaCustomHeaders: strArr,
  katanaParallelism: int,
  katanaConcurrency: int,

  // Project-specific source URLs and Authenticated Session credentials are intentionally
  // excluded from generated presets; presets may only tune non-secret controls.
  openapiEnabled: bool,
  openapiAutoDiscover: bool,
  openapiDiscoveryPaths: z.array(z.string()).max(200).optional(),
  openapiTimeout: z.number().int().min(1).max(60).optional(),
  openapiMaxDocuments: z.number().int().min(1).max(200).optional(),

  // -- Web Crawling: ZAP Ajax Spider --
  zapAjaxSpiderEnabled: bool,
  zapAjaxSpiderSeedMode: str,
  zapAjaxSpiderMaxDuration: int,
  zapAjaxSpiderMaxCrawlDepth: int,
  zapAjaxSpiderMaxCrawlStates: int,
  zapAjaxSpiderNumberOfBrowsers: int,
  zapAjaxSpiderBrowserId: str,
  zapAjaxSpiderEventWait: int,
  zapAjaxSpiderReloadWait: int,
  zapAjaxSpiderClickDefaultElems: bool,
  zapAjaxSpiderClickElemsOnce: bool,
  zapAjaxSpiderRandomInputs: bool,
  zapAjaxSpiderLogoutAvoidance: bool,
  zapAjaxSpiderScopeCheck: str,
  zapAjaxSpiderCustomHeaders: strArr,
  zapAjaxSpiderExcludePatterns: strArr,
  zapAjaxSpiderMaxUrls: int,
  zapAjaxSpiderParallelism: int,
  zapAjaxSpiderMaxSeeds: int,

  // -- Web Crawling: Hakrawler --
  hakrawlerEnabled: bool,
  hakrawlerDepth: int,
  hakrawlerThreads: int,
  hakrawlerTimeout: int,
  hakrawlerMaxUrls: int,
  hakrawlerIncludeSubs: bool,
  hakrawlerInsecure: bool,
  hakrawlerParallelism: int,
  hakrawlerJevSeedOrder: bool,

  // -- JS Analysis: jsluice --
  jsluiceEnabled: bool,
  jsluiceMaxFiles: int,
  jsluiceTimeout: int,
  jsluiceExtractUrls: bool,
  jsluiceExtractSecrets: bool,
  jsluiceConcurrency: int,
  jsluiceParallelism: int,
  jsluiceVerifyUrls: bool,
  jsluiceVerifyTimeout: int,
  jsluiceVerifyRateLimit: int,
  jsluiceVerifyThreads: int,
  jsluiceVerifyAcceptStatus: intArr,
  jsluiceExcludePatterns: strArr,

  // -- Supply Chain (malicious / vulnerable dependencies) --
  supplyChainReconEnabled: bool,
  supplyChainReconEcosystems: str,
  supplyChainReconDeepAnalysisEnabled: bool,
  // Six fields the catalog already documented but the schema would strip, so a
  // preset the model wrote naming them applied nothing and said nothing.
  supplyChainDeepAnalysisEnabled: bool,
  supplyChainOrgDeepAnalysisEnabled: bool,
  supplyChainTyposquatEnabled: bool,
  trufflehogEnabled: bool,
  githubMaxCommits: int,
  gauVerifyThreads: int,

  // -- Serialized object scan (passive, in-memory) --
  serializedScanEnabled: bool,
  serializedScanJevRank: bool,

  // -- JS Analysis: JS Recon --
  jsReconEnabled: bool,
  jsReconMaxFiles: int,
  jsReconTimeout: int,
  jsReconConcurrency: int,
  jsReconValidateKeys: bool,
  jsReconValidationTimeout: int,
  jsReconTrufflehogEnabled: bool,
  jsReconTrufflehogResults: strArr,
  jsReconExtractEndpoints: bool,
  jsReconValidateEndpoints: bool,
  jsReconEndpointAcceptStatus: intArr,
  jsReconEndpointCustomHeaders: strArr,
  jsReconEndpointConcurrency: int,
  jsReconRegexPatterns: bool,
  jsReconSourceMaps: bool,
  jsReconDependencyCheck: bool,
  jsReconDomSinks: bool,
  jsReconFrameworkDetect: bool,
  jsReconDevComments: bool,
  jsReconIncludeChunks: bool,
  jsReconIncludeFrameworkJs: bool,
  jsReconIncludeArchivedJs: bool,
  jsReconMinConfidence: str,
  jsReconAiSdkDetectionEnabled: bool,

  // -- GraphQL Security Scanner --
  graphqlSecurityEnabled: bool,
  graphqlIntrospectionTest: bool,
  graphqlTimeout: int,
  graphqlRateLimit: int,
  graphqlConcurrency: int,
  graphqlAuthType: str,
  graphqlAuthHeader: str,
  graphqlEndpoints: str,
  graphqlDepthLimit: int,
  graphqlRetryCount: int,
  graphqlRetryBackoff: float,
  graphqlVerifySsl: bool,

  // -- GraphQL Cop (external Docker-based misconfig scanner) --
  graphqlCopEnabled: bool,
  graphqlCopTimeout: int,
  graphqlCopForceScan: bool,
  graphqlCopDebug: bool,
  graphqlCopTestFieldSuggestions: bool,
  graphqlCopTestIntrospection: bool,
  graphqlCopTestGraphiql: bool,
  graphqlCopTestGetMethod: bool,
  graphqlCopTestAliasOverloading: bool,
  graphqlCopTestBatchQuery: bool,
  graphqlCopTestTraceMode: bool,
  graphqlCopTestDirectiveOverloading: bool,
  graphqlCopTestCircularIntrospection: bool,
  graphqlCopTestGetMutation: bool,
  graphqlCopTestPostCsrf: bool,
  graphqlCopTestUnhandledError: bool,

  // -- Directory Fuzzing: ffuf --
  ffufEnabled: bool,
  ffufWordlist: str,
  ffufThreads: int,
  ffufRate: int,
  ffufTimeout: int,
  ffufMaxTime: int,
  ffufMatchCodes: intArr,
  ffufFilterCodes: intArr,
  ffufFilterSize: str,
  ffufExtensions: strArr,
  ffufRecursion: bool,
  ffufRecursionDepth: int,
  ffufAutoCalibrate: bool,
  ffufFollowRedirects: bool,
  ffufSmartFuzz: bool,
  ffufSmartFuzzMaxBasePaths: int,
  ffufParallelism: int,
  ffufAiExtensions: bool,
  ffufAiUseJev: bool,
  ffufJevBasePaths: bool,

  // -- Parameter Discovery: Arjun --
  arjunEnabled: bool,
  arjunThreads: int,
  arjunTimeout: int,
  arjunScanTimeout: int,
  arjunMethods: strArr,
  arjunMaxEndpoints: int,
  arjunChunkSize: int,
  arjunRateLimit: int,
  arjunStable: bool,
  arjunPassive: bool,
  arjunDisableRedirects: bool,

  // -- Passive URL Discovery: GAU --
  gauEnabled: bool,
  gauProviders: strArr,
  gauMaxUrls: int,
  gauTimeout: int,
  gauThreads: int,
  gauBlacklistExtensions: strArr,
  gauVerbose: bool,
  gauVerifyUrls: bool,
  gauDetectMethods: bool,
  gauFilterDeadEndpoints: bool,
  gauWorkers: int,

  // -- ParamSpider --
  paramspiderEnabled: bool,
  paramspiderTimeout: int,
  paramspiderWorkers: int,

  // -- API Discovery: Kiterunner --
  kiterunnerEnabled: bool,
  kiterunnerWordlists: strArr,
  kiterunnerRateLimit: int,
  kiterunnerConnections: int,
  kiterunnerTimeout: int,
  kiterunnerScanTimeout: int,
  kiterunnerThreads: int,
  kiterunnerDetectMethods: bool,
  kiterunnerMethodDetectionMode: str,
  kiterunnerBruteforceMethods: strArr,
  kiterunnerParallelism: int,

  // -- Vulnerability Scanning: Nuclei --
  nucleiEnabled: bool,
  nucleiSeverity: strArr,
  nucleiTemplates: strArr,
  nucleiExcludeTemplates: strArr,
  nucleiCustomTemplates: strArr,
  nucleiRateLimit: int,
  nucleiBulkSize: int,
  nucleiConcurrency: int,
  nucleiTimeout: int,
  nucleiRetries: int,
  nucleiMaxRuntime: int,
  nucleiMaxHostError: int,
  nucleiTags: strArr,
  nucleiExcludeTags: strArr,
  nucleiDastMode: bool,
  nucleiAutoUpdateTemplates: bool,
  nucleiNewTemplatesOnly: bool,
  nucleiHeadless: bool,
  nucleiSystemResolvers: bool,
  nucleiFollowRedirects: bool,
  nucleiMaxRedirects: int,
  nucleiScanAllIps: bool,
  nucleiInteractsh: bool,
  nucleiAiTags: bool,
  nucleiTagsAiUseJev: bool,
  nucleiAiResponseFilter: bool,

  // -- Subdomain Takeover --
  subdomainTakeoverEnabled: bool,
  subjackEnabled: bool,
  subjackThreads: int,
  subjackTimeout: int,
  subjackSsl: bool,
  subjackAll: bool,
  subjackCheckNs: bool,
  subjackCheckAr: bool,
  subjackCheckMail: bool,
  subjackRunTimeout: int,
  nucleiTakeoversEnabled: bool,
  nucleiTakeoverRunTimeout: int,
  takeoverSeverity: strArr,
  takeoverConfidenceThreshold: int,
  takeoverRateLimit: int,
  takeoverManualReviewAutoPublish: bool,
  takeoverCertValidationEnabled: bool,
  takeoverAiClassifier: bool,
  takeoverAiUseJev: bool,
  baddnsEnabled: bool,
  baddnsModules: strArr,
  baddnsNameservers: strArr,
  baddnsRunTimeout: int,

  // -- VHost & SNI Enumeration --
  vhostSniEnabled: bool,
  vhostSniTimeout: int,
  vhostSniConcurrency: int,
  vhostSniBaselineSizeTolerance: int,
  vhostSniTestL7: bool,
  vhostSniTestL4: bool,
  vhostSniInjectDiscovered: bool,
  vhostSniUseDefaultWordlist: bool,
  vhostSniUseGraphCandidates: bool,
  vhostSniMaxCandidatesPerIp: int,

  // -- tlsx TLS Certificate Grab --
  tlsxEnabled: bool,
  tlsxScanMode: str,
  tlsxConcurrency: int,
  tlsxTimeout: int,
  tlsxRunTimeout: int,
  tlsxRetries: int,
  tlsxMaxInjectedHostnames: int,
  tlsxDelay: str,
  tlsxIncludeHttpPorts: bool,
  tlsxInjectHostnames: bool,
  tlsxRevPtrSni: bool,
  tlsxMaxHostnamesPerIp: int,
  tlsxProbeJarm: bool,
  tlsxVersionEnum: bool,
  tlsxCipherEnum: bool,
  tlsxCipherConcurrency: int,
  tlsxMaxTargets: int,

  webCachePoisonEnabled: bool,
  webCachePoisonScanProfile: str,
  webCachePoisonTimeout: int,
  webCachePoisonTimeoutPerReq: int,
  webCachePoisonConcurrency: int,
  webCachePoisonConfirmWorkers: int,
  webCachePoisonMaxRpsPerHost: float,
  webCachePoisonMinConfidence: float,
  webCachePoisonAllowFrameworkPacks: bool,
  webCachePoisonAllowDeception: bool,
  webCachePoisonAllowCpdos: bool,
  webCachePoisonCrossVantage: bool,
  webCachePoisonCacheHeader: str,
  webCachePoisonCacheBusterParam: str,
  webCachePoisonVerifySsl: bool,
  webCachePoisonBehavioralOracle: bool,
  webCachePoisonBehavioralDelay: float,
  webCachePoisonDifferential: bool,
  routeExposureEnabled: bool,
  routeExposureMaxRps: float,
  routeExposureWorkers: int,
  routeExposureTimeout: int,
  routeExposureMaxRoutesPerHost: int,
  routeExposureMaxRoutesTotal: int,
  routeExposureSeedPaths: bool,
  routeExposureVcsFiles: bool,
  routeExposureBackupFiles: bool,
  routeExposureVersionVariants: bool,
  routeExposureCompareLoggedIn: bool,
  routeExposurePiiDetection: bool,
  routeExposureSiblings: bool,
  routeExposureFrameworkSeeds: bool,
  routeExposureFollowCatalogs: bool,
  routeExposureGitWalk: bool,
  routeExposureCrossHost: bool,
  routeExposureCorsRider: bool,
  routeExposureCacheRider: bool,
  routeExposureJevRank: bool,
  routeExposureJevWallCheck: bool,
  routeExposureJevAssess: bool,
  injectionPointScanEnabled: bool,
  injectionPointScanProbeUrlFields: bool,
  injectionPointScanProbeBodyFields: bool,
  injectionPointScanProbeNames: bool,
  injectionPointScanUseLogin: bool,
  injectionPointScanQuery: bool,
  injectionPointScanLdap: bool,
  injectionPointScanTemplate: bool,
  injectionPointScanNosql: bool,
  injectionPointScanRedirect: bool,
  injectionPointScanSoap: bool,
  injectionPointScanJevRank: bool,
  injectionPointScanJevErrors: bool,
  injectionPointScanJevSsrf: bool,
  injectionPointScanMaxRps: float,
  injectionPointScanWorkers: int,
  injectionPointScanTimeout: int,
  injectionPointScanMaxFieldsPerHost: int,
  injectionPointScanMaxRequestsPerField: int,
  injectionPointScanMaxRequestsTotal: int,

  // -- CVE Lookup --
  cveLookupEnabled: bool,
  cveLookupSource: str,
  cveLookupMaxCves: int,
  cveLookupMinCvss: float,

  // -- MITRE CWE/CAPEC --
  mitreEnabled: bool,
  mitreAutoUpdateDb: bool,
  mitreIncludeCwe: bool,
  mitreIncludeCapec: bool,
  mitreEnrichRecon: bool,
  mitreEnrichGvm: bool,
  mitreCacheTtlHours: int,

  // -- Security Checks --
  securityCheckEnabled: bool,
  securityCheckDirectIpHttp: bool,
  securityCheckDirectIpHttps: bool,
  securityCheckIpApiExposed: bool,
  securityCheckWafBypass: bool,
  wafAiClassifier: bool,
  wafAiUseJev: bool,
  securityCheckTlsExpiringSoon: bool,
  securityCheckTlsExpiryDays: int,
  securityCheckTlsExpired: bool,
  securityCheckTlsSelfSigned: bool,
  securityCheckTlsHostnameMismatch: bool,
  securityCheckTlsWeakVersion: bool,
  securityCheckTlsWeakCipher: bool,
  securityCheckTlsWildcardOverbroad: bool,
  securityCheckMissingReferrerPolicy: bool,
  securityCheckMissingPermissionsPolicy: bool,
  securityCheckMissingCoop: bool,
  securityCheckMissingCorp: bool,
  securityCheckMissingCoep: bool,
  securityCheckCacheControlMissing: bool,
  securityCheckLoginNoHttps: bool,
  securityCheckSessionNoSecure: bool,
  securityCheckSessionNoHttponly: bool,
  securityCheckBasicAuthNoTls: bool,
  securityCheckSpfMissing: bool,
  securityCheckDmarcMissing: bool,
  securityCheckDnssecMissing: bool,
  securityCheckZoneTransfer: bool,
  securityCheckAdminPortExposed: bool,
  securityCheckDatabaseExposed: bool,
  securityCheckRedisNoAuth: bool,
  securityCheckKubernetesApiExposed: bool,
  securityCheckSmtpOpenRelay: bool,
  securityCheckCspUnsafeInline: bool,
  securityCheckInsecureFormAction: bool,
  securityCheckNoRateLimiting: bool,
  securityCheckOpenConsoles: bool,
  securityCheckDebugPages: bool,
  securityCheckUnfinishedInstallers: bool,
  securityCheckDevServers: bool,
  securityCheckDirectoryListing: bool,
  securityCheckDefacedPages: bool,
  securityCheckTakeoverErrorPages: bool,
  securityCheckTestCertificates: bool,
  securityCheckTimeout: int,
  securityCheckMaxWorkers: int,

  // -- Origin-IP Discovery (CDN/WAF unmasking) --
  originDiscoveryEnabled: bool,
  originDiscoveryKeyless: bool,
  originDiscoveryScanners: bool,
  originDiscoveryPassiveDns: bool,
  originDiscoveryUrlscan: bool,
  originDiscoveryMaxCandidates: int,
  originDiscoveryMaxSearchCalls: int,
  originDiscoveryThreshold: int,
  originDiscoveryTimeout: int,
  originDiscoveryWorkers: int,

  // -- OSINT Enrichment --
  osintEnrichmentEnabled: bool,
  shodanEnabled: bool,
  shodanHostLookup: bool,
  shodanReverseDns: bool,
  shodanDomainDns: bool,
  shodanPassiveCves: bool,
  shodanWorkers: int,
  urlscanEnabled: bool,
  urlscanMaxResults: int,
  urlscanMaxSearches: int,
  urlscanInjectMaxAgeDays: int,
  urlscanMaxInjectedHosts: int,
  urlscanLeakedLinks: bool,
  urlscanSecretsInUrls: bool,
  urlscanSensitiveFiles: bool,
  urlscanDocumentLinks: bool,
  urlscanRedirectSearch: bool,
  urlscanTakeoverPages: bool,
  urlscanProblemPages: bool,
  censysEnabled: bool,
  fofaEnabled: bool,
  fofaMaxResults: int,
  otxEnabled: bool,
  netlasEnabled: bool,
  virusTotalEnabled: bool,
  zoomEyeEnabled: bool,
  zoomEyeMaxResults: int,
  criminalIpEnabled: bool,
  criminalIpWorkers: int,
  uncoverEnabled: bool,
  uncoverMaxResults: int,
  otxWorkers: int,
  virusTotalWorkers: int,
  censysWorkers: int,
  fofaWorkers: int,
  netlasWorkers: int,
  zoomEyeWorkers: int,
}).strip()

export type ReconPresetParams = z.infer<typeof reconPresetSchema>

// ---------------------------------------------------------------------------
// LLM system prompt parameter catalog.
// Embedded in the system message so the LLM knows what keys exist and how to
// set them.  Descriptions are intentionally terse to save tokens.
// ---------------------------------------------------------------------------

export const RECON_PARAMETER_CATALOG = `
## Scan Modules & Global
- scanModules: string[] - Pipeline phases to run. Values: "domain_discovery", "port_scan", "http_probe", "resource_enum", "vuln_scan". JS recon is not one of them: set jsReconEnabled, and keep resource_enum or http_probe on, since it analyzes the JS files those phases found
- stealthMode: boolean - Reduce scan aggressiveness and network noise
- aiInPipeline: boolean - Master toggle that enables AI-powered enhancements across all recon modules that support them. Cascades on/off to per-tool AI flags (ffufAiExtensions, nucleiAiTags, wafAiClassifier, nucleiAiResponseFilter, takeoverAiClassifier).
- aiPipelineModel: string - Model identifier for the AI hooks in recon (e.g. "claude-opus-4-6", "claude-haiku-4-5-20251001"). Independent of agentOpenaiModel.
- useBruteforceForSubdomains: boolean - Enable DNS brute-force for subdomain discovery

## WHOIS & DNS
- whoisEnabled: boolean - Run WHOIS lookups
- whoisMaxRetries: integer - Max WHOIS retries (default 6)
- dnsEnabled: boolean - Run DNS resolution
- dnsMaxRetries: integer - Max DNS retries (default 3)
- dnsMaxWorkers: integer - DNS resolution parallel workers
- dnsRecordParallelism: boolean - Query DNS record types in parallel

## Subdomain Discovery
- subdomainDiscoveryEnabled: boolean - Master switch for subdomain discovery
- domainReconAiTxtHintEnabled: boolean - Regex TXT/SPF/DKIM/DMARC records for AI vendor domains (anthropic.com, openai.com, huggingface.co, replicate.com, langchain.com, langfuse.com, …) and set Subdomain.ai_service_hint
- domainReconAiNsHintEnabled: boolean - Tag Subdomain.ai_service_hint="ai-hosting-candidate" when NS records point at AI-friendly hosts (Vercel, Netlify, Replit, Modal, HuggingFace Spaces). Weak signal; never overrides a TXT hint.
- crtshEnabled: boolean - Query crt.sh certificate transparency
- crtshMaxResults: integer
- hackerTargetEnabled: boolean - Query HackerTarget
- hackerTargetMaxResults: integer
- knockpyReconEnabled: boolean - Run Knockpy
- knockpyReconMaxResults: integer
- subfinderEnabled: boolean - Run Subfinder
- subfinderMaxResults: integer
- amassEnabled: boolean - Run Amass
- amassMaxResults: integer
- amassTimeout: integer - Amass timeout in MINUTES (default 10)
- amassActive: boolean - Amass active probing mode
- amassBrute: boolean - Amass DNS brute-force
- purednsEnabled: boolean - Run PureDNS wildcard filtering
- purednsThreads: integer
- purednsRateLimit: integer
- purednsWildcardBatch: integer - Wildcard filtering batch size
- purednsSkipValidation: boolean

## Port Scanning - Naabu
- naabuEnabled: boolean - Run Naabu port scanner
- naabuTopPorts: string - Top N ports, e.g. "1000"
- naabuCustomPorts: string - Custom port list, e.g. "80,443,8080"
- naabuRateLimit: integer - Packets per second
- naabuThreads: integer
- naabuTimeout: integer - Timeout in milliseconds
- naabuRetries: integer
- naabuRunTimeout: integer - Wall-clock cap on the whole naabu run in seconds. Default 1800.
- naabuScanType: string - "s" (SYN) or "c" (connect)
- naabuExcludeCdn: boolean - Skip CDN IPs
- naabuDisplayCdn: boolean - Show CDN info
- naabuSkipHostDiscovery: boolean
- naabuVerifyPorts: boolean
- naabuPassiveMode: boolean - Use Shodan InternetDB instead of active scan
- portScanAiPortCatalogEnabled: boolean - Annotate AI-bearing ports (Ollama 11434, Qdrant 6333, Open WebUI 8080, vLLM, LiteLLM, Triton, Milvus, …) on naabu output and MERGE Technology(category=ai-*) nodes

## Port Scanning - Masscan
- masscanEnabled: boolean - Run Masscan
- masscanTopPorts: string
- masscanCustomPorts: string
- masscanRate: integer - Packets per second
- masscanBanners: boolean - Grab banners
- masscanWait: integer - Wait time in seconds
- masscanRetries: integer
- masscanExcludeTargets: string - Comma-separated targets to exclude
- masscanAiPortCatalogEnabled: boolean - Same AI port catalogue applied to masscan output (uses the same catalogue as portScanAiPortCatalogEnabled)

## Port Scanning - Nmap
- nmapEnabled: boolean - Run Nmap service detection
- nmapVersionDetection: boolean - Detect service versions
- nmapScriptScan: boolean - Run NSE vuln scripts
- nmapTimingTemplate: string - "T0" to "T5"
- nmapTimeout: integer - Timeout in seconds
- nmapHostTimeout: integer - Per-host timeout in seconds
- nmapParallelism: integer - IPs scanned concurrently by Nmap
- nmapAiVersionRegexEnabled: boolean - Regex nmap product/version strings against AI runtimes (Ollama, vLLM, LiteLLM, TGI, Triton, llama.cpp) and set Service.ai_runtime_version

## HTTP Probing - httpx
- httpxEnabled: boolean - Run httpx HTTP prober
- httpxThreads: integer
- httpxTimeout: integer - Seconds
- httpxRetries: integer
- httpxRateLimit: integer - Requests per second
- httpxFollowRedirects: boolean
- httpxMaxRedirects: integer
- httpxProbeStatusCode: boolean
- httpxProbeContentLength: boolean
- httpxProbeContentType: boolean
- httpxProbeTitle: boolean - Extract page title
- httpxProbeServer: boolean - Extract server header
- httpxProbeResponseTime: boolean
- httpxProbeWordCount: boolean
- httpxProbeLineCount: boolean
- httpxProbeTechDetect: boolean - Fingerprint technologies
- httpxProbeIp: boolean
- httpxProbeCname: boolean
- httpxProbeTlsInfo: boolean
- httpxProbeTlsGrab: boolean
- httpxProbeFavicon: boolean
- httpxProbeJarm: boolean - JARM TLS fingerprint
- httpxProbeHash: string - Hash algo: "md5", "sha256", etc.
- httpxIncludeResponse: boolean - Store full response body
- httpxIncludeResponseHeaders: boolean
- httpxJevPageType: boolean - Label each probed URL (app, login_only, parked, default, placeholder, error) with TypeSafe AI Jev (jev-1.13.0). Only when aiInPipeline=true; needs a Jev provider selected for the project (jevProviderId). Jev's label is written onto the page's Endpoint in the graph (page_class) and changes nothing about what is scanned. Default false.
- httpxProbeAsn: boolean
- httpxProbeCdn: boolean
- httpxPaths: string[] - Additional URL paths to probe
- httpxCustomHeaders: string[] - Custom HTTP headers
- httpxMatchCodes: string[] - Only show responses with these status codes
- httpxFilterCodes: string[] - Hide responses with these status codes
- httpProbeAiHeaderScanEnabled: boolean - Regex captured response headers for AI runtime/framework/proxy/SDK-client markers (x-vllm-*, anthropic-ratelimit-*, x-langchain-*, x-litellm-*, cf-aig-*, x-mcp-*, …) and set BaseURL.is_ai_framework_detected / ai_framework_name
- httpProbeAiFaviconHashEnabled: boolean - Match captured favicon MMH3 hash against the AI frontend catalogue (Open WebUI, LibreChat, Flowise, Dify, Gradio, Streamlit, ComfyUI, …) and set BaseURL.ai_frontend_product_guess
- httpProbeAiTitleDetectionEnabled: boolean - Regex page title against AI frontend products; fills BaseURL.ai_frontend_product_guess when favicon hash is unknown
- httpProbeAiWappalyzerEnabled: boolean - Local Wappalyzer fingerprint additions for AI frameworks (LangChain JS marker, vLLM cookie, TGI route, …); rides existing Wappalyzer pass

## IP Attribution
- ipAttributionEnabled: boolean - After the HTTP probe, tag every IP shared_edge (a CDN edge serving many tenants), dedicated (its default certificate covers a target domain) or unknown. Vhost/SNI, origin discovery, the Shodan/Netlas CVE writers and the Priority Board read the tag. Keep true; it costs one TLS handshake per IP with 443 open
- ipAttributionTlsMaxProbes: integer - 0-5000. Most TLS handshakes without SNI per scan, one per IP with 443 open, paced at the engagement rate ceiling. 0 means no handshake (the tag then uses only CDN signals already collected); stealth presets should use 0

## Technology Fingerprinting - Wappalyzer
- wappalyzerEnabled: boolean
- wappalyzerMinConfidence: integer - 0-100
- wappalyzerRequireHtml: boolean
- wappalyzerAutoUpdate: boolean
- wappalyzerCacheTtlHours: integer

## Banner Grabbing
- bannerGrabEnabled: boolean
- bannerGrabTimeout: integer - Seconds
- bannerGrabThreads: integer
- bannerGrabMaxLength: integer

## Resource Enum AI Classifier
- resourceEnumAiClassifierEnabled: boolean - Master toggle for the cross-cutting AI endpoint + parameter classifier that runs after the URL discovery tools (Katana, Hakrawler, GAU, FFuf, ParamSpider, Arjun, Kiterunner, jsluice). Pure regex, no extra traffic.
- resourceEnumAiPathClassifierEnabled: boolean - Stamp Endpoint.ai_interface_type by matching path against the LLM/completion/embedding/tool-call/SSE/MCP/GraphQL catalogue (OpenAI /v1/chat/completions, Anthropic /v1/messages, Ollama /api/chat, Gemini :generateContent, MCP /mcp, LangServe /stream, etc.)
- resourceEnumAiRagPathFlagEnabled: boolean - Stamp Endpoint.is_ai_rag_ingest=true for known RAG paths (OpenAI Vector Stores, Pinecone /vectors/upsert, Weaviate /v1/objects, Qdrant /collections/.../points). Ambiguous paths (/upload, /search, /query) only fire when parent BaseURL is AI-tagged.
- resourceEnumAiParamInjectableFlagEnabled: boolean - Stamp Parameter.is_ai_prompt_injectable=true on AI-classified endpoints when the parameter name matches the prompt-injection catalogue (prompt, messages, system, contents, inputs, arguments, etc.)
- resourceEnumJevToolHealth: boolean - Ask TypeSafe AI Jev (jev-1.13.0) whether a collection tool's empty result with unexplained error output was a transient failure. Only when aiInPipeline=true; needs a Jev provider selected for the project (jevProviderId). The verdict is kept in the recon output next to the coverage gap; no tool is re-run. Default false.

## AI Surface Recon (central module, ACTIVE)
- aiSurfaceReconEnabled: boolean - Master toggle. Active protocol-aware AI/LLM/MCP fingerprinting that runs after resource_enum. Benign shape-probes only (1-token chat ping, MCP handshake, read-only GETs) against hosts already showing an AI signal.
- aiSurfaceReconTimeout: number - Per-probe HTTP timeout in seconds (default 10).
- aiSurfaceReconMaxWorkers: number - Per-host probe concurrency (default 5; stealth halves to 2).
- aiSurfaceReconUserAgent: string - User-Agent sent on every probe.
- aiSurfaceReconChatShapeProbeEnabled: boolean - POST a 1-token ping to candidate chat paths and classify the response shape; confirms Endpoint.ai_interface_type + streaming.
- aiSurfaceReconMcpHandshakeEnabled: boolean - Run the MCP initialize handshake (Streamable HTTP + legacy SSE); capture server/version/protocol/capabilities/auth.
- aiSurfaceReconMcpListToolsEnabled: boolean - Enumerate MCP tools/resources/prompts; create a Parameter per tool arg. Off in stealth.
- aiSurfaceReconMcpYaraEnabled: boolean - Static YARA scan of MCP tool descriptions/schemas/instructions for tool poisoning / prompt injection / exfiltration; writes Vulnerability nodes.
- aiSurfaceReconOpenapiDiscoveryEnabled: boolean - Fetch + parse openapi.json / ai-plugin.json to extract tool schemas and capability flags; sets ai_tool_schema_ref, ai_supports_tools/vision/streaming, ai_tool_arg_path.
- aiSurfaceReconModelListEnabled: boolean - Read /v1/models and /api/tags to guess the model family (gpt/claude/llama/...). Sets Endpoint.ai_model_family_guess.
- aiSurfaceReconVectorDbReadEnabled: boolean - One benign read to candidate vector-DB ports (Chroma/Qdrant/Weaviate/Milvus) to confirm Technology(category=ai-vector-db). Off in stealth.
- aiSurfaceReconJuliusProbePackEnabled: boolean - Run the vendored Julius HTTP fingerprint packs to identify AI service software and promote a Technology node.
- aiSurfaceReconLatencyBaselineEnabled: boolean - Record p50 latency of the chat ping on each LLM endpoint (Endpoint.ai_latency_p50_ms).
- aiSurfaceReconProbePackVersion: string - Pinned probe-pack identifier recorded on every annotation (default "latest").

## Web Crawling - Katana
- katanaEnabled: boolean - Run Katana web crawler
- katanaDepth: integer - Crawl depth
- katanaMaxUrls: integer - Max URLs to crawl
- katanaRateLimit: integer
- katanaTimeout: integer - Seconds
- katanaJsCrawl: boolean - Crawl JS files
- katanaParamsOnly: boolean - Only extract parameterized URLs
- katanaExcludePatterns: string[] - Regex patterns to exclude from crawling
- katanaCustomHeaders: string[] - Custom HTTP headers for crawler
- katanaParallelism: integer - Targets crawled simultaneously
- katanaConcurrency: integer - Concurrent fetchers per target

## OpenAPI Ingestion
- openapiEnabled: boolean - Import supported in-scope operations from OpenAPI documents
- openapiAutoDiscover: boolean - Discover documents from crawl results and bounded common paths
- openapiDiscoveryPaths: string[] - Paths probed for specification documents during auto-discovery
- openapiTimeout: integer - Per-document fetch timeout in seconds (1-60)
- openapiMaxDocuments: integer - Maximum specification documents to import (1-200)
OpenAPI source URLs and the project Authenticated Session profile are project-specific and may contain credentials, so they must never appear in generated presets.

## Web Crawling - ZAP Ajax Spider
- zapAjaxSpiderEnabled: boolean - Enable browser-driven Ajax Spider crawling for modern SPAs and authenticated apps
- zapAjaxSpiderSeedMode: string - "base_urls" or "base_urls_and_endpoints" seed selection
- zapAjaxSpiderMaxDuration: integer - Max Ajax Spider duration per seed in minutes
- zapAjaxSpiderMaxCrawlDepth: integer - Max crawl depth per seed
- zapAjaxSpiderMaxCrawlStates: integer - Max crawl states, or 0 for unlimited
- zapAjaxSpiderNumberOfBrowsers: integer - Browser instances used by Ajax Spider
- zapAjaxSpiderBrowserId: string - ZAP browser id, such as "firefox-headless"
- zapAjaxSpiderEventWait: integer - Event wait time in milliseconds
- zapAjaxSpiderReloadWait: integer - Reload wait time in milliseconds
- zapAjaxSpiderClickDefaultElems: boolean - Click default clickable elements
- zapAjaxSpiderClickElemsOnce: boolean - Click each element only once
- zapAjaxSpiderRandomInputs: boolean - Fill inputs with random values
- zapAjaxSpiderLogoutAvoidance: boolean - Avoid actions likely to log out
- zapAjaxSpiderScopeCheck: string - Ajax Spider scope check mode
- zapAjaxSpiderCustomHeaders: string[] - Header/cookie lines for authenticated crawling
- zapAjaxSpiderExcludePatterns: string[] - Regex patterns to exclude from Ajax crawling
- zapAjaxSpiderMaxUrls: integer - Max in-scope URLs to ingest
- zapAjaxSpiderParallelism: integer - Seeds crawled simultaneously
- zapAjaxSpiderMaxSeeds: integer - Max seed URLs crawled per run (each is a full browser crawl), picked round-robin by host

## Web Crawling - Hakrawler
- hakrawlerEnabled: boolean
- hakrawlerDepth: integer
- hakrawlerThreads: integer
- hakrawlerTimeout: integer - Seconds
- hakrawlerMaxUrls: integer
- hakrawlerIncludeSubs: boolean - Include subdomains
- hakrawlerInsecure: boolean - Skip TLS verification
- hakrawlerParallelism: integer - Parallel crawler instances
- hakrawlerJevSeedOrder: boolean - Order Hakrawler's seeds by a TypeSafe AI Jev (jev-1.13.0) score per host instead of alphabetically. Only when aiInPipeline=true; needs a Jev provider selected for the project (jevProviderId). Ordering only: Hakrawler crawls the hosts Jev ranks highest first. Default false.

## JavaScript Analysis - jsluice
- jsluiceEnabled: boolean - Run jsluice JS analyzer (active tool, sends HTTP requests)
- jsluiceMaxFiles: integer
- jsluiceTimeout: integer - Seconds
- jsluiceExtractUrls: boolean
- jsluiceExtractSecrets: boolean
- jsluiceConcurrency: integer
- jsluiceParallelism: integer - Base URLs analyzed in parallel
- jsluiceVerifyUrls: boolean - After extraction, run extracted URLs through httpx and a deny-list filter so only live, non-asset URLs reach the graph. Disable to keep all extracted URLs (legacy behavior).
- jsluiceVerifyTimeout: integer - Per-request httpx timeout in seconds
- jsluiceVerifyRateLimit: integer - Max probe requests per second
- jsluiceVerifyThreads: integer - httpx worker threads
- jsluiceVerifyAcceptStatus: integer[] - HTTP status codes treated as "live" by the verifier
- jsluiceExcludePatterns: string[] - Deny-list patterns. Extensions like ".js" match the path suffix only; everything else is a substring match against the URL path and query.

## Supply Chain (malicious / vulnerable dependencies)
- supplyChainReconEnabled: boolean - Harvest the package set the live target serves (source maps, imports, detected technologies) and verdict it against the OFFLINE OSV database. Writes Package / MalPackageFinding nodes. Fully passive and offline: it re-uses data JS Recon already downloaded and sends NO extra traffic to the target, so it is safe even in stealth/passive presets. Best paired with jsReconEnabled + jsReconSourceMaps (source-map mining is the richest source); without JS Recon it still maps detected technologies to packages.
- supplyChainReconEcosystems: string - Comma-separated OSV ecosystems to report (default "npm"). Matched EXACTLY against the harvested package ecosystem, so use these names verbatim, case included: npm, PyPI, Go, Maven, crates.io, Packagist, RubyGems, NuGet. Empty string means no filter (report every ecosystem)
- supplyChainReconDeepAnalysisEnabled: boolean - GuardDog behavioural analysis of flagged packages. Downloads untrusted tarballs, so keep false unless explicitly requested
- supplyChainTyposquatEnabled: boolean - Flag harvested package names one or two characters away from a popular package without being it. Off by default: near-miss matching produces false positives. The exact-match check against known-bad names always runs and is unaffected by this switch

## Serialized object scan (passive, in-memory)
- serializedScanEnabled: boolean - Scan the response headers, Set-Cookie and enumerated parameters the pipeline already holds for serialized-object signatures (native Java, polymorphic JSON/XML/YAML, PHP, Python pickle, .NET BinaryFormatter/ViewState, Ruby Marshal, Hessian). Passive and in-memory: no extra traffic, never deserializes. Writes info-severity :Vulnerability candidates the agent's deserialization skill confirms out of band. Best paired with the HTTP capture proxy (TrafficMind) so the agent has request-side traffic to confirm against. Good fit for web-app and API presets.
- serializedScanJevRank: boolean - Ask TypeSafe AI Jev (jev-1.13.0), per distinct flagged blob, which serialization format it is and how likely it is to be an attacker-reachable sink, to rank the serialized-object candidates for the agent. Only when aiInPipeline=true and serializedScanEnabled=true; needs a Jev provider selected for the project (jevProviderId). Annotates and ranks only: never drops a candidate. Default false.

## JavaScript Analysis - JS Recon (deep)
- jsReconEnabled: boolean - Run deep JS analysis. This flag alone switches it on (no scanModules entry); it reads the JS URLs from resource_enum and http_probe
- jsReconMaxFiles: integer
- jsReconTimeout: integer - Seconds
- jsReconConcurrency: integer
- jsReconValidateKeys: boolean - Validate discovered API keys
- jsReconValidationTimeout: integer
- jsReconTrufflehogEnabled: boolean - Also run TruffleHog (isolated container) over the analysed JS and merge its findings, one per key. It verifies keys with their providers only when jsReconValidateKeys is true; otherwise it has no network
- jsReconTrufflehogResults: string[] - Which TruffleHog-only keys to keep when keys are validated: any of "verified", "unknown", "unverified" (default all three)
- jsReconExtractEndpoints: boolean
- jsReconValidateEndpoints: boolean - Probe extracted endpoints and drop confirmed-dead ones before graph ingestion (default off)
- jsReconEndpointAcceptStatus: integer[] - HTTP status codes treated as live during endpoint verification
- jsReconEndpointCustomHeaders: string[] - Header lines used when verifying extracted endpoints
- jsReconEndpointConcurrency: integer - Parallel endpoint validation probes (default 10)
- jsReconRegexPatterns: boolean
- jsReconSourceMaps: boolean - Analyze source maps
- jsReconDependencyCheck: boolean
- jsReconDomSinks: boolean - Detect DOM XSS sinks
- jsReconFrameworkDetect: boolean
- jsReconDevComments: boolean - Extract developer comments
- jsReconIncludeChunks: boolean
- jsReconIncludeFrameworkJs: boolean
- jsReconIncludeArchivedJs: boolean
- jsReconMinConfidence: string - "low", "medium", "high"
- jsReconAiSdkDetectionEnabled: boolean - Adversarial AI Phase 6. Scan every harvested JS bundle for AI/LLM SDK imports (OpenAI, Anthropic, Gemini, LangChain, LlamaIndex, Vercel AI SDK, MCP, vector DBs), hard-coded provider keys (sk-, sk-ant-, hf_, lsv2_, gsk_, r8_, …), dangerouslyAllowBrowser opt-in, and AI-frontend product markers in async-loaded chunks the http_probe Wappalyzer pass cannot see. Writes JsReconFinding nodes with finding_type ai-sdk-client / ai-sdk-key-literal / ai-sdk-browser-allowed / ai-frontend-detected / ai-provider-url and enriches matching Secret nodes with ai_provider. Default true.

## GraphQL Security Scanner (Group 6 - active, sends introspection probes)
- graphqlSecurityEnabled: boolean - Master toggle for GraphQL scanning (default false)
- graphqlIntrospectionTest: boolean - Probe __schema to detect exposed introspection (default true)
- graphqlTimeout: integer - Per-endpoint request timeout in seconds (default 30)
- graphqlRateLimit: integer - Requests per second, capped by ROE_GLOBAL_MAX_RPS (default 10)
- graphqlConcurrency: integer - Parallel endpoint tests (default 5)
- graphqlAuthType: string - "", "bearer", "basic", "cookie", "custom"
- graphqlAuthHeader: string - Header name when graphqlAuthType = "custom"
- graphqlEndpoints: string - Comma-separated custom GraphQL endpoints (empty = auto-discover)
- graphqlDepthLimit: integer - Max introspection query nesting depth (default 10)
- graphqlRetryCount: integer - Retry attempts on network failure (default 3)
- graphqlRetryBackoff: number - Exponential backoff base seconds between retries (default 2.0)
- graphqlVerifySsl: boolean - Reject invalid / self-signed TLS certs (default true)

## GraphQL Cop (external Docker-based misconfig scanner - Phase 2)
- graphqlCopEnabled: boolean - Master toggle for graphql-cop (default false, opt-in)
- graphqlCopTimeout: integer - Per-endpoint timeout in seconds (default 120)
- graphqlCopForceScan: boolean - -f flag: scan even if endpoint doesn't look GraphQL-like
- graphqlCopDebug: boolean - -d flag: adds X-GraphQL-Cop-Test header per request
- graphqlCopTestFieldSuggestions: boolean - LOW info-leak check (default true)
- graphqlCopTestIntrospection: boolean - HIGH info-leak check (default false, dedupes with native scanner)
- graphqlCopTestGraphiql: boolean - LOW info-leak, detects GraphiQL/Playground UI (default true)
- graphqlCopTestGetMethod: boolean - MEDIUM CSRF, GET-method queries allowed (default true)
- graphqlCopTestAliasOverloading: boolean - HIGH DoS, 101-alias rate-limit bypass (default true, disabled in stealth)
- graphqlCopTestBatchQuery: boolean - HIGH DoS, array-based batch queries (default true, disabled in stealth)
- graphqlCopTestTraceMode: boolean - INFO, Apollo tracing extension disclosure (default true)
- graphqlCopTestDirectiveOverloading: boolean - HIGH DoS (default true, disabled in stealth)
- graphqlCopTestCircularIntrospection: boolean - HIGH DoS, deep nested introspection (default true, disabled in stealth)
- graphqlCopTestGetMutation: boolean - MEDIUM CSRF, GET-based mutations (default true)
- graphqlCopTestPostCsrf: boolean - MEDIUM CSRF, url-encoded POST (default true)
- graphqlCopTestUnhandledError: boolean - INFO info-leak, exception stack traces (default true)

## Directory Fuzzing - ffuf
- ffufEnabled: boolean - Run ffuf directory fuzzer
- ffufWordlist: string - Path to wordlist file
- ffufThreads: integer
- ffufRate: integer - Requests per second (0 = unlimited)
- ffufTimeout: integer - Seconds
- ffufMaxTime: integer - Max total time in seconds
- ffufMatchCodes: integer[] - HTTP status codes to match, e.g. [200, 301, 403]
- ffufFilterCodes: integer[] - HTTP status codes to filter out
- ffufFilterSize: string - Filter responses by size
- ffufExtensions: string[] - File extensions to fuzz, e.g. [".php", ".asp"]
- ffufRecursion: boolean
- ffufRecursionDepth: integer
- ffufAutoCalibrate: boolean
- ffufFollowRedirects: boolean
- ffufSmartFuzz: boolean
- ffufSmartFuzzMaxBasePaths: integer - Max crawler-discovered base paths smart fuzz runs the whole wordlist under, per target (1-50). Each one multiplies the request count
- ffufParallelism: integer - Targets fuzzed in parallel
- ffufAiExtensions: boolean - When true, FFuf file extensions are picked per-target by AI from response headers (requires aiInPipeline=true). The static ffufExtensions list is ignored.
- ffufAiUseJev: boolean - Engine for the FFuf extension picker: false uses the LLM in aiPipelineModel, true uses TypeSafe AI Jev (jev-1.13.0). Only when aiInPipeline=true; needs a Jev provider selected for the project (jevProviderId), else the hook uses its static fallback. Jev picks only from a fixed 40-extension catalog.
- ffufJevBasePaths: boolean - Rank the smart-fuzz base paths with TypeSafe AI Jev (jev-1.13.0) instead of the random pick, per discovered directory. Only when aiInPipeline=true; needs a Jev provider selected for the project (jevProviderId). Same number of paths either way; FFuf fuzzes the directories Jev ranks highest. Default false.

## Parameter Discovery - Arjun
- arjunEnabled: boolean - Run Arjun parameter discovery
- arjunThreads: integer
- arjunTimeout: integer - Seconds
- arjunScanTimeout: integer - Total scan timeout in seconds
- arjunMethods: string[] - HTTP methods: ["GET", "POST", "PUT", "DELETE", "PATCH"]
- arjunMaxEndpoints: integer
- arjunChunkSize: integer
- arjunRateLimit: integer - Requests per second (0 = unlimited)
- arjunPassive: boolean - Passive mode (no requests)
- arjunStable: boolean - Stability mode (slower but more reliable)
- arjunDisableRedirects: boolean - Disable following redirects

## Passive URL Discovery - GAU
- gauEnabled: boolean - Run GAU (GetAllUrls) archive lookup
- gauProviders: string[] - Sources: "wayback", "commoncrawl", "otx", "urlscan"
- gauMaxUrls: integer
- gauTimeout: integer - Seconds
- gauThreads: integer
- gauBlacklistExtensions: string[] - File extensions to skip, e.g. [".jpg", ".css"]
- gauVerbose: boolean
- gauVerifyUrls: boolean - Verify discovered URLs are alive
- gauVerifyThreads: integer - Concurrent threads used to verify discovered URLs. Only has an effect when gauVerifyUrls is true
- gauDetectMethods: boolean - Detect allowed HTTP methods
- gauFilterDeadEndpoints: boolean
- gauWorkers: integer - Parallel domain query workers

## ParamSpider
- paramspiderEnabled: boolean - Run ParamSpider passive parameter discovery
- paramspiderTimeout: integer - Seconds
- paramspiderWorkers: integer - Parallel domain workers

## API Discovery - Kiterunner
- kiterunnerEnabled: boolean - Run Kiterunner API endpoint discovery
- kiterunnerWordlists: string[] - Wordlists: "routes-small", "routes-large"
- kiterunnerRateLimit: integer
- kiterunnerConnections: integer
- kiterunnerTimeout: integer - Per-request timeout in seconds
- kiterunnerScanTimeout: integer - Total scan timeout in seconds
- kiterunnerThreads: integer
- kiterunnerDetectMethods: boolean
- kiterunnerMethodDetectionMode: string - "bruteforce"
- kiterunnerBruteforceMethods: string[] - ["GET", "POST", "PUT", "DELETE", "PATCH"]
- kiterunnerParallelism: integer - Wordlists processed in parallel

## Vulnerability Scanning - Nuclei
- nucleiEnabled: boolean - Run Nuclei vulnerability scanner
- nucleiSeverity: string[] - Severity filter: "critical", "high", "medium", "low"
- nucleiTemplates: string[] - Specific template paths to include
- nucleiExcludeTemplates: string[] - Template paths to exclude
- nucleiCustomTemplates: string[] - Custom template paths
- nucleiRateLimit: integer - Requests per second
- nucleiBulkSize: integer
- nucleiConcurrency: integer
- nucleiTimeout: integer - Seconds (per-request timeout)
- nucleiRetries: integer
- nucleiMaxRuntime: integer - Seconds; wall-clock cap per nuclei pass (default 24h)
- nucleiMaxHostError: integer - Stop probing a host after this many errors (-mhe)
- nucleiTags: string[] - Template tags to include
- nucleiExcludeTags: string[] - Template tags to exclude, e.g. ["dos", "fuzz"]
- nucleiDastMode: boolean - Dynamic testing mode
- nucleiAutoUpdateTemplates: boolean
- nucleiNewTemplatesOnly: boolean
- nucleiHeadless: boolean - Browser-based testing
- nucleiSystemResolvers: boolean
- nucleiFollowRedirects: boolean
- nucleiMaxRedirects: integer
- nucleiScanAllIps: boolean
- nucleiInteractsh: boolean - Out-of-band interaction detection
- nucleiAiTags: boolean - Use AI to prune the Nuclei tag list based on detected tech stack (requires aiInPipeline=true). Replaces the static nucleiTags list with a tech-aware subset chosen by the LLM at scan time. Default false.
- nucleiTagsAiUseJev: boolean - Engine for the Nuclei tag selector: false uses the LLM in aiPipelineModel, true uses TypeSafe AI Jev (jev-1.13.0). Only when aiInPipeline=true; needs a Jev provider selected for the project (jevProviderId), else the hook uses its static fallback.
- nucleiAiResponseFilter: boolean - Use AI to classify Nuclei response bodies as WAF/rate-limit block pages when the static keyword list misses (requires aiInPipeline=true). Augments is_false_positive(); kicks in only on suspicious status codes (403/406/418/429/503) so cost stays bounded. Default false.

## Subdomain Takeover (Subjack + Nuclei takeover templates)
- subdomainTakeoverEnabled: boolean - Master switch for the layered takeover scanner (default false)
- subjackEnabled: boolean - Run Subjack (DNS-first, Apache-2.0 Go binary). Default true.
- subjackThreads: integer - Subjack concurrent threads (default 10)
- subjackTimeout: integer - Subjack per-request timeout in seconds (default 30)
- subjackSsl: boolean - Force HTTPS probing for higher accuracy (default true)
- subjackAll: boolean - Test every URL, not just identified CNAMEs - slower (default false)
- subjackCheckNs: boolean - Detect NS takeovers (expired nameservers / dangling cloud DNS delegations)
- subjackCheckAr: boolean - Detect stale A records pointing to dead cloud IPs (manual review)
- subjackCheckMail: boolean - Check SPF include + MX takeovers
- subjackRunTimeout: integer - Hard wall clock for a full subjack run in seconds (default 900)
- nucleiTakeoversEnabled: boolean - Run Nuclei with -t http/takeovers/ -t dns/ against alive URLs (default true)
- nucleiTakeoverRunTimeout: integer - Hard wall clock for the takeover-only nuclei pass in seconds (default 1800)
- takeoverSeverity: string[] - Severity filter for Nuclei takeover templates (e.g. ["critical","high","medium"])
- takeoverConfidenceThreshold: integer - 0..100. Findings >= threshold+10 are confirmed, >= threshold are likely, otherwise manual_review
- takeoverRateLimit: integer - Nuclei requests/second for the takeover pass (default 50)
- takeoverManualReviewAutoPublish: boolean - Publish manual_review findings into the main Vulnerability stream (default false)
- takeoverCertValidationEnabled: boolean - Use certificate evidence (issuer/SAN/name-match) to score takeovers, incl. hosts with no CNAME. Reads httpx 443 certs (tlsx off) or more (tlsx on). Default true.
- takeoverAiClassifier: boolean - Use AI to disambiguate takeover findings from WAF "no host" block pages that match the same static fingerprint (requires aiInPipeline=true). For each finding the scanner probes the host, short-circuits on third-party vendor tokens, and otherwise asks the LLM to classify the body. AI-flagged collisions get score -40 (lands in manual_review). Default false.
- takeoverAiUseJev: boolean - Engine for the takeover disambiguator: false uses the LLM in aiPipelineModel, true uses TypeSafe AI Jev (jev-1.13.0). Only when aiInPipeline=true; needs a Jev provider selected for the project (jevProviderId), else the hook uses its static fallback.
- baddnsEnabled: boolean - Run the BadDNS sidecar (AGPL-3.0, isolated Docker container). Requires "docker compose --profile tools build baddns-scanner". Default false.
- baddnsModules: string[] - Subset of BadDNS modules to run. Valid: cname, ns, mx, txt, spf, dmarc, wildcard, nsec, references, zonetransfer. (MTA-STS exists in baddns 2.1.0 but is not CLI-addressable due to an upstream validator regex bug -- omit.) Default: ["cname","ns","mx","txt","spf"]
- baddnsNameservers: string[] - Optional custom DNS resolvers (e.g. ["1.1.1.1","8.8.8.8"]). Empty = system resolvers.
- baddnsRunTimeout: integer - Hard wall clock for the BadDNS pass in seconds. Default 1800.

## VHost & SNI Enumeration (curl-based hidden virtual host discovery)
- vhostSniEnabled: boolean - Master switch. Tests every (subdomain, IP, port) for hidden virtual hosts via L7 (HTTP Host header trick) and L4 (TLS SNI trick). Active scan, sends extra traffic to each target IP. Default false.
- vhostSniTimeout: integer - curl --connect-timeout per request in seconds (total budget per request is 3x). Default 3.
- vhostSniConcurrency: integer - Parallel curl probes per IP/port. Higher = faster, louder. Default 20.
- vhostSniBaselineSizeTolerance: integer - Body size deltas within this many bytes are not flagged (suppresses Set-Cookie / timestamp jitter). Default 50.
- vhostSniTestL7: boolean - Run the HTTP Host header trick (catches classic Apache/Nginx vhosts). Default true.
- vhostSniTestL4: boolean - Run the TLS SNI trick via curl --resolve (catches modern reverse proxies, k8s ingress, Cloudflare). Default true.
- vhostSniInjectDiscovered: boolean - When a hidden vhost is confirmed, create a BaseURL node so a follow-up partial recon (Katana, Nuclei) can scan it. Default true.
- vhostSniUseDefaultWordlist: boolean - Use the bundled vhost-common.txt wordlist (~2,300 admin/dev/staging/internal/modern-stack prefixes, expanded as {prefix}.{target_apex}). Default true.
- vhostSniUseGraphCandidates: boolean - Pull hostnames already known on each target IP (Subdomain, ExternalDomain, TLS SAN list, CNAME targets). In an IP-mode project they are the hostnames the run recorded on that IP (reverse DNS, certificates, passive DNS), never tried on a shared CDN edge IP, and none when Hostnames on target IPs is ip_only (forced off). Highest signal source. Default true.
- vhostSniMaxCandidatesPerIp: integer - Hard cap on candidates per IP to bound run time. Default 2000.
- tlsxEnabled: boolean - Master switch for the tlsx TLS certificate grab (GROUP 3.6). One TLS handshake per open non-HTTP port. Active but quiet; net-zero on the 5 SSL ports httpx already dials. Default TRUE. Passive/zero-packet presets MUST set this false.
- tlsxScanMode: string - TLS stack: ctls|ztls|openssl|auto. Default auto.
- tlsxConcurrency: integer - Concurrent TLS connections. Default 50 (tlsx's own default is 300).
- tlsxTimeout: integer - Per-handshake connect timeout in seconds. Default 5.
- tlsxRunTimeout: integer - Whole-container ceiling in seconds. Default 900.
- tlsxRetries: integer - Handshake retries. Default 1.
- tlsxMaxInjectedHostnames: integer - Cap on in-scope hostnames merged back into dns.subdomains as scan targets from certificate SANs and from JavaScript recon, applied to each source separately. Default 200.
- tlsxDelay: string - Optional -delay between connections (e.g. "200ms"); stealth only. Default "".
- tlsxIncludeHttpPorts: boolean - Also grab certs on HTTP/HTTPS ports httpx already covers (duplicate handshakes). Default false.
- tlsxInjectHostnames: boolean - Merge in-scope certificate SAN hostnames into dns.subdomains as new probe targets. Default true.
- tlsxRevPtrSni: boolean - Reverse-PTR to derive an SNI for bare IPs (extra DNS lookups). Forced off in every IP-mode project: a PTR name there is a recorded hostname, never an SNI. Default false.
- tlsxMaxHostnamesPerIp: integer - When one IP serves several known hostnames, how many to scan (each may present a different cert). Default 1.
- tlsxProbeJarm: boolean - Compute JARM + JA3 fingerprints (~10 extra handshakes per target, loud). Default false.
- tlsxVersionEnum: boolean - Enumerate every supported TLS version (extra connections per target). Default false.
- tlsxCipherEnum: boolean - Enumerate weak supported ciphers (extra connections per target). Default false.
- tlsxCipherConcurrency: integer - Per-target cipher-enum concurrency, only used when cipher enum is on. Default 10.
- tlsxMaxTargets: integer - Hard cap on ip:port pairs tlsx scans. Default 2000.

## Web Cache Poisoning (WCVS breadth engine + native 5-phase confirmation)
- webCachePoisonEnabled: boolean - Master switch. Active scan: detects web cache poisoning + web cache deception on live BaseURLs/Endpoints. Sends header/param mutation probes plus repeated baseline/poison/clean fetches per URL. Default false.
- webCachePoisonScanProfile: string - "safe-confirm" (production, benign canaries, always isolated), "extended" (owned test targets), or "research" (lab only, enables CPDoS if allowed). Default "safe-confirm".
- webCachePoisonTimeout: integer - WCVS subprocess timeout in seconds. Default 1800.
- webCachePoisonTimeoutPerReq: integer - Native confirmation per-request timeout in seconds. Default 10.
- webCachePoisonConcurrency: integer - WCVS threads for the breadth sweep. Higher = faster, louder. Default 10.
- webCachePoisonConfirmWorkers: integer - Native confirmation parallel workers (how many URLs are tested concurrently; bounds in-flight requests). 1 = fully sequential/stealthiest, up to 16. Default 6.
- webCachePoisonMaxRpsPerHost: number - Requests/sec cap for the whole WCVS sweep (WCVS -rr): one rate shared by every thread and URL, NOT per host despite the name (0 = unlimited). Default 0.
- webCachePoisonMinConfidence: number - Only findings scoring at or above this (0-1) become Vulnerability nodes. 0.8 keeps Confirmed + Strong. Default 0.8.
- webCachePoisonAllowFrameworkPacks: boolean - Fire Next.js/Nuxt/Remix-specific vectors only when the tech fingerprint matches. Default true.
- webCachePoisonAllowDeception: boolean - Web cache deception (path-confusion .css tricks). Default true.
- webCachePoisonAllowCpdos: boolean - Cache-poisoned DoS tests (oversized/meta-char). Only honored in research profile. Default false.
- webCachePoisonCrossVantage: boolean - Re-confirm from a second network vantage (requires extra egress infra). Default false.
- webCachePoisonCacheHeader: string - Override the cache hit/miss header if the target uses a non-standard one. Default "".
- webCachePoisonCacheBusterParam: string - Query param name used to isolate every test into its own cache slot. Default "rdmncb".
- webCachePoisonVerifySsl: boolean - Verify TLS certificates during native confirmation. Default true.
- webCachePoisonBehavioralOracle: boolean - Detect *silent* caches (no cache-status headers, common with default Varnish/nginx or hardened CDNs) via a frozen-Date probe: fetch twice across a short delay; a frozen Date header + identical body implies a cache. Catches caches header detection alone would miss. Default true.
- webCachePoisonBehavioralDelay: number - Seconds to wait between the two frozen-Date probes. Larger = more reliable on slow origins, but adds latency per silent URL. Default 1.1.
- webCachePoisonDifferential: boolean - Non-reflective detection. Beyond looking for a benign canary echoed back, also flag a poison that changes the response *behaviour* (a persisted status code / Location redirect / body) with no echoed marker, guarded against false positives by requiring the affected response dimension to be stable across two clean baselines. Catches CPDoS-style status flips, scheme/redirect poisoning, and cache-key confusion. Adds one extra baseline request per vector. Default true.

## Route Exposure (active, GET/HEAD only)
- routeExposureEnabled: boolean - Request the routes recon found plus generated ones (internal/admin/debug seed paths, .git/.env/web.config, backup copies, older API versions) without credentials, and logged in where the authentication profile covers the host. Writes info-severity leads the agent's access_control skill confirms (a route answering anonymously where auth was expected, or returning sensitive fields / other people's personal data) and signature findings with real severity (exposed .git, .env, backups, debug consoles, actuator env, debug pages). Never requests logout/delete/reset paths. Runs in GROUP 6 whenever active scanning runs. Good fit for API, web-app and bug-bounty presets. Default false.
- routeExposureMaxRps: number - Requests per second across all hosts (1-50), capped to the RoE ceiling. With no ceiling it runs alongside the other Phase A scanners and adds to their load; under a ceiling Phase A runs one scanner at a time. Default 5.
- routeExposureWorkers: integer - Routes requested at once (1-16). Default 4.
- routeExposureTimeout: integer - Seconds to wait for one answer (2-60). Default 10.
- routeExposureMaxRoutesPerHost: integer - Route budget per host (10-5000); OpenAPI-secured, seen-denied and .git/.env routes go first. Default 300.
- routeExposureMaxRoutesTotal: integer - Route budget per run across hosts (50-50000). Default 3000.
- routeExposureSeedPaths: boolean - Request well-known internal/admin/debug paths, at most 60 per host. Default true.
- routeExposureVcsFiles: boolean - Request .git/.svn/.hg/.env/web.config files at each host and top-level folder, at most 30 per host. Default true.
- routeExposureBackupFiles: boolean - Guess backup copies of server-side files and root archives/dumps, read with HEAD and a 1 KB Range only. Default true.
- routeExposureVersionVariants: boolean - Try older API versions of versioned routes (/api/v2/x -> /api/v1/x, /api/x). Default true.
- routeExposureCompareLoggedIn: boolean - Also request each route logged in where the authentication profile covers the host. Default true.
- routeExposurePiiDetection: boolean - Detect personal data in answers; stores types and one count, never values. Default true.
- routeExposureSiblings: boolean - Generate sibling routes from each API route (collection, /export, /all, /list, admin/internal segments), at most 6 per route and 100 per host. Default true.
- routeExposureFrameworkSeeds: boolean - Request framework debug/management paths from the host's detected technologies (Spring actuator incl. heapdump HEAD-only, Django/Laravel/Rails/Go/.NET/PHP/Apache), at most 30 per host. Default true.
- routeExposureFollowCatalogs: boolean - When an open route catalog is found (actuator mappings, anonymous OpenAPI/Swagger, rails routes), parse and request its routes once, at most 500 per host. Default true.
- routeExposureGitWalk: boolean - After an exposed .git/HEAD, fetch the ref and one commit object and inflate it bounded to prove reconstructability; stores only the proof, never the tree or blobs. Default true.
- routeExposureCrossHost: boolean - Try a path that hit on one host against other in-scope hosts with the same technology or title, at most 50. Default false.
- routeExposureCorsRider: boolean - On a personalised, sensitive logged-in route, resend with crafted Origin headers to detect a credentialed reflected origin; headers only, never a body. Default true.
- routeExposureJevRank: boolean - Ask TypeSafe AI Jev (jev-1.13.0) whether each route is meant only for logged-in, internal or admin callers; its answer fills the request budget after the always-requested floor (private-looking routes first) and is saved on each lead. Only when aiInPipeline=true and routeExposureEnabled=true; needs a Jev provider selected for the project (jevProviderId). Never cuts a floor route. Default false.
- routeExposureJevWallCheck: boolean - Ask Jev whether an HTML lead the deterministic page check kept is really a login wall, error page or placeholder; the page class is saved on the lead and a wall at confidence >= 70 is confirmed last. Never drops a lead. Same gating and token rule. Default false.
- routeExposureJevAssess: boolean - Ask Jev which kind of route each lead is and how sensitive its answer is, from the evidence alone (never the route class or a value); both are saved on the lead and the agent confirms the most sensitive first, public content last. Never drops a lead or rewrites its route class. Same gating and token rule. Default false.
- routeExposureCacheRider: boolean - On a personalised, sensitive logged-in route, check whether the answer is cacheable to an anonymous visitor; never plants or fetches from cache. Default true.

### Injection Point Scan
- injectionPointScanEnabled: boolean - Label the input fields recon found (links, forms, OpenAPI, JS) by probable use and write an info-severity SSRF lead for the agent on each field whose address the server may fetch. Both test switches below are on by default, so set them to false for labels and leads without a request. Needs resourceEnum. Default false.
- injectionPointScanProbeUrlFields: boolean - Also test those fields with GET (links and GET forms) for SQL, XPath, LDAP, template and NoSQL injection. Visible in the target's logs; forced off by stealth. Default true.
- injectionPointScanProbeBodyFields: boolean - Also test form and JSON fields, with POST. This can create records or send emails on the target: set it to false when the user wants a passive or read-only scan, or a program that forbids automated tests. Forced off by stealth. Default true.
- injectionPointScanProbeNames: boolean - Test the field's name as well as its value. Default true.
- injectionPointScanUseLogin: boolean - Send the tests logged in where the authentication profile covers the host. Default true.
- injectionPointScanQuery: boolean - Look for SQL and XPath injection. Default true.
- injectionPointScanLdap: boolean - Look for LDAP injection. Default true.
- injectionPointScanTemplate: boolean - Look for template injection, with arithmetic only. Default true.
- injectionPointScanNosql: boolean - Look for NoSQL (MongoDB) injection. Default true.
- injectionPointScanRedirect: boolean - Look for open redirects, with a host name that does not exist. Default true.
- injectionPointScanSoap: boolean - Ask pages that look like a SOAP service for ?wsdl and store its operations. Needs injectionPointScanProbeUrlFields. Default true.
- injectionPointScanJevRank: boolean - When a host has more fields than the limits allow, TypeSafe AI Jev picks which of the fields no rule recognises are tested first. Only when aiInPipeline=true, injectionPointScanEnabled=true and a test switch is on; needs a Jev provider selected for the project (jevProviderId). Creates and drops no finding. Default false.
- injectionPointScanJevErrors: boolean - When a test breaks a page and no known message explains it, Jev says what the error looks like, as a note for the agent, not a finding. Same gating and provider rule. Default false.
- injectionPointScanJevSsrf: boolean - Jev scores how likely the server itself opens the address of each SSRF lead, and the agent checks the highest first. Needs no test switch; otherwise the same gating and provider rule. Default false.
- injectionPointScanMaxRps: number - Requests per second across all hosts (1-50), capped to the RoE ceiling. Default 5.
- injectionPointScanWorkers: integer - Pages tested at once (1-16). Default 4.
- injectionPointScanTimeout: integer - Seconds to wait for one answer (2-60). Default 10.
- injectionPointScanMaxFieldsPerHost: integer - Fields tested on one host (10-5000), recognised ones first. Default 200.
- injectionPointScanMaxRequestsPerField: integer - Requests one field may take, value and name together (20-400). Default 120.
- injectionPointScanMaxRequestsTotal: integer - Requests of one run, per scope group of a Domain batch (100-100000). Default 10000.

## CVE Lookup
- cveLookupEnabled: boolean
- cveLookupSource: string - "nvd"
- cveLookupMaxCves: integer
- cveLookupMinCvss: number - Minimum CVSS score (0-10)

## MITRE CWE/CAPEC Enrichment
- mitreEnabled: boolean
- mitreAutoUpdateDb: boolean
- mitreIncludeCwe: boolean
- mitreIncludeCapec: boolean
- mitreEnrichRecon: boolean
- mitreEnrichGvm: boolean
- mitreCacheTtlHours: integer - Cache time-to-live in hours

## Security Checks
- securityCheckEnabled: boolean - Master switch for passive security checks
- securityCheckDirectIpHttp: boolean - Check direct IP HTTP access
- securityCheckDirectIpHttps: boolean - Check direct IP HTTPS access
- securityCheckIpApiExposed: boolean
- securityCheckWafBypass: boolean
- wafAiClassifier: boolean - Use AI to classify WAF/CDN presence from response headers/body/latency when the static check misses (requires aiInPipeline=true). Augments _has_cdn_markers and check_waf_bypass; AI-detected bypasses are tagged detection_method=ai_classifier (jev_classifier when wafAiUseJev is on). Default false.
- wafAiUseJev: boolean - Engine for the WAF classifier: false uses the LLM in aiPipelineModel, true uses TypeSafe AI Jev (jev-1.13.0). Only when aiInPipeline=true; needs a Jev provider selected for the project (jevProviderId), else the hook uses its static fallback.
- securityCheckTlsExpiringSoon: boolean
- securityCheckTlsExpiryDays: integer - Days threshold
- securityCheckTlsExpired: boolean - Flag already-expired certificates (high). Derived from cert data, zero network cost. Default true.
- securityCheckTlsSelfSigned: boolean - Flag self-signed certificates (medium). Default true.
- securityCheckTlsHostnameMismatch: boolean - Flag certificates whose name does not match the served host (medium). Default true.
- securityCheckTlsWeakVersion: boolean - Flag negotiated/supported ssl30/tls10/tls11 (medium). Default true.
- securityCheckTlsWeakCipher: boolean - Flag weak negotiated/supported ciphers RC4/3DES/NULL/EXPORT (medium). Default true.
- securityCheckTlsWildcardOverbroad: boolean - Flag wildcard certs naming an excessive number of SAN entries (low). Default true.
- securityCheckMissingReferrerPolicy: boolean
- securityCheckMissingPermissionsPolicy: boolean
- securityCheckMissingCoop: boolean
- securityCheckMissingCorp: boolean
- securityCheckMissingCoep: boolean
- securityCheckCacheControlMissing: boolean
- securityCheckLoginNoHttps: boolean
- securityCheckSessionNoSecure: boolean
- securityCheckSessionNoHttponly: boolean
- securityCheckBasicAuthNoTls: boolean
- securityCheckSpfMissing: boolean
- securityCheckDmarcMissing: boolean
- securityCheckDnssecMissing: boolean
- securityCheckZoneTransfer: boolean
- securityCheckAdminPortExposed: boolean
- securityCheckDatabaseExposed: boolean
- securityCheckRedisNoAuth: boolean
- securityCheckKubernetesApiExposed: boolean
- securityCheckSmtpOpenRelay: boolean
- securityCheckCspUnsafeInline: boolean
- securityCheckInsecureFormAction: boolean
- securityCheckNoRateLimiting: boolean
- securityCheckOpenConsoles: boolean - flag live consoles open without login, by page title (open_console). Default true.
- securityCheckDebugPages: boolean - flag live debug pages that show code or settings, by page title (debug_page). Default true.
- securityCheckUnfinishedInstallers: boolean - flag live install pages anyone can complete, by page title (unfinished_installer). Default true.
- securityCheckDevServers: boolean - flag live sites served by a development server, by Server header (dev_server). Default true.
- securityCheckDirectoryListing: boolean - flag live folder listings, by page title (directory_listing). Default true.
- securityCheckDefacedPages: boolean - flag a live root page titled Hacked by (defaced_page). Default true.
- securityCheckTakeoverErrorPages: boolean - flag live hosts showing a cloud provider's deleted-service page (takeover_error_page). Default true.
- securityCheckTestCertificates: boolean - flag live hosts with a staging or default ingress certificate (test_certificate). Default true.
- securityCheckTimeout: integer - Seconds
- securityCheckMaxWorkers: integer

## Origin-IP Discovery (CDN/WAF unmasking)
- originDiscoveryEnabled: boolean - Master switch; finds the real origin server behind a CDN/WAF. Active validation probes + passive source queries. Enable for bug-bounty/infra-mapping/red-team intents; leave off for passive-only or stealth presets.
- originDiscoveryKeyless: boolean - Non-CDN subdomains + SPF/MX + crt.sh (no key needed)
- originDiscoveryScanners: boolean - Favicon/cert pivots via Shodan/Censys/FOFA/ZoomEye/OTX/VirusTotal (each uses its own key)
- originDiscoveryPassiveDns: boolean - SecurityTrails + ViewDNS DNS history
- originDiscoveryUrlscan: boolean - Origin Discovery's urlscan source: old addresses from urlscan visits and the visits that loaded the site's own build file (at most 3 searches per scan); skipped while URLScan is off. Default true.
- originDiscoveryMaxCandidates: integer - Cap on probed candidate IPs per fronted host
- originDiscoveryMaxSearchCalls: integer - Per-scan budget of keyed scanner-search calls
- originDiscoveryThreshold: integer - Weighted-similarity confidence (0-100) needed to confirm an origin
- originDiscoveryTimeout: integer - Per-probe HTTP timeout (seconds)
- originDiscoveryWorkers: integer - Parallel source + validation workers

## Standalone Scanners (separate jobs, not recon pipeline phases)
These do not run as part of the recon pipeline and are not gated by scanModules. Each is its own scan, started on its own.
- trufflehogEnabled: boolean - Allow the Secret Multiscanner (TruffleHog) to be run for this project. A master switch on the capability, not something the recon pipeline triggers
- githubMaxCommits: integer - Commits scanned per repository by the GitHub Secret Hunt. Scales linearly: 100 is the default, 1000 is roughly ten times slower. Only used when commit scanning is on
- supplyChainDeepAnalysisEnabled: boolean - GuardDog behavioural analysis in the standalone supply-chain scan. Downloads untrusted package tarballs, so keep false unless explicitly requested
- supplyChainOrgDeepAnalysisEnabled: boolean - The same GuardDog behavioural analysis for an organisation-wide batch, where it is applied to every repository in the batch

## OSINT & Threat Intelligence
- osintEnrichmentEnabled: boolean - Master switch for OSINT enrichment
- shodanEnabled: boolean - Shodan lookups
- shodanHostLookup: boolean
- shodanReverseDns: boolean - Names Shodan knows for each IP. In an IP-mode project forced off when Hostnames on target IPs is ip_only; in the other modes the names are recorded on their IP and scanned only if the mode selects them. A preset never sets that mode
- shodanDomainDns: boolean
- shodanPassiveCves: boolean - Passive CVE lookup via Shodan
- shodanWorkers: integer - Parallel IP lookup workers
- urlscanEnabled: boolean - URLScan.io
- urlscanMaxResults: integer - visits read per domain; capped at 10000 with a key, 1000 without
- urlscanMaxSearches: integer - urlscan searches one scan may send, across every domain
- urlscanInjectMaxAgeDays: integer - days: urlscan host names seen within this window join the scan like discovered subdomains (default 90)
- urlscanMaxInjectedHosts: integer - the most urlscan host names joining one scan per domain, newest first; 0 adds none (default 200)
- urlscanLeakedLinks: boolean - findings for the target's leaked password-reset, invite, payment and login links seen on urlscan (never opened)
- urlscanSecretsInUrls: boolean - Secrets for passwords, API keys, tokens and JWTs written in URLs seen on urlscan (the URL is never requested)
- urlscanSensitiveFiles: boolean - findings for sensitive files (.env, .git, dumps, backups, keys, logs, installers, debug consoles) seen on urlscan
- urlscanDocumentLinks: boolean - marks documents opened by direct link (PDF, Office, CSV, archives, JSON, raw text) on their urlscan endpoints
- urlscanRedirectSearch: boolean - one extra urlscan search per domain for visits that started on the target and ended on another site (open redirects, leaked links); +1 search
- urlscanTakeoverPages: boolean - check urlscan's page titles for cloud providers' deleted-service pages, kept only when this scan's DNS and live pages confirm them; no extra searches. Default true.
- urlscanProblemPages: boolean - check urlscan's titles, server names and certificates for open consoles, debug pages, installers, dev servers, listings, defacements and test certificates; no extra searches. Default true.
- censysEnabled: boolean
- fofaEnabled: boolean
- fofaMaxResults: integer
- otxEnabled: boolean - AlienVault OTX
- netlasEnabled: boolean
- virusTotalEnabled: boolean
- zoomEyeEnabled: boolean
- zoomEyeMaxResults: integer
- criminalIpEnabled: boolean
- criminalIpWorkers: integer - Parallel CriminalIP IP enrichment workers
- uncoverEnabled: boolean - ProjectDiscovery Uncover
- uncoverMaxResults: integer
- otxWorkers: integer - Parallel OTX IP enrichment workers
- virusTotalWorkers: integer - Parallel VirusTotal IP enrichment workers
- censysWorkers: integer - Parallel Censys IP enrichment workers
- fofaWorkers: integer - Parallel FOFA IP enrichment workers
- netlasWorkers: integer - Parallel Netlas IP enrichment workers
- zoomEyeWorkers: integer - Parallel ZoomEye IP enrichment workers
`.trim()

// ---------------------------------------------------------------------------
// Helper: extract JSON from a string that may be wrapped in markdown fences.
// ---------------------------------------------------------------------------

export function extractJson(raw: string): string {
  // Try to extract from ```json ... ``` or ``` ... ```
  const fenceMatch = raw.match(/```(?:json)?\s*\n?([\s\S]*?)\n?\s*```/)
  if (fenceMatch) return fenceMatch[1].trim()

  // Try to find the first { ... } block
  const braceStart = raw.indexOf('{')
  const braceEnd = raw.lastIndexOf('}')
  if (braceStart !== -1 && braceEnd > braceStart) {
    return raw.slice(braceStart, braceEnd + 1)
  }

  return raw.trim()
}
