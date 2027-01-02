import type { ReconPreset } from '../types'

export const API_SECURITY: ReconPreset = {
  id: 'api-security',
  name: 'API Security Audit',
  icon: '',
  image: '/preset-api.svg',
  shortDescription: 'Focused on REST/GraphQL API surface. Katana, ZAP Ajax Spider, Kiterunner, Arjun, ffuf with API extensions, Nuclei API tags.',
  fullDescription: `### Pipeline Goal
Map and test the API attack surface. This preset combines crawler-driven endpoint discovery (Katana and ZAP Ajax Spider), API-specific endpoint discovery (Kiterunner with large route wordlists), hidden parameter detection (Arjun on all HTTP methods), directory fuzzing with API file extensions, and Nuclei templates targeting API vulnerabilities. Everything else is stripped down to minimize noise and focus on APIs.

### Who is this for?
Pentesters and security engineers testing REST APIs, GraphQL endpoints, or microservice architectures. Applications where the primary attack surface is the API layer, not the traditional web frontend. Mobile app backends, SPAs with API-driven architectures, or headless services.

### What it enables
- Subdomain discovery (all tools) to find API subdomains (api.*, graphql.*, v1.*, etc.)
- httpx probing with tech detection and response capture
- Katana depth 2 with JS crawl to discover API endpoints referenced in frontend code
- ZAP Ajax Spider with bounded browser crawling seeded from base URLs and endpoints
- Kiterunner with routes-large wordlist for comprehensive API route brute-forcing
- Arjun on all 5 HTTP methods (GET/POST/PUT/DELETE/PATCH) with 150 max endpoints
- ffuf with API-specific extensions (.json, .xml, .graphql, .yaml, .wadl, .wsdl) and smart fuzz
- jsluice to extract API endpoints from JavaScript files
- Nuclei DAST mode with Interactsh for API-specific vulnerability testing
- OpenAPI import with Auto-discover: API specification documents found on live hosts become declared endpoints and parameters (never called; later scanners request them with GET or HEAD only)

### What it disables
- Port scanning (Naabu, Masscan, Nmap) -- API testing targets known HTTP endpoints
- Hakrawler -- Katana and ZAP Ajax Spider cover crawling, Kiterunner handles API-specific discovery
- GAU, ParamSpider -- historical archives less relevant for API testing
- JS Recon -- deep JS analysis not the focus; jsluice covers endpoint extraction
- Banner grabbing, Wappalyzer -- not relevant for API-focused testing
- All OSINT enrichment -- not relevant for API vulnerability discovery
- Security checks -- header checks are secondary to API logic vulnerabilities
- CVE lookup, MITRE enrichment -- Nuclei handles vulnerability detection directly

### How it works
1. Subdomain discovery finds all subdomains, including API-specific ones
2. httpx probes discovered hosts and captures response bodies for API detection
3. Katana crawls frontend code to discover API endpoint references
4. ZAP Ajax Spider performs bounded browser crawling seeded from base URLs and endpoints
5. Kiterunner brute-forces API routes using 140k+ Swagger/OpenAPI route patterns
6. ffuf fuzzes directories with API-specific extensions to find undocumented endpoints
7. Arjun discovers hidden parameters on all found endpoints across all HTTP methods
8. jsluice extracts API URLs and secrets from JavaScript files
9. Nuclei runs API-targeted templates in DAST mode with OOB detection`,
  targetProfile: 'domain',
  environment: 'external',
  parameters: {
    // Modules: 5 phases. port_scan added to discover non-standard API ports
    // (4000=Apollo/graphql-yoga, 3000=Node dev, 8080=Spring Boot, 5000=Flask/Strawberry)
    scanModules: ['domain_discovery', 'port_scan', 'http_probe', 'resource_enum', 'vuln_scan'],

    stealthMode: false,

    // --- Subdomain Discovery: all tools ---
    subdomainDiscoveryEnabled: true,
    crtshEnabled: true,
    hackerTargetEnabled: true,
    knockpyReconEnabled: true,
    subfinderEnabled: true,
    amassEnabled: true,
    amassActive: false,
    amassBrute: false,
    purednsEnabled: true,
    useBruteforceForSubdomains: false,

    whoisEnabled: true,
    dnsEnabled: true,

    // --- Naabu: scoped to common API ports (Apollo=4000, Hasura=8080, Node=3000,
    //     Flask=5000, Spring=8080, alt-HTTPS=8443). ~50 ports, <30s per host.
    //     Without this, httpx only probes 80/443 and misses ~30-40% of real API deployments. ---
    naabuEnabled: true,
    naabuScanType: 's',
    naabuRateLimit: 500,
    naabuThreads: 25,
    naabuTimeout: 5000,
    naabuRetries: 1,
    naabuCustomPorts: '80,443,3000-3005,4000-4005,5000-5013,8000-8010,8080-8090,8443,9000-9010',
    naabuTopPorts: '',
    naabuSkipHostDiscovery: true,
    naabuVerifyPorts: true,
    // Masscan & Nmap stay off (overkill for API scope)
    masscanEnabled: false,
    nmapEnabled: false,

    // --- httpx: tech detect + response capture for API detection ---
    httpxEnabled: true,
    ipAttributionEnabled: true,
    httpxThreads: 50,
    httpxTimeout: 15,
    httpxRetries: 2,
    httpxRateLimit: 75,
    httpxFollowRedirects: true,
    httpxMaxRedirects: 10,
    httpxProbeStatusCode: true,
    httpxProbeContentLength: true,
    httpxProbeContentType: true,
    httpxProbeTitle: true,
    httpxProbeServer: true,
    httpxProbeResponseTime: true,
    httpxProbeWordCount: false,
    httpxProbeLineCount: false,
    httpxProbeTechDetect: true,
    httpxProbeIp: true,
    httpxProbeCname: true,
    httpxProbeTlsInfo: true,
    httpxProbeTlsGrab: false,
    httpxProbeFavicon: false,
    httpxProbeJarm: false,
    httpxProbeAsn: false,
    httpxProbeCdn: false,
    httpxIncludeResponse: true,
    httpxIncludeResponseHeaders: true,

    // --- DISABLE Wappalyzer ---
    wappalyzerEnabled: false,

    // --- DISABLE banner grabbing ---
    bannerGrabEnabled: false,

    // --- VHost & SNI: API gateways often hide behind reverse proxies + SNI routing ---
    vhostSniEnabled: true,
    vhostSniTestL7: true,
    vhostSniTestL4: true,
    vhostSniUseDefaultWordlist: true,
    vhostSniUseGraphCandidates: true,
    vhostSniInjectDiscovered: true,

    // --- Katana: moderate crawl for API endpoint discovery in frontend ---
    katanaEnabled: true,
    katanaDepth: 2,
    katanaMaxUrls: 500,
    katanaRateLimit: 75,
    katanaTimeout: 1800,
    katanaJsCrawl: true,

    // --- ZAP Ajax Spider: bounded browser crawl seeded from APIs/endpoints ---
    zapAjaxSpiderEnabled: true,
    zapAjaxSpiderSeedMode: 'base_urls_and_endpoints',
    zapAjaxSpiderMaxDuration: 10,
    zapAjaxSpiderMaxCrawlDepth: 5,
    zapAjaxSpiderMaxCrawlStates: 100,
    zapAjaxSpiderNumberOfBrowsers: 1,
    zapAjaxSpiderMaxUrls: 1000,
    zapAjaxSpiderParallelism: 3,

    // --- DISABLE Hakrawler (Kiterunner handles API discovery) ---
    hakrawlerEnabled: false,

    // --- DISABLE GAU & ParamSpider ---
    gauEnabled: false,
    paramspiderEnabled: false,

    // --- jsluice: extract API endpoints from JS ---
    jsluiceEnabled: true,
    jsluiceMaxFiles: 200,
    jsluiceExtractSecrets: true,
    jsluiceExtractUrls: true,
    jsluiceConcurrency: 5,

    // --- DISABLE JS Recon (jsluice covers endpoint extraction) ---
    jsReconEnabled: false,
    jsReconTrufflehogEnabled: false,

    aiSurfaceReconEnabled: false,
    // --- ffuf: API-specific extensions, smart fuzz ---
    ffufEnabled: true,
    ffufThreads: 40,
    ffufRate: 0,
    ffufTimeout: 10,
    ffufMaxTime: 900,
    ffufExtensions: ['.json', '.xml', '.graphql', '.yaml', '.wadl', '.wsdl'],
    ffufRecursion: false,
    ffufAutoCalibrate: true,
    ffufFollowRedirects: false,
    ffufSmartFuzz: true,

    // --- Kiterunner: routes-large, high concurrency ---
    kiterunnerEnabled: true,
    openapiAutoDiscover: true,
    kiterunnerWordlists: ['routes-large'],
    kiterunnerRateLimit: 150,
    kiterunnerConnections: 150,
    kiterunnerTimeout: 10,
    kiterunnerScanTimeout: 1200,
    kiterunnerThreads: 50,
    kiterunnerDetectMethods: true,
    kiterunnerMethodDetectionMode: 'bruteforce',
    kiterunnerBruteforceMethods: ['POST', 'PUT', 'DELETE', 'PATCH'],

    // --- Arjun: all 5 HTTP methods, high endpoint limit ---
    arjunEnabled: true,
    arjunThreads: 5,
    arjunTimeout: 15,
    arjunScanTimeout: 900,
    arjunMethods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
    arjunMaxEndpoints: 150,
    arjunChunkSize: 500,
    arjunPassive: false,

    // --- Nuclei: DAST + Interactsh, API-focused tags ---
    nucleiEnabled: true,
    nucleiSeverity: ['critical', 'high', 'medium', 'low'],
    nucleiTags: ['api', 'swagger', 'openapi', 'graphql', 'apollo', 'hasura', 'csrf', 'injection', 'ssrf'],
    nucleiRateLimit: 100,
    nucleiBulkSize: 25,
    nucleiConcurrency: 25,
    nucleiTimeout: 10,
    nucleiRetries: 2,
    nucleiDastMode: true,
    nucleiAutoUpdateTemplates: true,
    nucleiHeadless: false,
    nucleiSystemResolvers: true,
    nucleiFollowRedirects: true,
    nucleiMaxRedirects: 10,
    nucleiScanAllIps: false,
    nucleiInteractsh: true,

    // --- GraphQL Security Scanner: API preset is the primary target ---
    graphqlSecurityEnabled: true,
    graphqlIntrospectionTest: true,
    graphqlConcurrency: 5,
    graphqlRateLimit: 10,

    // --- graphql-cop: full 12-check coverage for API pentests ---
    graphqlCopEnabled: true,

    // --- DISABLE CVE lookup & MITRE ---
    cveLookupEnabled: false,
    mitreEnabled: false,

    // --- DISABLE security checks ---
    serializedScanEnabled: true,
    // Route exposure: unauthenticated internal/admin/debug routes, exposed .git/.env/backups, PII in responses.
    routeExposureEnabled: true,
    // Labels only: many bounty programmes forbid automated tests.
    injectionPointScanEnabled: true,
    injectionPointScanProbeUrlFields: false,
    injectionPointScanProbeBodyFields: false,
    securityCheckEnabled: false,

    // --- DISABLE all OSINT ---
    osintEnrichmentEnabled: false,
    shodanEnabled: false,
    urlscanEnabled: false,
    otxEnabled: false,
    censysEnabled: false,
    fofaEnabled: false,
    netlasEnabled: false,
    virusTotalEnabled: false,
    zoomEyeEnabled: false,
    criminalIpEnabled: false,
    uncoverEnabled: false,
  },
}
