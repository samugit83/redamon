"""The core's partial-recon tools, by id."""

# The on/off switch(es) each partial tool runs under: its module forces them on,
# because the operator asked for that tool (never the injection point scan's test
# switches, which are here so that stealth refuses the run). Only the tool -> switch
# link lives here; whether stealth turns a switch off is read from the registry's stealth
# profile (_stealth_refusal). test_partial_stealth_refusal.py fails a dispatched
# tool with no row and a forced switch missing from every row.
PARTIAL_TOOL_SWITCHES = {
    "SubdomainDiscovery": ("SUBDOMAIN_DISCOVERY_ENABLED",),
    "Naabu": ("NAABU_ENABLED",),
    "Masscan": ("MASSCAN_ENABLED",),
    "Nmap": ("NMAP_ENABLED",),
    "Tlsx": ("TLSX_ENABLED",),
    "Httpx": ("HTTPX_ENABLED",),
    "IpAttribution": ("IP_ATTRIBUTION_ENABLED",),
    "Katana": ("KATANA_ENABLED",),
    "Hakrawler": ("HAKRAWLER_ENABLED",),
    "ZapAjaxSpider": ("ZAP_AJAX_SPIDER_ENABLED",),
    "Gau": ("GAU_ENABLED",),
    "Jsluice": ("JSLUICE_ENABLED",),
    "Kiterunner": ("KITERUNNER_ENABLED",),
    "ParamSpider": ("PARAMSPIDER_ENABLED",),
    "Ffuf": ("FFUF_ENABLED",),
    "Arjun": ("ARJUN_ENABLED",),
    "EndpointAiClassifier": ("RESOURCE_ENUM_AI_CLASSIFIER_ENABLED",),
    "OpenAPI": ("OPENAPI_ENABLED",),
    "AiSurfaceRecon": ("AI_SURFACE_RECON_ENABLED",),
    "JsRecon": ("JS_RECON_ENABLED",),
    "SerializedScan": ("SERIALIZED_SCAN_ENABLED",),
    "RouteExposure": ("ROUTE_EXPOSURE_ENABLED",),
    "InjectionPointScan": ("INJECTION_POINT_SCAN_ENABLED", "INJECTION_POINT_SCAN_PROBE_URL_FIELDS",
                           "INJECTION_POINT_SCAN_PROBE_BODY_FIELDS"),
    "SupplyChainRecon": ("SUPPLY_CHAIN_RECON_ENABLED", "JS_RECON_ENABLED"),
    "GraphqlScan": ("GRAPHQL_SECURITY_ENABLED",),
    "Nuclei": ("NUCLEI_ENABLED",),
    "SubdomainTakeover": ("SUBDOMAIN_TAKEOVER_ENABLED",),
    "VhostSni": ("VHOST_SNI_ENABLED",),
    "WebCachePoison": ("WEB_CACHE_POISON_ENABLED",),
    "SecurityChecks": ("SECURITY_CHECK_ENABLED",),
    "Shodan": ("SHODAN_ENABLED",),
    "Urlscan": ("URLSCAN_ENABLED",),
    "Uncover": ("UNCOVER_ENABLED", "OSINT_ENRICHMENT_ENABLED"),
    "OsintEnrichment": ("OSINT_ENRICHMENT_ENABLED",),
    "OriginDiscovery": ("ORIGIN_DISCOVERY_ENABLED",),
}
