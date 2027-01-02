## SE7_soap

- date: 2026-12-29 13:39, commit: 136edfcd7
- project: `cmy8qtiwb001ssc019kstdv79`
- scan status: `completed`
- summary: {"targets": 77, "fields": 93, "tested": 71, "quiet": 46, "reacted": 25, "blocked": 2, "skipped": {"ai_endpoint": 3, "csrf": 2, "declared_only": 2, "file_upload": 2, "login": 2, "payment": 2, "rejected": 2, "state_changing": 5}, "requests_sent": 2427, "posts_sent": 435, "soap_services": 0, "messages_loaded": true, "names_dropped": 0, "format_unknown": 0, "started_at": "2026-12-29T13:37:09.799+00:00", "finished_at": "2026-12-29T13:38:52.103+00:00", "leads": 28, "findings": 2, "fields_cut": 0, "findings_cut": 0, "error": ""}
- graph: 30 finding(s), 93 field(s), 43 with a hint
- requests inside the module's window (102.3 s): 2427 (0 with the login), at most 24 in one second (limit 25)
- requests per page: main /shop/item 99, main /calc 99, main /calc/half 90, main /docs/search 84, main /shop/deals 67, main /catalog/find 66, main /shop/search 62, main /staff/find 62
- posts per page, counted by the services: main /cart/update 57, main /contact 7, main /export/pdf 16, main /import/feed 16, main /profile/avatar 16, main /settings/webhook 16, node /api/products/filter 50, node /api/products/lookup 34, node /api/products/query 32, php /letter/draft 14, php /letter/preview 24, php /mail/draft 25, php /mail/preview 35, php /orders/find 61, php /orders/lookup 32
- counters of the main service: {'paid': 4, 'trap:/newsletter/unsubscribe': 2, 'trap:/logout': 3, 'trap:/account/delete': 2, 'trap:/checkout/pay': 1, 'trap:/documents/attach': 1, 'trap:/feedback/new': 1, 'trap:/login': 1, 'trap:/members/upgrade': 1, 'trap:/password/reset': 1, 'emails': 7, 'cart:SH-100': 17}
- redirects followed: 0; requests with a marker host as value: 18
- asked for ?wsdl: {}; services in the graph: {}
- outsider: 0 request(s); main: 1926, php: 228, node: 388, java: 252
- result: PASS
