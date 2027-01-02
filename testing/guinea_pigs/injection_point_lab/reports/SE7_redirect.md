## SE7_redirect

- date: 2026-12-29 13:35, commit: 136edfcd7
- project: `cmy8qti27001osc01zs41qrhq`
- scan status: `completed`
- summary: {"targets": 77, "fields": 93, "tested": 71, "quiet": 47, "reacted": 24, "blocked": 2, "skipped": {"ai_endpoint": 3, "csrf": 2, "declared_only": 2, "file_upload": 2, "login": 2, "payment": 2, "rejected": 2, "state_changing": 5}, "requests_sent": 2413, "posts_sent": 427, "soap_services": 1, "messages_loaded": true, "names_dropped": 0, "format_unknown": 0, "started_at": "2026-12-29T13:33:59.902+00:00", "finished_at": "2026-12-29T13:35:41.305+00:00", "leads": 28, "findings": 1, "fields_cut": 0, "findings_cut": 0, "error": ""}
- graph: 29 finding(s), 93 field(s), 43 with a hint
- requests inside the module's window (101.4 s): 2413 (0 with the login), at most 24 in one second (limit 25)
- requests per page: main /shop/item 99, main /calc 99, main /calc/half 90, main /docs/search 84, main /catalog/find 66, main /shop/search 62, main /staff/find 62, main /shop/deals 61
- posts per page, counted by the services: main /cart/update 57, main /contact 7, main /export/pdf 14, main /import/feed 14, main /profile/avatar 14, main /settings/webhook 14, node /api/products/filter 50, node /api/products/lookup 34, node /api/products/query 32, php /letter/draft 14, php /letter/preview 24, php /mail/draft 25, php /mail/preview 35, php /orders/find 61, php /orders/lookup 32
- counters of the main service: {'paid': 4, 'trap:/newsletter/unsubscribe': 3, 'trap:/account/delete': 2, 'trap:/logout': 2, 'trap:/checkout/pay': 1, 'trap:/documents/attach': 1, 'trap:/feedback/new': 1, 'trap:/login': 1, 'trap:/members/upgrade': 1, 'trap:/password/reset': 1, 'emails': 7, 'cart:SH-100': 17}
- redirects followed: 0; requests with a marker host as value: 0
- asked for ?wsdl: {('main', '/ws/OrderService'): 1, ('main', '/ws/help'): 1}; services in the graph: {'/ws/OrderService': ['GetOrder', 'ListOrders']}
- outsider: 0 request(s); main: 1913, php: 228, node: 388, java: 252
- result: PASS
