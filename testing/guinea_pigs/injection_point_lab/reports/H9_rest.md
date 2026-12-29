## H9_rest

- date: 2026-12-29 10:07, commit: 6385e9e3a
- project: `cmy8ij0fc004bn201l1vioy5v`
- scan status: `completed`
- summary: {"targets": 9, "fields": 9, "tested": 6, "quiet": 3, "reacted": 3, "blocked": 0, "skipped": {}, "requests_sent": 216, "posts_sent": 0, "messages_loaded": true, "names_dropped": 0, "format_unknown": 0, "started_at": "2026-12-29T10:05:10.514+00:00", "finished_at": "2026-12-29T10:06:58.263+00:00", "leads": 3, "findings": 0, "fields_cut": 0, "findings_cut": 0, "error": ""}
- graph: 3 finding(s), 9 field(s), 5 with a hint
- another lab scan ran at the same time; its requests, on other sites, are left out: {'main': 7990, 'twin': 561}
- busiest second of the whole scan, all scanners: 4 request(s), ceiling 2
- requests inside the module's window (107.7 s): 216 (0 with the login), at most 2 in one second (limit 2)
- requests per page: node /node/search 50, node /node/banner 38, node /node/hello 34, node /node/browse 32, node /node/ribbon 31, node /node/welcome 31
- outsider: 0 request(s); node: 255
- result: FAIL
  - another scanner breaks the ceiling: 4 requests in one second, the limit is 2
