# Injection point sites

Five made-up products for the **final test** of recon's Injection Point Scan. Somebody who did not
know the scanner built them from a short brief: 24 real bugs, a safe copy of each one, and fields
that are awkward and have no bug. All data is made up.

**`truth.yaml` is the key to the test. If you change the scanner, scan and record a score first,
and only then read it.** The same goes for the sites' code.

| Site | Address | On this machine | Stack |
| --- | --- | --- | --- |
| `shop` | `172.28.0.109` | `127.0.0.1:9119` | Python, PostgreSQL |
| `intranet` | `172.28.0.110` | `127.0.0.1:9120` | PHP, MySQL, a directory |
| `api` | `172.28.0.111` | `127.0.0.1:9121` | Node.js, MongoDB |
| `legacy` | `172.28.0.112` | `127.0.0.1:9122` | Java, a SOAP service |
| `clean` | `172.28.0.113` | `127.0.0.1:9123` | no bug: whatever a scan reports here is wrong |

Three proxies (`172.28.0.114` to `.116`) stand in front of `tc_ssrf_metadata`, `tc_sqli_pg_waf` and
`skiller_nosql_login` and write down each request.

```bash
./up.sh              # builds and starts everything, the three older labs too
./self_check.py      # uses each bug once, and shows that the same attempt fails on its safe copy
./restart.sh all     # first state again, empty request logs; do it before every scan
docker compose down -v
```

`/tmp/hits.jsonl` inside each site has a line for every request. That file, not the scanner's own
counters, says what a scan sent.

## Scan and score

From `../injection_point_lab/`, with `LAB_NETWORK=redamon_pentest-net`:

```bash
python3 validate_final.py setup shop          # a temp project over MCP, ready to scan
python3 validate_final.py score shop <projectId>
python3 validate_final.py hits shop <projectId>
```

The results so far, the first score included, are in [`reports/`](reports/).

The sites are weak on purpose. Keep them on this machine.
