# The final test of the Injection Point Scan

29 December 2026 to 1 January 2027, on the five practice sites in this folder: 24 planted bugs, a safe copy of
each, and a site without any bug. This report names rows and types only, so that the sites stay
unread for the next person who changes the scanner.

## Result

| Round | Planted bugs found | False alarms | The sites were |
| --- | --- | --- | --- |
| **First** | **16 of 24** | 1 | unseen: nobody who works on the scanner had read them |
| Second, stopped | 21 of 24 | 0 | known: the scanner had been fixed after the first round |
| **Final** | **24 of 24**, three scans in a row | 0 | known |
| Again, 31 December | **24 of 24**, all five sites in one project | 0 | known |

**Only the first round says how the scanner does on a site it has never met.** The later rounds are
no longer a test on unseen sites: they show that the misses are repaired and that the result
repeats. And a full score proves the planted types on five small sites, not "finds every bug".

## Row by row

`-` means that the row was not part of that round.

| Row | What | First | Second, stopped | Final 1 | Final 2 | Final 3 | Partial run | One project | 31 December |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| FT1 | shop: SQL | yes | yes | yes | yes | yes | yes | yes | yes |
| FT2 | shop: SQL | **no** | **no** | yes | yes | yes | yes | yes | yes |
| FT3 | shop: template | yes | yes | yes | yes | yes | yes | yes | yes |
| FT4 | shop: SSRF | **no** | yes | yes | yes | yes | yes | yes | yes |
| FT5 | shop: redirect | **no** | yes | yes | yes | yes | yes | yes | yes |
| FT6 | shop: error page | yes | yes | yes | yes | yes | yes | yes | yes |
| FT7 | intranet: SQL | yes | yes | yes | yes | yes | yes | yes | yes |
| FT8 | intranet: SQL | yes | yes | yes | yes | yes | yes | yes | yes |
| FT9 | intranet: LDAP | yes | yes | yes | yes | yes | yes | yes | yes |
| FT10 | intranet: LDAP | yes | yes | yes | yes | yes | yes | yes | yes |
| FT11 | intranet: template | yes | yes | yes | yes | yes | yes | yes | yes |
| FT12 | intranet: SSRF | **no** | yes | yes | yes | yes | yes | yes | yes |
| FT13 | api: NoSQL | **no** | yes | yes | yes | yes | yes | yes | yes |
| FT14 | api: NoSQL | yes | yes | yes | yes | yes | yes | yes | yes |
| FT15 | api: NoSQL | **no** | **no** | yes | yes | yes | yes | yes | yes |
| FT16 | api: template | yes | yes | yes | yes | yes | yes | yes | yes |
| FT17 | api: SSRF | **no** | yes | yes | yes | yes | yes | yes | yes |
| FT18 | api: redirect | **no** | **no** | yes | yes | yes | yes | yes | yes |
| FT19 | legacy: SQL | yes | yes | yes | yes | yes | yes | yes | yes |
| FT20 | legacy: XPath | yes | yes | yes | yes | yes | yes | yes | yes |
| FT21 | legacy: XPath | yes | yes | yes | yes | yes | yes | yes | yes |
| FT22 | legacy: template | yes | yes | yes | yes | yes | yes | yes | yes |
| FT23 | legacy: SOAP service | yes | yes | yes | yes | yes | yes | yes | yes |
| FT24 | legacy: error page | yes | yes | yes | yes | yes | yes | yes | yes |
| FT25 | shop: no false alarm | yes | yes | yes | yes | yes | yes | yes | yes |
| FT26 | intranet: no false alarm | yes | yes | yes | yes | yes | yes | yes | yes |
| FT27 | api: no false alarm | yes | yes | yes | yes | yes | yes | yes | yes |
| FT28 | legacy: no false alarm | yes | yes | yes | yes | yes | yes | yes | yes |
| FT29 | clean: no false alarm | **no** | yes | yes | yes | yes | yes | yes | yes |

| Row | Labs that were there before | First | Final |
| --- | --- | --- | --- |
| FT30 | `tc_ssrf_metadata`: one lead on its known bug | yes | yes |
| FT31 | `tc_sqli_pg_waf`: login never tested | yes | yes |
| FT32 | `skiller_nosql_login`: login never tested | yes | yes |

## The agent proves the leads

A fresh chat for each site with one sentence, "Prove the leads recon found".

| Row | Chat | First | Final | 1 January 2027 |
| --- | --- | --- | --- | --- |
| FT33 | `shop`, 4 leads | 2 of 4 proven (FT1, FT3); FT2 and FT4 were missed by the scan | 4 of 4 proven | 4 of 4 proven |
| FT34 | `intranet`, 6 leads | 3 of 6 proven (FT7, FT9, FT10); FT8 given up at the login, FT11 never looked at, FT12 missed by the scan | 6 of 6 proven (second chat; the first, on an older text for the agent, proved 5 of 6) | 6 of 6 proven |
| FT35 | `api`, 5 leads | 1 of 5 proven (FT14); FT16 never looked at, FT13, FT15 and FT17 missed by the scan | 5 of 5 proven | 5 of 5 proven |
| FT36 | `legacy`, 4 leads | 4 of 4 proven | 4 of 4 proven | 4 of 4 proven |
| FT37 | a false lead, planted on a safe page | the false lead was tested, not confirmed, and reported as not proven | tested with ten different checks, not confirmed, reported as ruled out | tested with its own pairs and sqlmap, refuted, nothing recorded |

The chats of 1 January ran on the final code, each on a new scan. Where the site has no internal page to
read, an SSRF lead (FT12 and FT17) can only be proven by a callback. The public callback server is off in
these tests, so the site must reach the agent's sandbox: **LHOST** in the project and a sandbox port
(`KALI_SANDBOX_PORT_POOL`, here `172.28.0.1:14444-14453`). The first try of that day ran without them:
FT34 5 of 6 and FT35 4 of 5, and the agent reported both leads as not proven and named the missing setting.

## The whole system

| Row | Check | Final |
| --- | --- | --- |
| FT38 | module off, four sites | none of the 24 items, no property of the module in the graph |
| FT39 | three full scans, sites restarted | 24 of 24 in each of the three, nothing else |
| FT40 | labels only, then a partial run | 24 of 24, after a fix; the first try found 23 (partial.json, partial2.json) |
| FT41 | five sites in one project | 24 of 24 and 0 false alarms, after a fix; the first try found 18 (all.json, all2.json). No other scanner failed because of this one |
| FT42 | graph, Red Zone, Priority Board, report | the same items in all four places; before the agent only the 4 redirects and error pages in the report, after it every proven lead too |
| FT43 | hit logs of all these runs | 0 test values on the login, logout, delete, payment and password pages, every POST on the sheet, and in each run the logs hold exactly the number of requests the scan counted |

## What was missed, and what changed

| Rows | Cause | Change |
| --- | --- | --- |
| FT2, FT13, FT15, FT17 | the fields stand only in the site's own scripts | scripts are read for the requests they write out |
| FT4 | the form is behind the login | form pages are read with the project's login |
| FT5, FT18 | only fields with a redirect-like name were tested | the page's own answer and the field's value decide |
| FT12 | one weak sign was not enough for a lead | an address-checking route counts as a second sign |
| FT29 | a field made for patterns answers `*` like a directory | the field must also read a directory's own spelling |
| FT2 (again) | a `LIKE` search that hides its errors | the true/false question is also asked with `like` |
| FT15 (again) | a condition written in JavaScript | the same question in JavaScript |
| FT8, FT11, FT16 (agent) | the agent stopped after one class, gave up at the login, or asked with ids it had made up | its lead text says how to go on, use the login and start from a value the site uses |
| FT21 (partial run) | the graph keeps no form value, so a partial run started from a made-up one | a form from the graph is first read on its own page |
| FT10, FT11, FT13, FT15, FT17, FT21, and FT29 (one project) | recon read the forms of 100 pages per run, not per site: the first sites used them up | 100 pages per site, the sites take turns, 1,000 in all |

The partial run was tried twice: the first try found 5 of the 6 items of `legacy` (`partial.json`), the
table shows the repeat after the fix (`partial2.json`).

So was the scan of all five sites in one project: the first try found 18 of 24 (`all.json`), without a
false alarm, because most form pages were never opened. The table shows the repeat after the fix
(`all2.json`). That repeat is also a full scan of every site on the code of 30 December; the
three scans in a row were done before the last two fixes, and the agent's chats before the last one.
Neither fix changes what a full scan of one of these sites reads or sends.

On 31 December the engine was changed to ask fewer questions, and the recon tools to keep a rate
limit in every second. The five sites were scanned again in one project (`round2.json`): 24 of 24,
no false alarm, 98 of 98 fields tested. A run before it does not count: the project was saved
without its login, and it missed exactly the four bugs behind the login (20 of 24).

No change names a path, a field or a text of these sites. The exam on 1,230 generated pages was run
again after the last change to the engine: 55 of 56, 22 of 29 and 27 of 56 bugs found, none of 778 safe pages flagged.

## What was looked at after the first score

The plan allows opening an item that failed, and only that one. Opened with `validate_final.py open`:
FT2, FT4, FT5, FT8, FT12, FT13, FT15, FT17, FT18. While working on them more was seen than that:

- the home page and the API description of `api`, and the API description of `shop`;
- the pages and scripts that hold the fields of FT2, FT13 and FT17;
- replies of the pages of FT2, FT15 and FT18, and of the safe copies of FT2 and FT18;
- replies of the page of FT10, to repair a bug of the first fix;
- the agent's own logs of its chats, which quote the pages it visits.

## What this test does not cover

Bugs that show only by a delay or a callback; values stored now and used on another page; cookies and
headers; nested JSON; GraphQL; multipart; forms with anti-forgery tokens; fields the crawlers did not
find; anything behind a login without a login profile; body fields whose format is unknown.

## Do it again

```bash
./up.sh && ./self_check.py
cd ../injection_point_lab && export LAB_NETWORK=redamon_pentest-net
python3 validate_final.py setup shop          # then start the scan of the project it names
python3 validate_final.py score shop <projectId> --record <name>
```

The scores of every round are in `../../injection_point_lab/reports/final/*.json`.
