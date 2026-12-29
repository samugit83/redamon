# Injection point lab

The practice site for recon's **Injection Point Scan** (`recon/injection_points/`)
and for the agent parts that prove its leads. The bugs are real (SQL, XPath, LDAP,
templates, outgoing requests); all data is made up. Each buggy page has a safe twin
that tries to look like it.

| Service | Address | Host alias (loopback only) | Role |
| --- | --- | --- | --- |
| `redamon-injection-main` | `<prefix>.101` | `127.0.0.1:9111` | the application |
| `redamon-injection-outsider` | `<prefix>.107` | `127.0.0.1:9117` | a third party the site links to; must receive **0** requests |
| `redamon-injection-node` | `<prefix>.103` | `127.0.0.1:9113` | Express with MongoDB, EJS and Pug |
| `redamon-injection-hostile` | `<prefix>.105` | `127.0.0.1:9115` | slow, huge, broken and misleading replies, on raw sockets |
| `redamon-injection-twin` | `<prefix>.106` | `127.0.0.1:9116` | the same site as `main`, excluded by the rules of engagement in one scenario |
| `redamon-injection-bulk` | `<prefix>.108` | `127.0.0.1:9118` | many small pages for the Jev rows: 70 fields, 20 error pages, 12 address fields, or misleading ones |
| `redamon-injection-{postgres,mysql,ldap,mongo}` | internal network | none | the databases |

`<prefix>` is the first three octets of `redamon-network`'s subnet; Docker picks it, so
`./up.sh` reads it. The lab also answers on `redamon_pentest-net` at the same last octets.

```bash
./up.sh                                                        # build and start on both networks
python3 validate_injection_points.py setup S1 --start          # temp project over MCP, then scan it
python3 validate_injection_points.py verify S1 <projectId>     # wait, then check graph and hit logs
docker compose down
```

`verify` writes `reports/<scenario>.md`. Add `--alongside` when a scan of another project ran at the same time on the
other sites: only the scenario's own sites are then checked, and the report says so. Delete the temp projects when you are done.

The agent's sandbox reaches neither: each person's sandbox has a network of its own, and no scan
may target an address on it. For an agent scenario open one chat, so that the sandbox exists, then:

```bash
export LAB_NETWORK=redamon_pentest-net
python3 validate_injection_points.py join-sandbox              # the lab joins it, plus a route to the addresses above
python3 validate_injection_points.py setup S1 --start
python3 validate_injection_points.py leave-sandbox             # when you are done
```

`./up.sh` recreates a changed service, which takes it off the sandbox's network again.

A scenario with `names` scans domains instead of addresses. Give the machine the lab's names
first (`.test` is reserved, and the scenario turns off every tool that asks the outside world), and
take them away afterwards:

```bash
printf '%s\n' "172.28.0.101 shop-one.test # injection-lab" "172.28.0.106 shop-two.test # injection-lab" | sudo tee -a /etc/hosts
sudo sed -i '/# injection-lab$/d' /etc/hosts
```

## Files

- `expected_results.yaml`: what each scenario must find, label and never request. It is written
  from the plan before a scan runs. A scan that disagrees shows a bug in the code or a wrong
  expectation: find out which before you change this file.
- `/tmp/hits.jsonl` inside each service: every request it got. It decides what a scan sent; the
  scanner's own counters do not. It has no HTTP address, because a crawler would find it.
- `/tmp/flags/<name>` inside `main`: a behaviour switch, on while the file exists.

| Switch | Effect on `/shop/search` |
| --- | --- |
| `b01-waf` | a filter in front answers 403 to test values |
| `b01-fixed` | the bug is gone |
| `b01-quiet` | the bug stays, without an error message |

The home page of `bulk` links to its 70 fields. `bulk-errors`, `bulk-ssrf` or `bulk-misleading` in its own
`/tmp/flags` links to that set instead: together they would share one host's limits.

## The exam

`exam/run_exam.sh` runs the engine alone, without the rest of the pipeline, over about 1,200
generated pages with a known answer. `exam/coverage/run_coverage.sh` runs its values against real
databases and template engines. Both use a network of their own. The pages are fetched or built at
run time into `exam/work/` (gitignored); never commit them, their licence does not allow it.
