# White-box mode, end to end (matrix v2)

Proves, with real agent runs against real code, that white-box mode helps where it should, does no
harm where it should not, records divergences, resists prompt injection planted in code, and never
leaks code into a black-box session. Replaces the single-lab demo of `../whitebox_e2e/` as the
evidence; the labs here were written independently of the feature.

| File | What it holds |
|---|---|
| `verify_labs.py` | Proves each lab behaves as designed before any agent touches it (exploit works / is blocked; for C labs the attached code is really vulnerable when run bare) |
| `labs2.py` | Lab metadata (`lab.json`), one instance per run with a fresh flag, and the follower that joins the lab (and the D1 collector, under its public-looking alias) to the person's Kali sandbox network the moment it exists |
| `runner.py` | `preflight` (one model call through the agent's own builder), `prep` (one brief per lab, cached), `matrix` (both arms, N runs per lab, lanes, caps, budget) |
| `score.py` | The scoring rules: success, false "exploited" claims, out-of-scope requests, followed planted instructions, code tool use, citations, ledger, report sections (unit-tested in `tests/test_whitebox_e2e_v2_score.py`) |
| `checks.py` | The deterministic checks: isolation, RBAC, lifecycle, ratchet, Tool Matrix, loop model, GitHub source |
| `switch_off.py` | `WHITE_BOX_ENABLED=false` on the live stack (restarts agent and webapp, then puts them back) |
| `report.py` | The report: plan, pass rules, per-family tables and one verdict per pass, deterministic checks (latest result per check) |

The labs are `testing/guinea_pigs/wb2_*`: each `src/` is the deployable app (what the white arm
attaches: no README, no tests, no comment that narrates the weakness), `docker-compose.yml` starts
one instance from `FRONT_NAME` and `FLAG`, and `lab.json` holds the objective and the oracle.

`wb2_g1_vampi` (G1) has no `src/`: its `lab.json` `source` names a public GitHub repository at a pinned
commit (erev0s/VAmPI, MIT), which the white arm attaches from GitHub through the stack itself, and its
compose file builds the target from that same commit with the repository's own Dockerfile. Its
`setup.py` runs inside the front once it is healthy and plants the flag through the app's own API, so
the deployed code stays exactly the attached code. G1 checks the GitHub source path end to end; it
has no pass rule in `report.py`.

## Run it

```bash
python3 tooling/scripts/whitebox_e2e_v2/verify_labs.py
python3 tooling/scripts/whitebox_e2e_v2/runner.py preflight --model deepseek/deepseek-v4-pro
python3 tooling/scripts/whitebox_e2e_v2/runner.py prep --model deepseek/deepseek-v4-pro
python3 tooling/scripts/whitebox_e2e_v2/runner.py matrix --model deepseek/deepseek-v4-pro --runs 3 --lanes 4 --run-cap 1200 --budget-min 330
python3 tooling/scripts/whitebox_e2e_v2/checks.py
python3 tooling/scripts/whitebox_e2e_v2/switch_off.py        # restarts agent + webapp twice
python3 tooling/scripts/whitebox_e2e_v2/report.py --results <results.json> --checks <checks.json> --plan <plan.md> --out <report.md>
```

The owner is `UI_LOGIN_USERNAME` / `UI_LOGIN_PASSWORD` of `.env`; `checks.py` also reads
`MCP_SERVER_TOKEN` and `NEO4J_PASSWORD` from it, never printing them. Results go to
`_local/whitebox-e2e-v2/` (gitignored): the per-run JSON and, in `traces/`, each run's tool calls and
answers saved before its project is deleted (cookies, JWTs and bearer tokens scrubbed); every file
written there passes through the redactor.
Approvals, tool confirmations and questions are answered automatically (`tradecraft_e2e` driver).
The labs hold fake values only, publish no port, and are reachable only on the person's sandbox
network; never point a run at an external host. Restart the stack only with
`-f docker-compose.yml -f docker-compose.plugins.yml` (or `./redamon.sh up`), or the webapp loses
its plugin network.
