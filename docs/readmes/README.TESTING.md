# RedAmon testing guide

This document has two audiences: the human maintainer, and **the next Claude Code
session, which reads it before writing or running a test**. It is therefore an
applied rulebook, not just reference. If you are about to add or run a test, read
the [authoring rules](#test-authoring-rules-hard-rules) first.

---

## TL;DR

```bash
./redamon.sh test              # unit gate across every section (the canonical gate)
./redamon.sh test unit         # same
./redamon.sh test integration  # integration tier (heavier deps / cross-layer)
./redamon.sh test all          # unit + integration
./redamon.sh test live         # live tier (self-skips when the stack is down)
./redamon.sh test coverage     # all tiers + per-section coverage + floor
./redamon.sh test private      # only the Core plugins of redamon-private-plugins/, if it is here

./agentic/run_tests.sh         # just the agent image, unit gate (fast path)
./agentic/run_tests.sh coverage
./agentic/run_tests.sh tests/test_foo.py::TestBar::test_baz   # one node id
```

The **unit tier must be 100% green** — that is the gate (the modern replacement for
the old hand-maintained 31-module `focused` list; `focused` still works as an
alias for `unit`).

---

## How it is built

- Runner: **pytest**, which runs the existing `unittest.TestCase` tests unchanged.
  This was a runner swap, not a test rewrite.
- Tests run **inside each section's Docker image** (where `pydantic`, `langgraph`,
  `tree-sitter`, ripgrep, etc. live). The whole repo is mounted at `/repo` so
  cross-layer tests and `git HEAD` resolve.
- Config lives at each in-container test root: a small `pytest.ini` +
  `conftest.py` at `agentic/`, `recon/`, `recon_orchestrator/`,
  `scanners/ai_attack_surface_scan/`, `scanners/capture_proxy/`, `services/docker_broker/`, and the repo root.
  Keep the `conftest.py` copies in sync — they are intentionally near-identical.
- Test deps are `requirements-test.txt` (`pytest`, `pytest-cov`, `pytest-xdist`,
  `pytest-asyncio`). They are **baked** into the daily-driver images
  (`agentic/requirements.txt`, `recon/requirements.txt`) and **runtime-installed**
  into the occasional-run slim images by the runner.

### Section / image map

| Section | Image | Test root(s) |
|---|---|---|
| agent | `redamon-agent` | `agentic/tests` |
| root group | `redamon-agent` | `tests/`, `supply_chain_*`, `graph_db`, `knowledge_base`, `mcp` |
| recon | `redamon-recon` | `recon/tests` |
| recon_orchestrator | `redamon-recon-orchestrator` | `recon_orchestrator/` + `recon_orchestrator/tests` |
| ai_attack_surface | `redamon-ai-attack-surface` | `scanners/ai_attack_surface_scan/tests` + `adapters/*/tests` |
| capture_proxy | `redamon-capture-proxy` | `scanners/capture_proxy/tests` |
| docker_broker | `redamon-docker-broker` | `services/docker_broker/` |
| plugin_runner | `redamon-plugin-runner` | `services/plugin_runner/tests` |
| core_updater | `redamon-core-updater` | `services/core_updater/tests` |
| shell | (host bash) | `tests/*_test.sh` |
| webapp | (node) | `webapp/src/**/*.test.ts(x)` via vitest |
| private plugins | the images of the sections above | the plugins of `redamon-private-plugins/`, only when that repository is checked out (see [Core plugins](#core-plugins)) |

A section that cannot run (its image is not built, or the shell or webapp suite is
missing its input) **fails** the `unit`, `all` and `coverage` gates: a suite that never
ran proves nothing. Other tiers print `SKIP` and go on. The deliberate opt-out for a working
copy that genuinely lacks an input is `REDAMON_TEST_ALLOW_MISSING=<section>[,<section>...]`
(or `all`), which prints a `SKIPPED` line so the hole is visible in the log
(`_test_missing_input` in `redamon.sh`).

### The wiki checkout

`redamon.wiki/` is a git submodule: `.gitmodules` declares it, and
`tests/test_wiki_submodule.py` checks the declaration. A clone made without
`--recurse-submodules` leaves it empty, and then every wiki-dependent test
**fails** instead of skipping, because a skip there would pass while checking
nothing. Those tests are `tests/test_docs_not_stale.py`,
`tests/docs_cited_paths_test.sh`, the community-skill tests in `agentic/tests/`
that read `Agent-Skills.md`, and the webapp's `apiReference`, `settingsReference`,
`scopeCopy`, `onboarding` and `profiles` tests under `webapp/src/lib/`. Fill the
checkout with `git submodule update --init redamon.wiki`, or opt out with
`REDAMON_TEST_ALLOW_MISSING=wiki` (or `all`), which the gate forwards into every
section's container: the wiki checks then skip with
`SKIPPED: no wiki checkout, allowed by REDAMON_TEST_ALLOW_MISSING`, and
`./redamon.sh test` prints a `SKIPPED the wiki checks` line. The rule lives in
`tooling/scripts/wiki_checkout.py`, with its TypeScript twin in
`webapp/src/lib/wikiCheckout.testUtils.ts`.

### Drift guards

Tests that fail when one copy of a fact moves and another does not. The full
list, with what each one cannot see, is section 3 of
[README.DRIFT_MAP.md](README.DRIFT_MAP.md); the ones you meet when you edit docs
or generated files:

| Guard | Fails when |
|---|---|
| `tests/test_docs_not_stale.py` | a doc's wiki link, anchor, image or count no longer holds, or an agent-facing guide names something deleted or tells you to hand-edit a generated file. Today's known drift is allowlisted in `tests/fixtures/docs_drift_{wiki,readmes,root}.json`, and an entry that stops failing must leave its file |
| `tests/docs_cited_paths_test.sh` | a doc cites a repository path git does not track (`drift-audit.sh --docs`), against the allowlists in `tests/fixtures/docs_paths_drift_{wiki,readmes,root}.json` under the same rule |
| `tests/drift_audit_test.sh` | `skills/skill-sync/assets/drift-audit.sh` stops reporting a dead link or a basename-only match |
| `tests/test_registry_build_check.py` | the settings registry's generated files are stale (`recon_settings/build.py --check`) |
| `tests/pre_commit_hook_test.sh` | `tooling/hooks/pre-commit` stops blocking a commit that leaves a generated artifact stale, or blocks one that does not touch a generator |
| `tests/redamon_update_map_test.sh` | `./redamon.sh update` would not rebuild (or restart) an image whose `COPY` sources changed |
| `tests/redamon_gate_unskippable_test.sh` | the gate could go green with a section's image or `webapp/node_modules` missing |

### The `shell` section

Parts of RedAmon are bash, not Python: the proportional memory allocator, the
preflight RAM/disk gates, secret and admin handling, and the `tooling/deploy`
driver. Those are covered by `tests/*_test.sh`, which run **on the host** (they
`source redamon.sh` — the `BASH_SOURCE` guard at the bottom of the script stops
the command dispatch from firing) and need no image.

They run in the same tiers as webapp (`unit`, `all`, `coverage`), so the
canonical `./redamon.sh test` gate covers them. Every suite matched by the glob
must be **hermetic or self-skipping**: one that needs a live stack (e.g.
`scan_timeline_db_test.sh` without postgres) prints a `SKIP` line and exits 0,
the shell equivalent of the live tier. A suite that cannot run because an input
of its own is missing (python3, PyYAML, git, a tracked file) exits **77**
instead, and the runner fails the gate on it unless `REDAMON_TEST_ALLOW_MISSING`
names `shell` or that suite, in which case it prints `SKIPPED` with the suite's
reason. Exiting 0 there would report a guard as green while it checked nothing.
Smoke/live shell suites are named `*_smoke.sh` / `*_live.sh` and are deliberately
not matched.

### Per-user Kali sandboxes

The per-user sandboxes ([README.KALI_SANDBOX.md](README.KALI_SANDBOX.md)) are tested at
four levels:

- **The contract.** `tests/test_sandbox_contract.py` (root-agent section) fails when the two
  Python copies of the contract differ by a byte, when a TypeScript constant differs from the
  Python value, or when a pure rule (mount plan, keys, environment, subnet pick, parsers)
  stops keeping persons apart.
- **Each side, in the gate.** The orchestrator's manager, leases, routes, templates and
  admission (`recon_orchestrator/tests/test_sandbox_*.py`), the agent's router and routes
  (`agentic/tests/test_sandbox_*.py` and the routing tests beside them), the webapp's gateway
  and lifecycle hooks (`webapp/src/lib/sandbox/*.test.ts`) and its internal routes. Four shell
  suites pin what compose and `redamon.sh` must keep: `tests/kali_sandbox_removed_test.sh` (no
  shared Kali container: `kali-sandbox` is build-only, no compose file publishes 4444 or hands
  the agent a Kali address or token, the update map rebuilds the image as a tool image,
  `_retire_shared_kali` runs only where it should and no command rebuilds Kali on a schedule, the
  previous release's deploy overlay still renders), `tests/kali_sandbox_guests_test.sh` (the
  agent and the capture proxy forward nothing, the proxy refuses `10.214.0.0/16`),
  `tests/kali_sandbox_no_required_env_test.sh` (no `KALI_SANDBOX_*` variable is ever required)
  and `tests/kali_sandbox_cleanup_test.sh` (`down`, `clean` and `purge` remove the
  sandboxes by label, `status` lists them).
- **The live isolation harness**, never in the gate: `python3 tests/kali_sandbox_seed_live.py`
  seeds two synthetic persons (`g1-alice@e2e.local`, `g1-bob@e2e.local`) and their projects,
  then `bash tests/kali_sandbox_isolation_live.sh` runs one check per threat (LV-T5a ...
  LV-E4) through MCP `kali_exec`, each asserting that nothing one person plants is visible to,
  reachable from or writable by the other (`G1_ALLOW_FORK_TEST=1` adds the fork-load check
  LV-D22). It takes 3-6 minutes.
- **The live reverse-port scenarios**, never in the gate: `bash tests/kali_reverse_ports_live.sh`
  (`tests/kali_reverse_ports_live.py`, `tests/kali_reverse_ports_live_lib.py`) runs E1-E9, E11
  and E12 of the reverse-shell port follow-up through the real agent, with Agent in the Loop as
  the model, MCP and the orchestrator: the pool port as LPORT, chisel (a second person on the
  same server reads failed), pool and tunnel together, bind only, a full pool, two chats of one
  person, a restart, a late callback after a stop (the hold, and its control with no hold),
  act-as, the job-store link plant and MCP `kali_exec`. Each scenario asserts what the agent or
  the MCP client was told, what the sandbox published and where the shell landed. It recreates
  the orchestrator per phase with the pool and hold set in its own process, puts it back at the
  end, takes the shared heavy lock itself (or runs under `flock -o` from a parent), and takes
  60-80 minutes; `--only E1,E7`, `--plan` and `--self-test` narrow it. It needs the stack up,
  Agent in the Loop and the MCP server on, and uses the g1 seed's synthetic accounts and
  guinea-pig labs only. Exit 0 all pass, 1 a failure, 2 not ready (never a skip).
- **The UI end-to-end spec**: `bash testing/e2e/scripts/per-user-sandbox-e2e.sh` drives
  `testing/e2e/tests/perUserSandbox.spec.ts` against the stack with the scripted stub model
  ([testing/e2e/README.md](../../testing/e2e/README.md)), one group at a time (A to E by
  default; group E, the ports, gives each person a port of a two-port pool with no hold and checks
  the Sessions panel, the terminal, the status route, Operations and a member stopping her own
  handler job), recreating the orchestrator with each group's variables in the shell only and
  putting the originals back. It
  stops and removes no sandbox and no templates volume: the sandboxes a run starts are its test
  persons' own and stop when idle. A failed API call's error is printed with cookies, keys and
  tokens redacted (`redactSecrets` in `testing/e2e/tests/perUserSandboxFixtures.ts`), which holds
  for the `list` reporter the config sets and for `line`; Playwright's HTML and blob reporters
  keep the raw call log of a failed step, so do not pass them to this spec.

### The plugin platform

The plugin platform ([README.PLUGINS.md](README.PLUGINS.md)) is tested at every level:

| Layer | Where | Tier |
|---|---|---|
| Runner, worker, proxy, SDK | `services/plugin_runner/tests/` (the `plugin_runner` section; build the image first: `docker compose --profile plugins build plugin-runner`) | unit / integration |
| Webapp platform (catalog, archives, Manager, Gateway, overrides, UI host) | `webapp/src/lib/plugins/**/*.test.ts`, `src/app/api/plugin*/**`, `src/components/plugins/**`, `src/app/plugins/**` | vitest |
| Agent seam and endpoints | `agentic/tests/test_skill_parts_*.py`, `test_skill_workflow_golden.py` (the factory prompt pinned byte for byte), `test_plugin_llm_endpoint.py` (and `test_plugin_llm_live.py`, live tier, which skips without a configured provider) | unit |
| `redamon.sh` and compose | `tests/redamon_plugins_env_test.sh`, `redamon_plugins_lifecycle_test.sh` (install, update, up, old clones, refused hosts, all with a stubbed `docker`), `redamon_plugins_profile_test.sh`, `plugins_db_test.sh` | shell |
| Single-host deploy | `tests/deploy_plugins_env_chain_test.sh`, `deploy_plugins_nginx_test.sh` (the three plugin-internal prefixes denied at nginx), `deploy_rbac_nginx_test.sh` (`/api/internal/`, the tunnel credentials and the tunnel sync denied at nginx) | shell |
| Isolation, live | `tests/plugins_isolation_live.sh`: runs a probe inside the runner and the proxy and fails on any leak (internet, stack services, host through the bridge, `/plugins` writes, worker environments). Needs a stack started with `./redamon.sh up`; not in the gate | live |
| Official catalog, live | `webapp/src/lib/plugins/catalog.live.test.ts`: opt-in with `PLUGINS_LIVE=1` (network), optionally `PLUGINS_LIVE_EXPECT=<id>@<version>`; skipped otherwise | live |
| Real Postgres | `webapp/src/lib/plugins/{stores,lifecycle,jobs,userSkillAdoption}.pg.integration.test.ts`, `webapp/src/lib/userSkillNames.pg.integration.test.ts`, `webapp/scripts/backfill-user-skill-toggles.pg.integration.test.ts`, `webapp/scripts/e2e-rbac-cleanup.pg.integration.test.ts`, `webapp/scripts/{backfill-rbac-legacy-grants,backfill-nuclei-template-owners,backfill-rbac-root,rbac-upgrade-preview,db-push-locked}.pg.integration.test.ts`: the SQL name key, the advisory locks, the CHECK constraints, the toggle backfill, the live-check fixture cleanup's checkpoint SQL, the RBAC boot backfills (legacy grants, Nuclei template owners, Root), the read-only upgrade preview (with and without the `instance_settings` table) and the serialized boot `db push` (that one creates and drops its own throwaway database beside the one named), on a DISPOSABLE database after `prisma db push` and `scripts/apply-plugin-constraints.mjs`. Opt-in with `PLUGINS_PG_TEST_URL`; skipped otherwise, so **not in the gate**: run them after changing any of that | integration |
| End to end | `testing/e2e/tests/pluginsPage.spec.ts` (install and uninstall the `echo` test plugin) and `pluginsSkiller.spec.ts` (Skiller: analyse a seeded session, review, approve, versions, reset) | Playwright |

Hermetic doubles, all in `webapp/src/lib/plugins/__testing__/` (no production module may import
them; `noProductionImports.test.ts` checks): an in-process fake catalog and archive server on
`127.0.0.1` ephemeral ports (`fakeHttpServer.ts`, `catalogBuilder.ts`), a fake runner, a fake
Prisma, and a throwaway Ed25519 key per test. Time comes only from `src/lib/plugins/clock.ts`,
so tests pin it. On the Python side the SDK ships `FakeSdk`, `ScriptedLlm` and `make_context`
for plugin tests, and a contract suite (`sdk/contract_cases.json`) runs against both the fake
and the real Gateway.

The e2e specs need a stack started with `./redamon.sh up`. `pluginsPage.spec.ts` builds its fixtures with
`testing/e2e/scripts/make-plugin-fixtures.mjs`, which signs them with a throwaway key and prints
the `PLUGINS_EXTRA_TRUSTED_KEYS` value to set before `./redamon.sh up`. `pluginsSkiller.spec.ts`
installs Skiller from `SKILLER_DIST` (default `../../redamon-plugins/dist`, packed and signed with
a development key) or, with `SKILLER_FROM_CATALOG=1`, from the official catalog. It drives the model
through `testing/e2e/scripts/stub-llm-server.mjs`, registered as an OpenAI-compatible provider for
the run and removed at the end, and analyses `testing/e2e/fixtures/skiller-session.json`. Each
spec skips itself when its files are missing.

### Core plugins

[README.CORE_PLUGINS.md](README.CORE_PLUGINS.md) explains what is tested here. Everything public runs
in every gate, with the example plugin of `tests/fixtures/core_plugin_example/`:

| Layer | Where | Section |
|---|---|---|
| The contract: hooks, snapshot, loader, build record, safety floor, access of every hook | `tests/test_core_*.py`; `webapp/src/lib/coreHooks/*.test.ts(x)` | root-agent; vitest |
| RedAmon without a plugin stays the same | `tests/test_core_no_plugin.py`, `webapp/src/lib/corePlugins/noPlugin.test.ts` | root-agent; vitest |
| The example inside each service | `agentic/tests/test_core_plugin_*.py`, `recon/tests/test_core_plugin_stages.py`, `recon_orchestrator/tests/test_core_plugin_jobs.py`, `webapp/src/lib/corePlugins/example*.test.ts(x)` | agent, recon, recon_orchestrator; vitest |
| The updater | `services/core_updater/tests/` (build its image first: see README.DEV.md §5.3) | core_updater |
| Two readers of one rule give the same answers: signatures, schemas, versions, `owns` | the vector files in `tests/fixtures/core_*`, read by both the webapp's and the updater's tests | both |
| Generated files with a plugin's entries | `tests/test_generator_editions.py`, `tests/test_edition_consumers.py` | root-agent |
| `./redamon.sh core-plugin`, install, update and removal, with a stubbed `docker` | `tests/redamon_core_plugin_cli_test.sh`, `redamon_core_updater_overlay_test.sh`, `redamon_update_core_plugin_test.sh` | shell |
| Nothing of a private plugin is in this repository | `tooling/core_plugins/leak_check.py`; `tests/test_core_leak_check.py` tests the check itself | root-agent |

What each safety rule of the design is held by is listed in `tests/fixtures/core_safety_rules.json`,
and `tests/test_core_safety_index.py` fails when a named test is gone.

**Private plugins.** `redamon-private-plugins/` is a repository of its own that most checkouts do not
have. When it is there, the gate ends with one more section: each plugin's own tests, in the images of
the sections above and with a Core plugin where the installer puts it; the rules every Core plugin
keeps (imports, docs, manifest); that repository's tools; and the leak check with its word lists.

```bash
./redamon.sh test private                       # only that section
./redamon.sh test private <file or folder>      # a part of it
./redamon.sh test unit --require-private        # a missing checkout fails (or REDAMON_TEST_REQUIRE_PRIVATE=1)
```

Its last line begins with `private plugins:`. **Only `PASSED` there says that they were tested, and it
names what**; without the checkout the line says so and the gate stays green.

### Agent in the Loop

Agent in the Loop (the `loop/mcp` brain, the `agent-in-the-loop` skill) is tested at three levels:

| Layer | Where | Tier |
|---|---|---|
| Broker, adapter, prompt document, routes | `agentic/tests/test_loop_*.py`, `test_agent_in_the_loop_settings.py`, `test_ws_session_cap.py` (the session cap counts live runs). `test_loop_flow.py` drives a whole run (guardrail, think, tool, report) through the real broker with a scripted driver | unit |
| MCP tools, token rule, refusals, drawer, onboarding pack | `webapp/src/lib/mcp/loop*.test.ts`, `server.loopAudit.test.ts`, `src/lib/agentInTheLoop*.test.ts`, `hooks/loopStatus.test.ts`, `ChatArea.loop.test.tsx`, `ModelPicker.loopFilter.test.tsx`, `agentSessions.loop.test.ts`, `projects/import/route.loopModel.test.ts` | vitest |
| Compose and deploy wiring | `tests/redamon_mcp_env_test.sh`, `tests/deploy_mcp_env_chain_test.sh` (the switch reaches both containers) | shell |
| End to end | `testing/e2e/tests/agentInTheLoop.spec.ts`: a scripted driver over `/api/mcp-server` answers a real run against the `skiller_sqli_csrf` lab; needs a stack with `AGENT_IN_THE_LOOP_ENABLED=true` and `MCP_SERVER_ENABLED=true`, and skips itself otherwise | Playwright |

Every MCP test that stubs `MCP_KALI_EXEC_ENABLED` also stubs `AGENT_IN_THE_LOOP_ENABLED`: both
switches change `tools/list`, and a host whose `.env` turns one on would otherwise see a different
tool count from the one the test pins.

### AI Navigator

AI Navigator (the `navigator` skill) is tested at five levels:

| Layer | Where | Tier |
|---|---|---|
| Agent: router, specialists, budget, citations, wiki index, API, logging | `agentic/tests/test_navigator_*.py` (a scripted fake chat model in `navigator_fakes.py`) | unit |
| Documentation retrieval | `agentic/tests/test_navigator_docs_eval.py`: hit@3 of `wiki_search` on 67 synthetic questions (`fixtures/navigator_eval/docs_questions.json`) against floors under the measured baseline; skips without the wiki checkout | unit |
| Webapp: routes, tool callbacks, registry, relay, panel and states | `webapp/src/lib/navigator`, `src/app/api/navigator`, `src/app/api/internal/navigator`, `src/components/navigator` | vitest |
| Two tenants through the real tool callback | `webapp/src/app/api/internal/navigator/tools/tenancy.integration.test.ts`: crafted Cypher against a running agent and Neo4j; skips unless `NEO4J_PASSWORD`, `INTERNAL_API_KEY` and `AGENT_API_URL` reach them | integration |
| End to end | `testing/e2e/tests/navigator.spec.ts` (no model needed); `testing/navigator_eval/run.mjs --user <id>`: 73 cases on a real model against a synthetic seeded project, graded and written to `summary.md`, run by hand (it honours the 20 messages / 5 min limit, about 20 to 40 minutes) | Playwright / manual |

### The live RBAC route matrix

`tests/rbac_matrix_live.sh` asks the running webapp who may call which route, as rows of
`tests/fixtures/rbac_matrix/<file>.tsv` (`id`, `since`, `actor`, `method`, `path`, `body`,
`expect`, `tags`; the format is in the script's header). `baseline.tsv` is today's behaviour,
recorded on untouched code: a later change that moves an owner's answer shows up as a `FAIL`.

```bash
bash tests/rbac_matrix_live.sh baseline        # one or more files, or: all
RBAC_MATRIX_ROWS='^bl-settings-' bash tests/rbac_matrix_live.sh baseline   # re-run some rows
```

It needs a stack on `:3000` (`BASE_URL` overrides it) and prints `SKIP` otherwise; as a
`*_live.sh` it is never in the gate. It seeds synthetic accounts and projects
(`webapp/scripts/e2e-rbac-seed.mjs`: `rbac-*@e2e.local`, `rbac.test`) and always removes them
(`e2e-rbac-cleanup.mjs`, Ctrl-C included); both are fed to the webapp container on stdin, so no
image rebuild is needed. Rows never start a scan or an agent run. Response bodies are never
printed, and the internal and scanner keys are read from `.env` only for their rows. Two actors
of `p1.tsv` change the users table through `psql` in the `postgres` container: `admin_b_demoted`
(and `admin_b_as_<user>_demoted`) keeps the cookies `rbac-admin-b` got as an admin, is demoted
to `standard` just before its row and restored right after; `deleted` signs in as the
throwaway `rbac-deleted` account, which is then deleted, and replays its still-valid cookie.
`p2.tsv` adds `<user>_revoked` (for example `member_a_revoked`): the account's session version is
raised just before the row and put back right after, so the row sends a cookie of an older
version; `;hdr=<text>` / `;nohdr=<text>` check the answer's headers (the cleared cookie). With
`RBAC_IDENTITY_ENABLED` on, the webapp keeps an account it read for `RBAC_AUTHZ_CACHE_MS`, so the
runner waits that long after each of these SQL changes (it reads both values from the webapp
container and prints the wait once). A row tagged `identity:on` or `identity:off` runs only while
the webapp's switch is so and is a SKIP otherwise: with the switch off a refused cookie is kept and
`/api/auth/me` answers a bare 401, with it on the cookie is cleared and the 401 says
`session_ended`. `permissions:on` / `permissions:off` do the same for `RBAC_PERMISSIONS_ENABLED`,
which reads off while the identity switch is off, as in the webapp; the equivalence check of the
permission engine (PE-28) runs `baseline p1 p2` with the identity switch on, once with the
permissions switch on and once off, and expects the same results. `p3.tsv`'s `p3-escalation-*`
rows (step 3.11) check the permission management routes: 404 with the permissions switch off, and
with it on every refusal of a Full admin or a member (Root's powers, a missing permission, an
administration right in a set or an override, a cross-tenant grant without the password) before
any write. Its later blocks hold `/api/auth/me`'s `capabilities` and `actingAs` per account (step
3.12; they supersede `baseline.tsv`'s `bl-me-actas`, which with the permissions switch on now
names the account acted as), the sets an invite or a create starts with (step 3.13), and the
permission engine's exit criteria (step 3.16): the Read-only analyst refused on a scan start, the
agent ticket and an MCP token mint, the Recon operator's token refused `kali:exec` and its
capabilities without the two approvals, the User manager refused on a plugin install and on another
admin, and the escalations of a User manager. Each of those rows has a `permissions:off` twin where
the answer differs, and none creates anything. `p3_generated.tsv` is written by `webapp/scripts/gen-rbac-matrix-rows.mjs` (steps 3.8,
3.9; run it from `webapp/`, `--check` in `routePermissions.test.ts`, which also keeps every route's
manifest permission equal to the one its handler asks first): for each permission a route names
(those without rows are listed there in `NO_ROWS` with the reason), one representative route
checked against the route manifest, called by the seeded account whose built-in set holds it
(`operator`, Recon operator, or `member_a`, Default member: allowed), by one whose set lacks it
(`analyst`, Read-only analyst, or `noaccess`, No access: 403 naming it, `permissions:on`) and by
the same account with the switch off (allowed, `permissions:off`), each on a project it owns or on
its own account; an administration or platform permission is proved with the admins instead
(`admin_a`, Full admin, allowed; `usermgr`, an admin on the User manager profile, refused). The runner's tag handling has a
hermetic suite, `tests/rbac_matrix_runner_test.sh` (stubbed `docker` and `curl`, in the gate). Every
non-GET row sends the webapp's own `Origin`, as a browser does; a row tagged
`origin:<url>` sends that one instead, so `p2.tsv`'s `p2-xo-*` rows play a page of another site
against the identity routes, which answer 403 `cross_origin`. The
Playwright helper `testing/e2e/tests/rbacUsers.ts` signs in as any of those accounts through the
real form (`seedRbac`, `loginAs`, `cleanupRbac`); `rbacUsers.spec.ts` shows the use.

`sharing:on` / `sharing:off` follow sharing in force as the webapp decides it: `RBAC_SHARING_ENABLED` on (it reads off while the permissions switch is off) and Root's `instance_settings.sharing_policy` enabled, read once through `psql` only when the switch is on and a selected row carries the tag (the query mirrors `parseSharingPolicy`: a known setting with a wrong value reads as off; an unreadable policy fails those rows). The shared instance's Root is unconfirmed, so a switch-on pass sets the policy by SQL (`UPDATE instance_settings SET sharing_policy = '{"enabled":true}'`) and puts `{}` back after. `p4.tsv` holds Phase 4's rows (read sharing), one block per step: the owner's secrets withheld from a collaborator, my-access and the refusals on a shared project, share, change, revoke and leave, the owned and shared lists, the graph and Insights, recon, reports, versions, RoE, the auth profile and schedules, the Priority Board and remediations, traffic, the workspace and raw outputs, the activity feed, and oversight and break-glass. The seed adds three collaborators on `rbac-member-c`'s `rbac-PSHARED` (never PA, whose baseline rows expect `member_b` to get 404): `viewer` (`rbac-viewer@e2e.local`, Read), `viewer_raw` (Read with Raw data & files) and `viewer_tmp` (the share the rows revoke, grant again and leave; the next seed puts it back), and writes the fake secret `rbac-fake-share-secret-0001` into PSHARED's owner-only columns. The twelve `admin_a` rows of `baseline.tsv` that expect 404 on PA are tagged `sharing:off`: with sharing in force the admin reads PA by oversight, and those answers are `p4.tsv` rows. `p4_generated.tsv` is the generator's second output (the same `--check`): for each project permission one representative route, called by `viewer` on PSHARED and by `admin_a` by oversight on PA; an `R` permission answers as for its holder, every other level 403 naming it.

`sharingswitch:on` / `sharingswitch:off` follow `RBAC_SHARING_ENABLED` alone (it reads off while the permissions switch is off) and never read the policy. They are for a route or field gated on the switch itself, which exists with the switch on whatever Root's policy says: `/my-access`, the `myAccess` field of the project GET and list, the break-glass route (it refuses a non-Root admin 403 before it reads the policy) and the owner catalog. Their switch-off rows (`404`, no `myAccess`) are `sharingswitch:off`, and the answers with the switch on and the policy `{}` are `sharingswitch:on sharing:off` rows. A `sharing:off` row runs in both of those states, so it may only assert an answer they share.

`sharingwrite:on` / `sharingwrite:off` (step 5.2) follow write sharing in force as the webapp decides it: sharing in force, `RBAC_SHARING_WRITE_ENABLED` on (it reads off while the sharing switch is off) and Root's policy allowing write (`maxLevel` `write`, or left out, which `maxShareLevel` reads as write), read through `psql` the same way. So a write pass sets the policy with `maxLevel` written out, `{"enabled":true,"maxLevel":"write"}`, and a pass that needs the write rows off with the switch on uses `{"enabled":true,"maxLevel":"read"}`, never `{"enabled":true}`. `p5.tsv` holds Phase 5's hand-written rows, one block per step: the schedule confirmation (5.5), the owner catalog (5.7a) and who else is writing (5.11). The seed adds four Read + Write shares on PSHARED: `editor` (`rbac-editor@e2e.local`, no toggle), `woperator` (Run scans), `redteamer` (Exploitation & shells) and `coowner` (Manage); it records no owner consent, so the run toggles count for nobody until `member_c` consents (`POST /api/projects/<PSHARED>/access-policy` with its password). `p5_generated.tsv` is the generator's third output (the same `--check`): each project permission's representative request, called by those four; with write sharing in force `R`, `R*` and `W` answer as for the owner, `M` for the co-owner, and every run level is refused (no consent); with it not in force the editor reads as Read without Raw data.

`sharingwriteswitch:on` / `sharingwriteswitch:off` follow `RBAC_SHARING_WRITE_ENABLED` alone (it reads off while the sharing switch is off) and never read the policy. Write sharing not in force refuses a write grant or change 409 for two reasons: `write_sharing_off` with the switch off, `above_max_level` with it on and Root's policy at Read. So `p4.tsv`'s `p4-share-grant-write` / `p4-share-update-write` are `sharingwrite:off sharingwriteswitch:off`, and their `-capped` twins `sharingwrite:off sharingwriteswitch:on`. The `sharingwrite:on` twins (`-on`) act on `viewer_tmp` only and put it back (to Read before the 4.4 revoke, no share after its leave): the runner seeds once per run, so a row that left the seeded `viewer` at Read + Write failed every later Read-viewer row of the run (the S5 red, 27 rows). `tests/rbac_matrix_runner_test.sh` fails any row that can run with write sharing in force and raises a share other than `viewer_tmp`'s, or leaves `viewer_tmp`'s raised.

No row depends on a Kali sandbox mode: every sandbox is per person, so a row carrying a `sandbox:` tag is a LINT error (exit 2, nothing run). `p2.tsv`'s `p2-g1-*` rows check each person's own tunnel and the instance tunnel's read-only "off"; its `p2-tunnel-sync-*` rows check that the removed tunnel-sync route stays gone (401 at the middleware without a session, 404 with one).

`tests/rbac_user_audit_live.sh` uses the same fixtures to check the audit of user
administration: `rbac-admin-a` creates, edits, promotes, demotes, resets and deletes a throwaway
`rbac-audit-*@e2e.local` account, and `audit_log` must hold exactly those six rows, in order,
with that admin as actor, its email in `actor_email`, nobody in `on_behalf_of_user_id` and no
password or hash; it then checks that the act-as end row names
its target and that a logout row names who signed out, with their email. It reads both audit tables through `psql`
in the `postgres` container and prints `SKIP` without a stack.

`tests/rbac_user_delete_teardown_live.sh` deletes a throwaway `rbac-teardown-owner@e2e.local`
account whose project holds an engagement authorization, a `Domain` node and a
`recon_<id>.json`: the delete must answer 200 and leave no account, project, authorization row,
graph node or file, with the record archived as `user_deleted` and a `user.delete` row listing
the project. Its trap removes every fixture, the archive row included. It also needs the
`neo4j` and `recon-orchestrator` containers, and prints `SKIP` without them.

`tests/rbac_kali_terminal_live.sh` checks the Kali terminal gate: a member created after the
upgrade is refused a `kali-terminal` ticket and still gets a chat ticket, a member given the
`kali_terminal` legacy grant by SQL gets one (audited `agent.terminal_opened`), and, inside the
agent container (`tests/rbac_kali_terminal_live_ws.py`, fed on stdin with the tickets), a chat
ticket does not open the terminal, the holder's own Kali sandbox's `:8016` refuses an upgrade
without that instance's bearer, the shell runs as the ticket's user and project whatever the init
frame says, and `POST /ws/close` ends the open terminal with close 4403. It also needs the `agent`
container; the holder's sandbox is found by its labels, started with the holder's own project when
none runs, and removed with its output folders by the clean-up.

`tests/ghsa_w454_msf_lease_live.sh` checks GHSA-w454-6hwp-fm58 against a real `msfconsole`
without touching the sandbox's own. Each person has their own console, shared by the projects
that person may use, so the per-project lease is checked inside one person's sandbox: g1-alice's,
of the group-1 seed (`python3 tests/kali_sandbox_seed_live.py` first), found by its labels and
started with her own projects when none runs (and then stopped at the end). It feeds
`tests/ghsa_w454_msf_lease_live.py` to that sandbox, which starts a second Metasploit server from the mounted `mcp/servers` on
loopback ports 18003/18013 with a 20-second idle window, and opens a loopback reverse shell as
one project's session. Another project's `sessions -l`, `sessions -c "id" -i <id>`, `irb`,
`sessions -K`, `jobs -K` and `msf_restart` must be refused, and its forged session link
answered 409. The owner's session must survive and still answer `id`. Once the owner ends it
and goes idle, the other project gets a restarted console. It takes 3 to 6 minutes and needs
docker, python3 and the running recon orchestrator, which starts the sandbox. Pointed at the code before the fix
(`MSF_SERVER_DIR=<dir>` passed to the Python file), those refusal checks fail, which is the
advisory reproduced.

`tests/rbac_graph_counts_live.sh` checks that a read collaborator sees the owner's graph node for
node: it gives `rbac-member-c` a throwaway project `rbac-graph-counts` with a Read share for
`rbac-member-b`, writes three `Domain` nodes (each with a `Subdomain`) under it with `cypher-shell`,
and compares what `/api/graph`, `/api/insights/surface` and `/api/graph-views/execute`
count for the owner, the collaborator and an overseer (`rbac-admin-a`). With sharing in force
(the three switches on and `instance_settings.sharing_policy` enabled) all three see 3 of each and
the collaborator's text-to-cypher and node delete answer 403; otherwise the collaborator gets 404.
A member the project is not shared with gets 404 either way. It also needs the `neo4j` container.

`tests/rbac_step_content_live.sh` (RM:p4-step-content) checks that attack-chain step content is raw data: it gives `rbac-member-c` a throwaway project shared with `rbac-viewer` (Read) and `rbac-viewer-raw` (Raw data & files), writes one synthetic chain with `cypher-shell` (every value starts `rbac-fake-step-`) and reads it through `/api/graph`, the owner's ETag, a graph-shaped and a tabular saved view, maps shaped like a node or a relationship, and the current version graph. With sharing in force the owner and the raw reader get every value, and the Read share and an overseer get the chain's nodes without them (the tabular view, which names the thought, is refused with 400); otherwise the owner reads it and both readers get 404. It needs the `neo4j` container.

`tests/rbac_mcp_shared_live.sh` (RM:p4-mcp-shared, E2E P4-07) checks that an MCP token reaches a shared project only when it opts in; it needs `MCP_SERVER_ENABLED=true`. The collaborators mint their tokens through the token route: a token without the opt-in lists no PSHARED; an opted-in one lists it with `myAccess`, a read tool answers, a write tool and a natural-language question are refused with their reason, raw Cypher needs Raw data & files, the opt-in without the password answers 401, and a deleted share answers `Project not found` at the next call. With sharing not in force every collaborator token gets `Project not found` on PSHARED.

`tests/rbac_breakglass_live.sh` checks oversight and break-glass on a disposable instance (`tests/rbac_upgrade_live.sh serve several_admins`, never the running stack: break-glass needs the confirmed Root). With the switches on and the policy enabled by SQL, an admin lists and reads the member's project by oversight (two reads, one `project.oversee` row) and is refused its traffic and break-glass; after `set-root` Root opens break-glass with its password, a reason and at most 240 minutes (one row, one audit row, the owner's notice), reads the traffic, closes it, and a second one expires. With every switch off the break-glass routes and the oversight list answer 404 and the admin gets 404 on the project. It SKIPs without the images or when port 3901 is taken.

`testing/e2e/tests/rbacShareDialog.spec.ts` is E2E P4-01, P4-02 and P4-04 (step 4.12), run alone with sharing in force (it skips otherwise), a minute after any other run that looked people up as `rbac-member-c`: the owner shares PSHARED with `rbac-viewer-tmp` as Viewer through the dialog, which names the person bound, and the viewer finds it under Shared with me; an unknown email gets the route's answer and quick lookups reach the ceiling of 20 a minute; changed to Analyst, the viewer reads the captured traffic and the workspace, and back at Viewer both answer 403.

`testing/e2e/tests/rbacShareWrite.spec.ts` is E2E-P5-01's grant half and P5-02 (step 5.14), run alone with write sharing in force (it skips otherwise), a minute after any other run that looked people up as `rbac-member-c`: the owner changes `rbac-viewer-tmp` to Operator, the dialog asks the consent with the password first, and the viewer's own access is Read + Write with Run scans and Use AI agent; with Root's `membersMayGrantExploit` true (the spec sets it by `psql` and puts the stored policy back) Red-teamer asks the owner's password and is granted, and with it false Exploitation & shells is disabled with Root's reason and the route answers 409 `exploit_admins_only`, while taking it away still works. P5-01's run half (the collaborator's partial recon and chat named in the feed) is a by-hand row.

`tests/rbac_legacy_review_live.sh` checks the admin review of legacy grants: a member is refused
`/api/admin/legacy-grants` and gets no `rbac` block from `/api/auth/me`; no request adds a grant;
an admin's Keep and Remove each write one audit row; removing the `kali_terminal` grant closes the
holder's open terminal (watched inside the agent container by
`tests/rbac_legacy_review_live_ws.py`) and refuses its next ticket; the "What changed" card's
dismissal sticks. It decides only fixture accounts' grants, never `keep_all` or `remove_all`,
which would decide the stack's real members' grants. It needs the same containers.

`tests/rbac_nuclei_templates_live.sh` checks template ownership over HTTP: a member's upload cannot be overwritten, seen, deleted or selected by another member (nor reached through a free-form path), a scan's settings read drops it even when written behind the save's back, an admin overwrites and promotes it, and a deleted member's templates pass to the deleting admin. Its templates live under `rbac-e2e/` in the shared templates folder; the trap removes them.

`tests/rbac_run_credential_live.sh` checks the sandbox side: in the holder's own Kali sandbox no process holds `SCANNER_API_KEY` and PID 1's only key or token names are its instance's two inbound tokens and its sandbox key, the agent's `/graph/exec`, `/text-to-cypher` and `/traffic/exec` refuse the bare scanner key and take a run credential (an expired one, another audience's, one whose terminal has closed and a traffic one of another run are refused with their codes), and `redagraph` answers in a legacy holder's terminal (`tests/rbac_run_credential_live_ws.py`, inside the agent container). It needs the `agent` container; the holder's sandbox is found by its labels, started with the holder's own project when none runs, and removed with its output folders by the clean-up.

`tests/rbac_job_credential_live.sh` checks the scan side: the bare scanner key reads no settings or project and ingests nothing, the key with a job credential reads only that tenant and project, the agent's `/llm/*` and `/jev/*` refuse a body naming someone else, the orchestrator refuses a start without a credential or with a forged one, and a real one-phase partial recon (Shodan, on the reserved name `rbac.test`) runs with a container that holds the credential and no `INTERNAL_API_KEY` (`tests/rbac_job_credential_live_checks.py`, inside the agent container). It needs the agent and the orchestrator.

`tests/rbac_set_root_live.sh` runs the host Root commands on a disposable instance (`tests/rbac_upgrade_live.sh serve several_admins`, never the running stack: since step 2.5 every real stack has a real Root, and moving it would sign that account out). It sources `redamon.sh` and runs its own `cmd_set_root` and `_confirm_root` through a `docker` shim that sends `docker compose exec webapp` to the instance's webapp and refuses every other compose call: `set-root` moves Root to a seeded `rbac-step27-a@e2e.local` admin and on to `rbac-step27-b`, each move signing out the new Root and the one it replaced and revoking the new Root's MCP tokens; `check-root.mjs` reports it, a repeat changes nothing, and `_confirm_root` (the switch on in a scratch `.env`) keeps an unconfirmed Root without `ADMIN_EMAIL` and confirms it, signing nobody out, when `ADMIN_EMAIL` names it. The instance runs with the caller's `RBAC_IDENTITY_ENABLED` (default off); it SKIPs when `redamon-webapp:latest` has no `set-root.mjs` or port 3901 is taken. The same scripts are proved on Postgres in the gate by `tests/rbac_scripts_db_test.sh`, in a throwaway schema built from the checkout's `schema.prisma`.

`tests/rbac_instance_settings_live.sh` checks the instance settings (step 2.4) on a disposable instance: it starts `tests/rbac_upgrade_live.sh serve tunnel_rows` with `RBAC_IDENTITY_ENABLED=true` (its own Postgres and webapp on 127.0.0.1:3901, never the running stack), then checks that the boot backfill copied the tunnel and capture rows in force, that the readers answer the instance row, that an admin's TrafficMind change through `/api/admin/instance-settings` reaches the proxy config and is mirrored into its source user row (the 7.7.x reading), that tunnels are per person (the instance tunnel's "off" is taken but never mirrored into the source row and never pushed anywhere; a credential change there is refused, 409 `tunnels_per_person`), that the user settings PUT refuses a real change with 409, that the `tunnels` legacy holder passes the instance tunnel's gate but changes neither its credentials nor the capture policy, that the audit names no credential and that the removed tunnel-sync route is gone (a signed-in admin's POST finds no route, an anonymous one is refused). It needs a `redamon-webapp:latest` with the step and SKIPs otherwise.

`tests/rbac_root_live.sh` checks the Root (step 2.5) on the same disposable instance, scenario `several_admins`, with `RBAC_IDENTITY_ENABLED=true` and then off. Switch on: the boot chose the oldest admin with a password, automatic and unconfirmed, with one `system.rbac_root_assigned` row; `/api/auth/me` gives each account its type and every admin the unconfirmed Root (the header banner's data); another admin's demote, edit, disable, password reset, sign-out, act-as and delete of Root each answer 403 `root_protected`, change nothing and are audited; Root's own deletion is the 400 every account gets and its own demotion is refused; `set-root` in the instance's webapp confirms it without signing anyone out, and the admins' answer then reads confirmed. Switch off: the Root is still chosen, but `/api/auth/me` and the routes answer as after Phase 1 and nothing is refused. It needs a `redamon-webapp:latest` with the step and SKIPs otherwise.

`tests/rbac_root_admin_live.sh` checks step 2.6 (only Root manages admins, role changes, the Root transfer) on the same disposable instance, scenario `several_admins`, with `RBAC_IDENTITY_ENABLED=true` and then off. Switch on: an admin and the still unconfirmed Root get 403 `root_only` creating an admin or promoting the member; after `set-root` confirms Root, an admin still gets `root_only` on another admin (before any password), while Root promotes the member with its password (not without), whose session version rises and whose older cookie is refused, and creates an admin; the instance security policy is Root's; Root offers Root to an admin, who alone is told, accepts with its own password, and becomes Root (confirmed, by transfer) while both accounts' session versions rise and both old cookies are refused, with one `root.transfer` row; another admin cannot list the new Root's MCP tokens; a later offer is declined, another cancelled, both audited. Switch off: the transfer routes answer 404 and an admin manages admins under the Phase 1 rules, nothing bumped. It needs a `redamon-webapp:latest` with the step and SKIPs otherwise.

`tests/rbac_account_status_live.sh` checks account status in whichever state the webapp's `RBAC_IDENTITY_ENABLED` is. Switch on: an admin disables `rbac-member-c`, whose open cookie is refused at once, whose sign-in gets the generic answer (audited `auth.login.disabled`) and whose MCP token (inserted by SQL with a random hash) is revoked, the password waiting on hold; a second disable changes nothing; enabled again, the member signs in with the same password; an admin's "Sign out everywhere" refuses the member's new cookie, and the member's own (`/api/auth/sessions/revoke-all`) clears this browser's cookie and refuses the other browser's. Each change has one audit row. Switch off: disable, revoke-sessions and revoke-all answer 404, and an account disabled by SQL as the switch-on route does stays out and is restored by enable, which stays open. It reads `users`, `mcp_access_tokens` and `audit_log` through `psql`.

`tests/rbac_must_change_live.sh` checks must-change passwords (step 2.8) in whichever state the webapp's `RBAC_IDENTITY_ENABLED` is. Switch on: an admin sets `rbac-member-c` a temporary password (the default), which flags the account and raises its session version, so its open cookie is refused and the reset row says `mustChangePassword`; signed in with it, the member gets 403 `must_change_password` from other APIs and is sent to `/account?changePassword=1` by other pages, while `/account`, `/api/auth/me` and `/api/auth/password-policy` answer and a common password is refused; its own change re-issues the login cookie, which then reaches everything; an admin who unticks the choice sets a password that is not temporary. Since step 2.10 each of these resets carries a reason (the member has signed in before) and raises the session version, unticked too. Switch off: the same reset flags nothing and the policy route answers 404. Root's short-password prompt is left to the unit tests (it would change the real instance settings row). It SKIPs on an image without the step.

`testing/e2e/tests/rbacInvite.spec.ts` is E2E-P2-06 (step 2.9), run with `RBAC_IDENTITY_ENABLED` on (it skips otherwise): `rbac-admin-a` invites `rbac-invitee-p2-06@e2e.local` from the Users page and copies the link; a second browser context opens it, lands on `/invite` with the token gone from the address and `Referrer-Policy: no-referrer` on both hops, sees the policy, sets the password and is signed in as a member; a third context opening the same link gets the invalid page. The `p2-invite-*` rows of the route matrix check the same routes without making an account. `skipFirstRunScreens` (in `rbacUsers.ts`) dismisses the first-run screens in a context that never signs in.

`testing/e2e/tests/rbacResetCredentials.spec.ts` is E2E-P2-08 (step 2.10), run with `RBAC_IDENTITY_ENABLED` on (it skips otherwise): while `rbac-member-c` is signed in, `rbac-admin-a` resets its credentials from the Users page with a reset link and a reason; the member's open session ends (its cookie answers 401 and the page reloads to `/login`); the member opens the link, chooses a password and is signed in, and the reset notice (who, when, the reason) is shown once; a later sign-in shows none. It counts the member's `auth.login.after_reset` rows through psql in the postgres container: one after the first sign-in, still one after the next. The `p2-reset-*` rows of the route matrix check the refusals of `POST /api/users/[id]/reset-credentials` without resetting anyone.

`testing/e2e/tests/rbacTunnels.spec.ts` (step 1.10) holds under either `RBAC_IDENTITY_ENABLED` setting: the `tunnels` legacy holder changes the chisel URL from Global Settings (switch off: the page's Save, read back from its own settings row; switch on: the Tunneling section's own Save, read back from `/api/admin/instance-settings`, and only while the instance's tunnel is unconfigured, else it skips rather than replace it), a member without the grant sees the status only, an admin keeps the controls, and no browser reads the credentials.

`tests/rbac_account_live.sh` is E2E-P2-09 (step 2.11) on the disposable instance (`tests/rbac_upgrade_live.sh serve several_admins`), with `RBAC_IDENTITY_ENABLED=true` and then off; it waits once for 65 s. Switch on: a member's login cookie lives 168 h and an admin's 12 h, the admin's token carrying `adm`, its idle limit `idl` and its last activity `lat`; the member's own email change is refused without its current password (nothing written) and done with it (stored lowercased, one `user.email_changed` row, a notice), its next sign-in with the new address shows the notice once, My activity (`/api/account/activity`) lists the change, and the old address no longer signs in; an admin changing the member's email needs its own password and the notice names the admin. It then sets `admin_idle_minutes` by SQL (only this instance may change): an admin signed in under a 1-minute limit and idle for 65 s is sent to `/login` and refused 401 `session_ended`, while one signed in under a 2-minute limit is still in and is handed a refreshed cookie (same expiry, `lat` moved), not again a moment later. Switch off: 7-day cookies with no lifetime claim, the email changes without a password (a `user.update` row, no notice), My activity 404. It SKIPs on an image without the step. The `p2-email-*`, `p2-lifetime-*` and `p2-activity-*` rows of the route matrix check the refusals and the cookie lifetimes on the running stack without changing any address.

`tests/rbac_act_as_live.sh` checks impersonation (step 3.14) in whichever state the webapp's switches are: with the permissions switch on, act-as takes the admin's password, the instance's reason rule and a duration; `/api/auth/me` names whom it acts as; the start row holds the reason and duration and the member gets a notice; the never-list answers 403 `not_while_acting_as` with an `act_as.refused` row each; acting as another admin is Root's and the User manager may not act as anyone; Stop, a disable and a sign-out end it once with their `endedBy`; and a saved copy of the cookie replayed after a sign-out, a newer act-as or a Stop acts as nobody. Switch off: Phase 2's act-as. The unit side is `webapp/src/lib/authz/actAs.test.ts` (the rule, the policy, the token binding), `actAs.endings.test.ts` (every way it ends, once), `actAs.sockets.test.ts` (an end closes that impersonation's agent sockets), `actAsRefusals.test.ts` (the never-list) and `webapp/src/app/api/auth/act-as/route.{impersonation,replay}.test.ts`.

`tests/rbac_approval_cap_live.sh` checks that the agent honours approval permissions (step 3.9b) after the agent and the webapp are rebuilt: the webapp's `agent` ticket carries `cap`, tickets with a narrower `cap` are refused the approval, the dangerous-tool confirmation and the Fireteam member confirmation with `permission_required` inside the agent container (`tests/rbac_approval_cap_live_ws.py`), and each accepted answer leaves an `agent.approval` / `agent.tool_confirmation` row naming the real person.

`tests/rbac_ticket_tenant_live.sh` checks the tenant/person split (step 5.3) after the agent and the webapp are rebuilt: every ticket the webapp mints names the project's owner as `ten` beside `sub`; inside the agent container (`tests/rbac_ticket_tenant_live_ws.py`, with tickets it signs itself, since a collaborator mints no agent ticket until step 5.6 opens Use AI agent) an empty `ten` is refused, a close for a collaborator ends their chat socket and terminal and leaves the owner's open, `/agent-session/stop` takes no user, and the collaborator's terminal shell runs as the owner. The unit side is `agentic/tests/test_ticket_tenant_actor.py` and the interop test `agentic/tests/test_ws_ticket_interop.py`.

`tests/rbac_decision_check_live.sh` checks that answers are re-checked when made (step 5.4) after the agent and the webapp are rebuilt: `POST /api/internal/agent/authorize-decision` takes only the internal key, admits the project's owner and refuses a member the project is not shared with (`project_not_visible`, with an `agent.decision_refused` audit row); inside the agent container (`tests/rbac_decision_check_live_ws.py`) a socket whose ticket's `cap` still holds every agent permission is refused each answer when the person no longer reaches the project. The unit side is `agentic/tests/test_decision_check.py` and the route's `route.test.ts` / `route.toggles.test.ts`.

`tests/rbac_writers_live.sh` checks the second-writer refusal (step 5.11) in whichever state the switches and Root's sharing policy are. On a throwaway project of `rbac-member-c` with no target (a start the check failed to refuse ends in the start path's 400, never a scan), a live TriageRun row of `rbac-member-b` stands for another person's writer. Sharing in force: `GET /api/projects/<id>/writers` names member B's run by email, never by id; the owner's agent ticket, full recon start and GVM start answer 409 `project_writer_busy` naming member B, with no version frozen; once the run is marked completed the ticket is minted and the list is empty. Sharing not in force: the ticket is minted with the run live, the writers route answers 404 and no start is refused as a second writer. It also checks the agent's per-run check (step 5.11 follow-up; needs the agent up): `POST /api/internal/agent/writer-check` takes only the internal key and answers as the ticket does, and inside the agent container (`tests/rbac_writers_live_ws.py`, a ticket signed with the agent's secret) member B opens the agent socket while nobody writes, the owner then starts a writer (an owner's TriageRun row), and member B's next message and a resume are refused with `project_writer_busy` naming the owner and no conversation row ever appears for its session (a started query's first save would create it), the owner's own socket with a 201-character session id is refused its message too (the check's 400 refuses everyone), the agent logs no run start for either session, while the owner's own run is allowed; with sharing not in force the check allows both. In every state a 201-character session id is never signed (the ticket answers 400 `invalid_session_id`). The unit side is `agentic/tests/test_run_writer_check.py` and the route's `route.test.ts`. `tests/rbac_e10_writers_live.sh` is experiment E10: the scan's port-scan graph writer and the agent's chain writer (`tests/rbac_e10_writers_live_driver.py`, in the agent container, synthetic hosts on 198.51.100.0/24, nothing scanned) write one project at once for three rounds, against a baseline of the scan writer alone; it reports constraint errors, deadlocks, lost or duplicated writes and ends with `E10 RESULT: SAFE` or `UNSAFE`, the record that sets `SECOND_WRITER_POLICY` in `lib/authz/projectWriters.ts`.

`tests/test_chain_tenant_graph_live.py` (the review of step 5.3) proves against the live Neo4j that a run never writes into another tenant's attack chain: a second tenant creating a chain with the owner's chain id changes nothing on the owner's chain, its first step neither lands nor hangs off it, and the owner's own step still lands. It self-skips unless the driver imports and a database answers; run it in the agent image, `docker run --rm --network redamon-network -v "$PWD:/repo" -w /repo -e PYTHONPATH=/repo:/repo/agentic -e NEO4J_URI=bolt://neo4j:7687 -e NEO4J_USER -e NEO4J_PASSWORD redamon-agent python -m pytest tests/test_chain_tenant_graph_live.py -v`.

`tests/rbac_retenant_live.sh` (step 5.12a, experiment E9) re-tenants a synthetic project (`rbac-retenant-<random>`) on the live Neo4j: every label the schema lists moves with equal counts and none stays under the old owner, a legacy label is swept, a muted finding, a stamped relationship and the relationship count survive, a sibling project and a reference CVE are untouched, a second call moves nothing, the reverse call restores the owner and a twin under the new owner is refused before anything moves; it prints two `E9:` lines (counts, time). By default it uses the running agent's image copy of `graph_db` (a stale image is a FAIL); `RETENANT_LIVE_SOURCE=tree` mounts the checkout in a one-off agent container, `RETENANT_LIVE_BULK=<n>` sizes the bulk label. Any switch state.

`tests/rbac_revocation_live.sh` (step 5.9, the queued-scan, schedule and socket half of E2E-P5-04) shares a throwaway project of `rbac-member-c` at Read with `rbac-member-b`, gives member B a queued full recon an hour away and a schedule 30 days away, and revokes the share: 200 `socketsClosed: true`, the job cancelled and the schedule paused (`actor_no_access`) each with its audit row, a `schedule_paused` notice for the owner, the webapp's `[rbac] revocation reason=share_revoked` and the agent's stop and close for member B on that project; a second revoke is 404. With sharing not in force the share routes answer 404 and member B's work stays.

`tests/rbac_conversations_live.sh` (step 5.8, E2E-P5-07) writes one conversation each for `rbac-member-c` (A) and `rbac-member-b` (B, a Read + Write share with Use AI agent, the owner's consent given) on a throwaway project, straight to Postgres. With write sharing in force B's conversation is hidden from A, readable and read-only once B shares it, hidden again once B stops, and readable under A's *Co-owners can read every session of this project*; `rbac-member-a` gets 404 throughout. With it not in force the conversation stays hidden and the share and policy routes answer 404.

`tests/rbac_transfer_live.sh` (step 5.12, E2E-P5-08) offers a throwaway project of `rbac-member-c` (with a schedule, the consent, a fake CypherFix token and synthetic `Domain` nodes) to `rbac-member-b`: the offer without the password and the accept with a wrong one are refused; after the accept B owns it, A is a co-owner with Manage, A's schedule is paused, the consent and the token are cleared and the token listed for B to pick again, every node is under B and none under A, the offer is completed with its audit rows and a second accept finds none (`== 19 passed, 0 failed ==` and an `E2E-P5-08:` line). With write sharing not in force every transfer route answers 404 (5 checks). It needs the agent and Neo4j too, both built from step 5.12b or later.

`tests/rbac_user_deletion_live.sh` (step 5.13, E2E-P5-09) has `rbac-admin-a` delete a throwaway member who owns a shared project, an unshared one and a share of `rbac-member-c`'s project with a queued scan: the plan lists the three, the delete is refused 409 while the shared project is unresolved, the admin offers it to `rbac-member-b`, who accepts, and the delete then tears down the unshared project, keeps the transferred one under member B, removes the share and cancels the queued scan (`account_deleted`); the admin's forced transfer is refused (Root's alone). With `ROOT_EMAIL` and `ROOT_PASSWORD` set, on the disposable instance only, Root also forces a second shared project to member B. With write sharing not in force the plan answers 404 and the delete tears every project down as before.

`tests/rbac_device_sessions_live.sh` checks device sessions (step 6.10) in whichever state the webapp's `RBAC_GOVERNANCE_ENABLED` is (with the identity and permissions switches it needs). Switch on: `rbac-member-c` signs in from two browsers (two `user_sessions` rows), each lists both with itself `current`, one revokes the other, which is refused at its next request (401 `session_ended`) while the first goes on; a second revoke changes nothing; one `user.session_revoked` row names the session, never its browser; `rbac-admin-a` revokes the first browser through `/api/users/<id>/sessions/<sid>` (audited by the admin); the member is refused on the admin route and the admin's own account there is 400 `own_account`; a sign-out ends its row (`ended_by` `sign_out`) and a copy of the cookie is refused. Switch off: the four routes answer 404 and a sign-in writes no row. It reads `user_sessions` and `audit_log` through `psql`.

`tests/test_e2e_bola_live.sh` is the two-user cross-tenant test with its own fixtures (`webapp/scripts/e2e-bola-seed.mjs`: `bola-*@e2e.local`, removed before and after the run by `e2e-bola-cleanup.mjs`, both fed on stdin): ownership of projects, graph, exports, conversations, presets, scans and user settings, the admin's act-as chain, and every case of the RBAC hardening (shell sessions, tunnel read and write, template overwrite, emergency stop scope, MCP reload, terminal ticket, a stdio MCP test, the browser's project read) for a member created after the upgrade and for `bola-legacy@e2e.local`, who holds the three legacy grants. It never presses the instance-wide stop, reloads the agent's MCP set or writes a tunnel. With sharing in force (the switch and Root's policy) the admin who is not acting reads member A's project by oversight (200, and two reads leave one `project.oversee` row) where it otherwise gets 404.

### The RBAC upgrade harness

`tests/rbac_upgrade_live.sh` runs a webapp image's own startup list (its `/app/entrypoint.sh`
without its last line, the server start) against synthetic 7.7.x-shaped databases, in throwaway
containers on a private network, and checks what the upgrade did. The scenarios are full dumps
in `tests/fixtures/rbac_upgrade/` (one admin, several, none, passwordless admins, tunnel and
capture rows, members with and without passwords), made with the pinned image
`redamon-webapp:rbac-7.7.2` so they keep the 7.7.x shape while `redamon-webapp:latest` moves
on. It checks each fixture with `checks.sql` against `expected/<scenario>.out` before the run;
after every run it asserts that the row count of every table and every `users` column are
unchanged, and diffs `checks.sql` then `checks_after.sql` (what the upgrade adds: legacy
grants, Nuclei template owners, the identity columns at their defaults, the instance settings
row and the Root the boot chose in it, the empty invite and permission tables, the legacy-grant
conversion's marker, the empty sharing tables, the MCP token sharing columns at their defaults,
the stored sharing policy `{}`, and the empty governance tables: plugin access rules, device
sessions, instance LLM providers with their assignments and usage, `byo_llm_forbidden` false and
no audit retention change waiting) against `expected/<scenario>.after.out`; against
`expected/<scenario>.after.identity.out` when only `RBAC_IDENTITY_ENABLED` is on in the
caller's environment (the instance settings marker records the switch on); against
`expected/<scenario>.after.permissions.out` when `RBAC_IDENTITY_ENABLED` and
`RBAC_PERMISSIONS_ENABLED` are both on (the boot then records the identity switch on and
converts the legacy grants: every held grant lapses, since no fixture holds a Keep decision).

```bash
bash tests/rbac_upgrade_live.sh all twice parallel failure preview serve-check   # the regression chain
RBAC_UPGRADE_SCENARIOS='^one_admin$' bash tests/rbac_upgrade_live.sh twice
bash tests/rbac_upgrade_live.sh serve several_admins   # 127.0.0.1:3901 until Ctrl-C
bash tests/rbac_upgrade_live.sh selftest               # offline: oracles, preview reader, cookie minter
bash tests/rbac_upgrade_live.sh downgrade              # back to the pinned 7.7.2 image, then up again
```

`twice` runs the list twice; `parallel` starts two containers at once (several webapp copies);
`failure` deletes a backfill's marker, holds a lock on the table it reads and re-runs only that
backfill with a 2 s `lock_timeout`: it must log the failure, exit 0 and write no marker, and the
next run completes it (`RBAC_UPGRADE_FAIL_BACKFILL` picks the backfill: `user-skill-toggles`,
`rbac-legacy-grants`, `nuclei-template-owners` (locked on `audit_log`: with no template file it
reads nothing else), `rbac-instance-settings`, `rbac-root`, or `rbac-legacy-overrides` with the
permissions switch on; the Root choice skips on its data, so that preset also clears the Root it
chose). `preview` runs the image's upgrade preview on the fixture before the list, as
`./redamon.sh update` does: it must write nothing, exit 10 exactly when it has something to
review, and name what the run then wrote (Root, legacy grants, tunnel rows, instance settings
sources, stdio servers that stop loading, bearers read from the environment), diffed against
`preview_after.sql`. `serve-check` boots the server and signs every fixture account in: the
`capabilities` of `/api/auth/me` must equal `expected/<scenario>.capabilities[.identity|.permissions].out`
(picked by the switches as the `.after` files are), a 7.7.x cookie (`{sub, role}`, no `sv`, no
`sid`) must answer the same and one signed with another secret 401, and each account must list
only its own projects. `downgrade` boots the new image with every switch on, writes RBAC state in
every table and column the release adds (`downgrade_state.sql`), revokes a real device session,
runs the preview's `--downgrade` report and its `--downgrade-sql` reset, then the pinned 7.7.2
image's list: its `db push --accept-data-loss` must drop every table and column the report
listed, and its server must refuse the disabled and invited accounts, give a restricted member
a member's rights, hide the shared project and accept the revoked session until `AUTH_SECRET`
changes; the new image's list again recreates the defaults (Root unconfirmed, instance settings,
legacy grants) and the disabled account signs in after `scripts/reset-password.mjs`.
`serve` boots the server on the scenario database with fake secrets, the
disposable instance for checks that would move or sign out the dev stack's own admin. It needs
Docker, `redamon-webapp:latest`, `redamon-webapp:rbac-7.7.2` and `postgres:16-alpine` (and
`python3` for `preview`, `serve-check` and `selftest`), and prints `SKIP` without one (it never
pulls or builds); as a `*_live.sh` it is never in the gate.
The fixtures' README explains the password, the regeneration (`regen` mode) and how to rebuild
the pinned image with `git archive 442debbf:webapp | docker build -t redamon-webapp:rbac-7.7.2 -`.

### The scripted stub model (agent runs without a real LLM)

`testing/e2e/scripts/stub-llm-server.mjs` answers an agent prompt with `OK.`, which the agent
cannot parse, so a run stops at once. Its scripted mode drives a real run: `STUB_LLM_SCRIPT=<file>`
names a JSON list of turns `{match, content, delayMs?, repeat?, note?}`. A request takes the first
unused turn whose `match` is a substring of the latest user or tool message; the turn is then
spent unless `repeat` is true; with no hit the stub answers as before. `content` is sent as is, or
as JSON when it is an object. A delayed streamed turn sends SSE comments while it waits, so the
provider's 120 s read timeout does not cut it. `GET /__calls` lists which turn answered each call.

| The agent asks | Latest user message contains | It expects |
|---|---|---|
| scope guardrail (at the start, and again on every resume until a step has run) | `for a penetration testing scan:` | `{"allowed": true, "reason": "..."}` |
| intent router | `You are classifying a penetration testing request` | `{"required_phase", "attack_path_type", "confidence", "reasoning"}` |
| think node (every iteration) | `what is your next action` | one `LLMDecision` JSON: `thought`, `reasoning`, `action`, plus `tool_name`/`tool_args`, `phase_transition`, `completion_reason` as the action needs |

The scripts in `testing/e2e/scripts/stub-llm-scripts/` (guardrail and router turns are `repeat`):
`approval.json` asks for the exploitation phase (the phase approval prompt), then completes;
`kali-shell-env.json` calls `kali_shell` with `env | grep -cE '...' || true` (a tool confirmation
first; `|| true` because a non-zero exit makes `kali_shell` report an error without the count), then
completes; `long-run.json` answers its first think turn after 120 s. To use one, start the
stub on the address the agent reaches the host by (`docker exec redamon-agent getent hosts
host.docker.internal`), register it as an `openai_compatible` provider of the project's owner
(`http://host.docker.internal:<port>/v1`) and set the project's `agentOpenaiModel` to
`custom/<providerId>`. One stub per run: turns are spent per process. The fixture cleanup
(`e2e-rbac-cleanup.mjs`) also clears the fixture projects' graph nodes (shared `CVE`, `MitreData`
and `Capec` nodes stay) and the checkpoint rows of their agent runs, and of any `rbac-*` session
whose user and project are both gone, before it deletes a row; when Neo4j or the checkpoint delete
fails it deletes nothing and exits 1, so a rerun finishes the job. The matcher has its own test,
outside the gate:

```bash
node --test testing/e2e/scripts/stub-llm-server.test.mjs
```

### Two oracles, and only one of them runs in the gate

Some unit-tier files mix hermetic checks with checks that need a live Neo4j and
self-skip without one. The graph-schema suites are the example, and the split is
deliberate rather than accidental:

| Check | Needs a database | Runs in the gate |
|---|---|---|
| every relationship/property the CODE writes is documented (`test_graph_writes_documented.py`) | no | **yes** |
| every relationship/property in a LIVE graph is documented (`test_schema_catalog.py`) | yes | no, skips |

Both are needed because neither sees everything. The code scan misses the 22
labels written with `SET n += $props`, where the property names are assembled in
Python and appear in no file. The live graph misses every feature this
particular deployment never ran.

So a green gate does NOT mean the live-graph checks passed - it usually means
they skipped. Run them against a stack before trusting a schema change:

```bash
NEO4J_PASSWORD="$(grep '^NEO4J_PASSWORD=' .env | cut -d= -f2-)" \
docker run --rm --network host --entrypoint python3 \
  -e NEO4J_URI=bolt://localhost:7687 -e NEO4J_USER=neo4j -e NEO4J_PASSWORD="$NEO4J_PASSWORD" \
  -v "$PWD:/work:ro" -w /work redamon-recon:latest recon/tests/test_schema_catalog.py
```

Mute Rules (node filters in the code) have the same split. The unit tier pins
the rule decisions against a fake graph and a mocked Prisma; three checks need
real services and skip in the gate. Run them after touching the engine
(`graph_db/node_filters/`, `node_filter_mixin.py`) or `webapp/src/lib/nodeFilterRun.ts`:

| Check | Needs | How to run |
|---|---|---|
| the sweep's real Cypher: keyset paging, the guard re-check in the mute write, tenant scoping, `updated_at` never touched (`tests/test_node_filters_graph_live.py`) | Neo4j | the command in the file's docstring (agent image, on `redamon-network`) |
| one live apply per project, decided by Postgres's serializable transaction (`webapp/src/lib/nodeFilterRun.integration.test.ts`) | Postgres | set `DATABASE_URL`; the command is in the file's header |

### Tradecraft

Tradecraft ([README.TRADECRAFT.md](README.TRADECRAFT.md)) is tested at four levels:

| Layer | Where | Tier |
|---|---|---|
| Agent units: ingestion stages, search, reading, the librarian, Library now (with the real think node and prompt builders), the job runner, the conversion | `agentic/tests/test_tradecraft_*.py`, on doubles: the web through `tradecraft_doubles.py` (`FixtureFetcher`, the generated fixture sites of `fixtures/tradecraft_sites/`), the page store through `tradecraft_memory_store.py`, the clock through `tradecraft/clock.py` (`FakeClock`), a scripted fake model | unit |
| Contracts | `agentic/tests/fixtures/tradecraft_contract/` (valid and invalid bodies, `enums.json`) parsed by `test_tradecraft_contract.py` and by the webapp's `agentContract` tests; the web double and the real `GuardedFetcher` held to one behaviour (`test_tradecraft_fetcher_contract*.py`, the integration half against a local `http.server`) | unit / integration |
| Webapp: routes, the field parsers, the catalog, the screens | `webapp/src/lib/tradecraft`, `src/app/api/users/[id]/tradecraft-resources`, `src/components/settings/tradecraft`, on the in-memory Prisma double `src/lib/tradecraft/__testing__/tradecraftDb.ts` and the agent double `agentDouble.ts` | vitest |
| Postgres: the page store's statements, search, the swap, claims, the conversion | `agentic/tests/test_tradecraft_*_integration.py`, `webapp/src/**/*.pg.integration.test.ts` | integration (skip without their database) |

The Postgres files run on a disposable database, never on the stack's:

```bash
tooling/scripts/tradecraft_pg_testdb.sh up        # start (or reuse) redamon-tc-pgtest, 127.0.0.1 only
tooling/scripts/tradecraft_pg_testdb.sh push      # push webapp/prisma/schema.prisma into the template
TC_PG_DB=tc_mine tooling/scripts/tradecraft_pg_testdb.sh db                     # your own copy of the template
TC_PG_DB=tc_mine tooling/scripts/tradecraft_pg_testdb.sh agent tests/test_tradecraft_store_integration.py
TC_PG_DB=tc_mine tooling/scripts/tradecraft_pg_testdb.sh web src/lib/tradecraft/curation.pg.integration.test.ts
tooling/scripts/tradecraft_pg_testdb.sh down      # remove the container and its state file
```

`up`, `push` and `reset` are heavy (one at a time); each copy made with `db` is a database of its own, so several
people or sessions can run at once. The password lives in a mode-600 state file outside the repository and reaches the
tests through their environment only.

Two measurements run by hand: the search measurement (`agentic/tests/test_tradecraft_eval_integration.py`, 100
questions over a fixed corpus, on the harness) and `tooling/scripts/tradecraft_store_perf.sh` (the page store at
volume). **The end-to-end matrix** (`tooling/scripts/tradecraft_e2e/README.md`) attacks two Tradecraft labs
(`testing/guinea_pigs/tc_sqli_pg_waf`, `tc_ssrf_metadata`) and the older labs with the library on, off and in Search
only, in parallel lanes, and checks the agent's traces. It needs the stack, a real model and a library built once from
the default presets for the e2e owner only (`tooling/scripts/tradecraft_e2e/library.py`: `plan`, `models`, `build`,
`snapshot`, `restore`, `status`; each matrix run restores the snapshot), so it is a live run started by hand, never part
of the gate. Its unit tests (`tests/test_tradecraft_matrix_runner.py`, `tests/test_tradecraft_matrix_library.py`) are in
the gate; a root test file whose name holds `_e2e` would be tiered
`integration` and never run by `./redamon.sh test unit`.

The shell section holds three Tradecraft guards: `tests/tradecraft_cache_volume_test.sh` (the old page-cache volume is
removed once by `redamon.sh update`, with `docker` stubbed), `tradecraft_no_cache_names_test.sh` (no page-cache name in
the code) and `tradecraft_no_new_env_test.sh` (no new environment key in the agent, the webapp or `.env.example`).
`tests/rbac_scripts_db_test.sh` runs on a throwaway database, and it and `tests/scan_timeline_db_test.sh` skip when
their containers or the repository are not there (an export).

A failing file is reported with the command to re-run it on its own:

```
  FAIL  redamon_governor_test.sh (exit 1) — re-run: bash tests/redamon_governor_test.sh
```

---

## Tiers and auto-tiering

Three markers: `unit`, `integration`, `live`. Rather than editing hundreds of
files, each `conftest.py` auto-marks by **filename**:

- `*_integration.py`, `*_skill.py`, `*_e2e*` -> **integration**
- `live_*`, `*_live*`, `*_smoke*`, `smoke_*` -> **live** (self-skip when a stack is down)
- everything else -> **unit**

Override with an explicit `@pytest.mark.{unit,integration,live}`, on the file or
on a single test inside it.

The gate engine (`tooling/scripts/pytest_isolated.py`) infers the same tiers from the
filename to pick which FILES to run, so the two must stay consistent - and it also
passes the tier to pytest as `-m`, so a single test that has opted out of the tier
its filename implies is honoured. Without that `-m`, filename selection alone
cannot see inside a file: a wall-clock test marked `integration` still ran in the
unit gate and failed whenever the parallel run loaded the host.

---

## Determinism: why each test file runs in its own process

A large body of these tests was written for the old per-file
`python -m unittest tests.test_x` runner, where **every file was its own process**.
Many of them, at import time:

- stub `langchain`/`langgraph` into `sys.modules` (`if X not in sys.modules: ...`), and
- **bake real tool objects against a fake `@tool` decorator** during import.

In a single shared pytest process this is order-dependent: whichever file is
collected first decides for all of them, so e.g. the Shodan tool silently becomes
a `MagicMock` and its tests fail with *"a coroutine was expected, got
`<MagicMock>`"*. This is exactly the class of phantom failure that sends an AI
author "fixing" code that was never broken.

The fix is structural: the gate runs **each test FILE in its own pytest
subprocess**, parallelized, via `tooling/scripts/pytest_isolated.py`. That reproduces the
isolation the tests were designed for and makes the gate deterministic.

Consequences you must know:

- `./redamon.sh test` / `./agentic/run_tests.sh` are deterministic. Prefer them.
- Running `pytest -m unit` over the **whole tree in one process** is *not* the gate
  and may show phantom failures from legacy import-time stubbing. Each
  `conftest.py` adds a `pytest_ignore_collect` that makes a single-process
  `-m unit` run at least skip importing the heavier integration/live files, but
  per-file isolation is still the source of truth.
- A single file, or a single node id, is already isolated — use that while iterating.

Two determinism helpers also live in every `conftest.py`:

- an autouse `_ensure_event_loop` fixture (restores a usable event loop after a
  `unittest.IsolatedAsyncioTestCase` sets it to `None`), and
- the auto-tiering + `-m unit` path-scoping hooks above.

---

## The surgical loop (iterate cheaply)

Each containerized full run costs latency + context. When a test is red, do NOT
re-run the whole suite. Read the precise failure and re-run just that test:

```bash
# one node id, single process (isolated), short traceback:
./agentic/run_tests.sh tests/test_execute_nodes.py::TestCheckRoeBlocked::test_forbidden_tool_blocked

# stop at first failure while iterating, re-run only last failures:
./agentic/run_tests.sh tests/test_foo.py -x
./agentic/run_tests.sh tests/test_foo.py --lf
```

`addopts` in each `pytest.ini` already sets `-ra --tb=short --strict-markers -p
no:cacheprovider` for concise, deterministic output.

---

## Coverage

`./redamon.sh test coverage` (or `./agentic/run_tests.sh coverage`) runs the
unit+integration tiers with `pytest-cov` and prints per-section totals.
`COVERAGE_FILE=/tmp/redamon.coverage` keeps root-owned `.coverage` files out of
the bind mount.

Coverage runs **serially with `--cov-append`** (parallel appends can corrupt the
data file). The floor is enforced with `--cov-fail-under`; set it per section via
`REDAMON_COV_FLOOR` (an override for every section), or use the defaults in
`tooling/coverage-floors.sh`. The agent floor is 79; every other section has
an explicit 0, pending measurement.

To **ratchet** a floor: run coverage, read the section total, set the floor to
`floor(total) - 2`. Measured agentic total (unit+integration) is **81%** — once
the import-time pollution was fixed, real coverage was far above the depressed
41% the old polluted `discover` run reported — so the agentic floor is **79**
(shared by both runners). supply_chain baseline
to beat is 72%.

> **The floor guards against rot, not quality.** Because an AI writes these tests,
> the number is gameable by hollow tests that execute code and assert nothing. The
> real quality gate — mutation testing on security-critical modules — is future
> work. The interim defense is the authoring rules below.

---

## Test-authoring rules (hard rules)

1. **Assert on behavior and output, not mere execution.** A test that runs code
   but checks nothing is worse than no test — it inflates coverage and asserts
   nothing.
2. **Name each test as the guarantee it enforces**
   (`test_edit_rejects_non_unique_target`), never `test_edit_2`. The name is the
   spec a human reviews.
3. **Do not assert "current behavior" you have not confirmed is correct.** Tests
   must not enshrine bugs. If a test reveals a real bug, mark it
   `@pytest.mark.xfail(strict=True, reason=...)` and surface it — do not rewrite
   it to pass.
4. **Never mock the unit under test.** Keep an `integration` test that exercises
   the real dependency so the mocks cannot drift from reality.
5. **Never mutate global state (`sys.modules`, `os.environ`, cwd) at import time.**
   Use fixtures or `mock.patch.dict(sys.modules, {...})` / `mock.patch.dict(
   os.environ, {...})` scoped to a single test. If you must shim at import time
   (e.g. to import a module on bare Python), **capture the originals and restore
   them in `tearDownModule()`** — see `agentic/tests/test_t14_prompt_injection_previews.py`
   for the reference pattern. Leaving a stub in place drops later-imported victims
   to 0% coverage and breaks their collection.

### Environmental prerequisites (bucket 2)

A test that needs a live stack, a network service, a tool binary, or git HEAD
must **self-skip cleanly** (`skipUnless`/`skipIf` / `raise unittest.SkipTest`),
never hard-fail. If it currently hard-fails on a missing prerequisite, that
missing skip-guard *is* the bug.

---

## Adding a test to a tier

- **unit**: name it `test_*.py` with no special suffix. It must be hermetic (no
  network, no running stack) and pass in its own process.
- **integration**: name it `*_integration.py` / `*_skill.py`, or add
  `@pytest.mark.integration`. It may reach across layers / use heavier deps.
- **live**: name it `live_*` / `*_live*` / `*_smoke*`, or add `@pytest.mark.live`,
  and make it self-skip when the stack/service is absent.

---

## Future work / next steps

- **CI**: run the unit gate on every PR and the full `all` tier nightly.
- **Mutation testing** on the security-critical modules (supply-chain, auth /
  access control) as the *real* quality gate — coverage alone is not one.
- **HTTP record/replay** (`respx` / VCR) so the `live` tier shrinks.
- **Playwright e2e** wired into the gate (see `testing/e2e/`).
