# The recon settings registry

Every parameter of the recon pipeline is described once, in
[`recon_settings/registry.yaml`](../../recon_settings/registry.yaml). Before it,
the same facts lived in eighteen places kept aligned by hand.

This page is why it exists and what it guarantees. For the parameters
themselves, read the generated
[Project Settings Registry](https://github.com/samugit83/redamon/wiki/Project-Settings-Registry)
wiki page; for how to add one, the `project-settings-cascade` skill.

---

## The split

Prisma stays the source of truth for the database, so it owns which columns
exist, their type and their `@default()`. The registry never restates any of
those: the build joins them. Copying a default in would create a third
definition of a value that already has two, which is the drift this removes
rather than adds.

| Lives in | Holds |
| --- | --- |
| `webapp/prisma/schema.prisma` | existence, type, `@default()`, `@map` |
| `recon_settings/registry.yaml` | `runtime_key`, `bounds`, `validator`, `zero_means`, `fallback`, `coerce`, `unit`, `tool`, `phase`, `traffic`, `roe_capped`, `governor`, `stealth`, `mcp`, `readable`, `share`, `meaning`, and the `tools:` blocks |
| a Postgres row | one project's actual values |

Descriptions never enter the database. A description is identical for every
project, so it is metadata about the schema rather than data about a project;
storing it in Postgres would mean a migration to fix a typo and would force the
recon pipeline — Python, in a container spawned per scan — to take a database
dependency just to know what a field means. It also preserves a property the MCP
surface advertises: `describe_recon_settings` answers when Postgres and Neo4j
are both down.

```
schema.prisma  ──> column + @default() ──┐
                                          ├──> the settings a scan runs with
Postgres row   ──> this project's values ┘

registry.yaml ──build──> registry.json ──> describe_recon_settings   (no DB)
                                      ├──> the MCP write validation
                                      ├──> the engagement rate cap
                                      ├──> the memory governor tables
                                      ├──> the stealth profile
                                      ├──> the /defaults payload
                                      ├──> the queued-job fingerprint
                                      ├──> the Mute Rules catalog check
                                      └──> the generated wiki reference
```

The Mute Rules catalog (`graph_db/node_filters/catalog.yaml`) links each finding
kind to the scan settings that skip the same findings before they are written
("Cheaper at scan time", e.g. `nucleiSeverity`). Its build,
`graph_db/node_filters/build.py`, reads `recon_settings/registry.json` and fails
on a link naming a setting the registry does not have, or a settings-form tab
`ProjectForm.tsx` does not have. The unit gate runs that build with `--check`,
so renaming or removing a setting a link names fails there: update the link in
`catalog.yaml` and rebuild it.

## The build

```bash
python3 tooling/scripts/extract_recon_registry.py   # draft entries for new columns
python3 recon_settings/build.py                     # YAML -> JSON, validated
python3 recon_settings/build.py --check             # what the gate runs
cd webapp && npm run docs:settings                  # regenerate the wiki page
```

Two artifacts, one build: `recon_settings/registry.json` for Python and
`webapp/src/lib/reconSettings/registry.json` for TypeScript. Two copies exist
because a scan container mounts `recon/` and never `webapp/`, and the webapp
build tree cannot import across its own root. They are byte-compared by a test,
so they cannot diverge.

The extractor is a TOP-UP, not a generator. It is idempotent: anything already
curated wins, and only what is missing is filled in. Everything it drafts is a
starting point, because no extraction can tell whether a `meaning` is TRUE or
whether a bound is right.

**With a Core plugin installed.** `build.py --edition <folder> --plugin <folder>` writes, into that
folder, the registry with an installed plugin's entries added, and leaves the committed artifacts
alone. The updater runs it through `tooling/scripts/build_edition.py`, together with the node
filters and the graph schema. A plugin only adds: a setting that RedAmon or another plugin has is
refused ([README.CORE_PLUGINS.md](README.CORE_PLUGINS.md), section 6). A column that a plugin owns
and no installed plugin describes is withheld from everyone but the project's owner.

## Three keys that exist because uniformity is a lie

All but four of the 575 settings mappings in `recon/project_settings.py` are
byte-identical in form (`python3 tooling/scripts/parse_settings_mappings.py`
counts them and prints the others), which is what makes this tractable. The
other four, `JS_RECON_TRUFFLEHOG_RESULTS`, `JS_RECON_ENDPOINT_ACCEPT_STATUS`,
`FOFA_MAX_RESULTS` and `UNCOVER_MAX_RESULTS`, replace a falsy stored value with
the default: semantics a naive generator would erase.

**`zero_means: unlimited`.** Six rate fields treat `0` as unlimited, which is
the FASTEST value available rather than the slowest: `ffufRate`,
`arjunRateLimit`, `purednsRateLimit`, `webCachePoisonMaxRpsPerHost`,
`graphqlRateLimit` and the column-less `ORIGIN_DISCOVERY_RATE`. Two failures follow from missing it.
Writing `bounds: {min: 1}` makes the shipped default unrepresentable, so a
caller cannot restore it. And an agent reading `unit: rps` with no further hint
will reasonably conclude 0 is the gentlest setting, then write it onto a 3 rps
engagement and run unlimited — a scope violation produced by the documentation.
So the `meaning` repeats it in words, and a build test checks that it does.

**`fallback: falsy`.** `project.get(k, D)` returns a stored `0` or `""`;
`project.get(k) or D` replaces any falsy value with the default. Six registry
entries carry it: the four above, plus `jsluiceVerifyAcceptStatus` and
`jsluiceExcludePatterns`, whose mappings read into a local variable first, so
the parser does not count them. An operator who sets an empty list gets the
default back rather than an empty list.

**`coerce: int | strip | strip_list`.** `FOFA_MAX_RESULTS` and
`UNCOVER_MAX_RESULTS` wrap in `int()`; `TARGET_DOMAIN` is stripped at load;
`SUBDOMAIN_LIST` and `TARGET_IPS` strip every entry and drop the empty ones.
Small, and the code has to do it.

## The logging settings

The `logging` tool (`phase: standalone`, `traffic: none`, `form_section: LoggingSection`) holds 30
fields, `group: logging`: for each of the ten log groups a switch (`log{G}Enabled`), a level
(`log{G}Level`, `values: [normal, verbose, debug]` in that order) and a retention
(`log{G}RetentionDays`, `bounds: {min: 0, max: 3650}`). No recon runtime key reads them
(`runtime_key: null`): the orchestrator fetches them over HTTP for the scans and the sweeper, and the
agent maps the chat's two through `AGENT_SETTING_COLUMNS` ([README.LOGS.md](README.LOGS.md#8-settings)).
Four choices differ from what the neighbouring fields do, each on purpose:

- **`mcp: never`, `deny_reason: not-tuning`.** They are neither written nor read over MCP
  (`get_recon_settings` drops every `never` field), and `not-tuning` also keeps them out of every
  preset. They carry no `roe_parse` key: only settable fields enter the RoE catalogue, so a RoE
  document never sets them anyway.
- **`zero_means: disabled` on a retention, not `unlimited`.** `unlimited` is the rate class (the
  fastest value, which the build requires to be `roe_capped`); a retention's 0 keeps logs forever,
  which its `meaning` says in words.
- **`share: gate`, judged by direction.** `settingsRisk.ts` derives each field's direction from its
  shape (`loggingDirection`): a switch is `disable`, a level `higher` (up its ordered `values`), a
  retention the one direction added for it, **`shorten`**: lowering widens, because what is kept
  goes sooner, and since 0 means forever, `0 → N` shortens and `N → 0` lengthens. `raise`, which a
  cap uses, judges the opposite way. Widening any of them needs Manage on a shared project. A
  logging field of another shape gets no direction, and the test that every gate is judged fails.
- **The agent's `agentLogMaxMb` / `agentLogBackupCount`** moved to the same form section but stay
  ordinary `mcp: settable` agent fields.

## Ordering is load-bearing

`get_settings()` in `recon/project_settings.py` runs the passes in this order:

1. `fetch_project_settings` reads the row and applies `apply_roe_rate_cap` once;
2. `apply_stealth_overrides`;
3. `apply_ai_pipeline_overrides` (booleans only);
4. `apply_roe_rate_cap` **again**: the stealth profile `set`s some `roe_capped`
   rates (naabu 10, takeover 10, nuclei 5, five others 2), and without this pass
   they would overwrite the cap. The ceiling therefore always wins over stealth,
   and CLI mode, which never fetches, is capped too;
5. `apply_memory_governor`, which only lowers.

A change that reorders stealth, the RoE capper and the memory governor produces
different effective settings with nothing failing. The golden master is what
proves it did not, and it runs `get_settings()` itself rather than a copy of the
order.

**The capped number alone does not hold the ceiling.** Most tools send more in one
second than their rate flag says, and two senders in a row add up. So the tool
helpers translate the ceiling into a wait between two requests, run one process at
a time and keep a second without requests around each tool
(`recon/helpers/request_pacer.py`: `tool_turn`, `tool_delay_s`, `windowed_rate`,
`paced_httpx`). What nothing can hold (Kiterunner, Hakrawler, the
browsers of ZAP and of Nuclei's headless templates) does not run under a ceiling. A new tool that reaches the target needs the same: take a turn
around it, and measure its busiest second before you trust its rate flag.

## The golden master

`recon/tests/test_golden_master.py` resolves the synthetic projects that `cases()`
in `recon/tests/golden_settings.py` defines (eighteen today) through the full
settings path and compares every key and value against each one's committed
baseline in `recon/tests/fixtures/golden_settings/`. Comparing generated FILES catches almost nothing: a
generator can emit a perfectly plausible mapping that is byte-different in a way
no diff flags, and every risk here shows up only in the VALUE a scan runs with.

Each case catches a named risk: every numeric at its minimum, at its maximum and
at zero; every list and string empty; RoE on with a 3 rps ceiling and RoE off;
stealth alone and stealth with RoE; IP mode and domain-batch mode; a hostile
container image; an escaping wordlist path.

Baselines are regenerated only by an explicit script, never by a test run,
because a baseline a test can rewrite is not a baseline:

```bash
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/repo" -w /repo/recon \
  -e PYTHONPATH=/repo:/repo/recon -e HOME=/tmp --entrypoint sh redamon-recon \
  -c 'python /repo/recon/tests/regen_golden_settings.py'
git diff recon/tests/fixtures/golden_settings/
```

Every line of that diff is a value some scan will run with. `-u` is not
optional: without it the container writes the baselines as root and the host
cannot rewrite them afterwards.

## What the tests guarantee, precisely

The structure cannot drift. The content still needs a human reading it: no test
can verify that a `meaning` is true, and a field documented as "requests per
second" that is really a thread count passes every one of them. The same goes
for a bound that is wrong but within type — `max: 10000` on a tool that breaks
above 500 is green everywhere.

What they do catch:

| Layer | What fails the build |
| --- | --- |
| self-consistency | a duplicate runtime key, an out-of-enum value, `min >= max`, a name whose unit disagrees with it, an active `rps` field with no engagement cap, a settable field with no bound or validator |
| against Prisma | a column with no entry, an entry with no column, a default outside its own bounds, a numeric defaulting to 0 with no `zero_means` |
| runtime | every capped rate at its extremes and at zero resolving at or below the ceiling, every image field pinning a hostile value, every path field dropping an escaping one, the governor never raising what an earlier pass lowered |
| composition | every field `describe_recon_settings` advertises accepting a real write, every field it does not advertise being refused BY NAME, every disposition behaving as documented in both directions |
| tool surfaces | an image nothing pulls, a module that does not import, an isolated wrapper that is not callable, a form section that does not exist, a graph label no tool produces |
| docs | the wiki reference regenerating byte-identically, the narrative page's parameter count matching the registry, no scope blurb making a claim the registry contradicts |

The composition tier is the highest-value one, and the reason is worth stating:
every layer can be individually truthful while the COMPOSED answer misleads the
caller. `describe_recon_settings` can correctly report a registry that
`filterReconSettings` correctly enforces, and the pair can still disagree about
one field — which an agent discovers by being refused for something it was just
told it could do.

## What this closed

Three live defects, each invisible from every angle except the resolved value.

**The engagement rate ceiling had three bypasses.** The capper walked a
hardcoded list of fifteen runtime keys. `takeoverRateLimit` and
`jsluiceVerifyRateLimit` were settable over MCP and in neither that list nor the
zero-handling set, so a token holding only `recon:settings` could run 500 and
1000 rps against a project whose operator had set 3. `purednsRateLimit` WAS in
the cap list, which made it look covered: its default is 0, 0 means unlimited,
and `0 > 3` is False. `webCachePoisonMaxRpsPerHost` has the same default and was
in neither. Both lists are registry queries now, and an `rps` field with
`traffic: active` and no `roe_capped` fails the build. Under a ceiling,
`apply_roe_rate_cap` raises ANY capped value at or below 0 to the ceiling, not
only the `zero_means: unlimited` ones: the readers decide what a 0 does
(graphql waits 0 s, a nuclei or httpx command built from 0 carries no rate flag
and runs at the tool's own default), and a REST save or import that writes 0
must not unthrottle the engagement. The REST create and save routes and the
project import also apply the registry's bounds with the MCP validator, so a
value MCP refuses is refused there in the same words (400, `setting_rejected`).

**A project had no rate ceiling unless someone switched one on.** `roeEnabled`
defaults false and `roeGlobalMaxRps` defaults 0. Survivable while three of
fifteen rate fields were reachable; load-bearing once all of them are.
`engagementKind` closes it for new projects: a `third_party` engagement must
carry a non-zero ceiling AND a record of what authorized it, and `start_recon`
refuses otherwise — at the shared start path, so the scheduler and the queue
dispatcher are covered too. Existing rows read as `internal` and are flagged
rather than blocked, because turning the whole estate red at once is not a fix.

**`/defaults` sent nine keys under names no column has.** A snake-to-camel
conversion cannot recover an intercap, so `CRIMINALIP_ENABLED` became
`criminalipEnabled`. Those settings never reached a new project form at all, and
the ProjectForm's workaround for the adjacent bug — only applying a key already
present — is what hid it. The column name comes from the registry now.
