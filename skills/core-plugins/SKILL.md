---
name: core-plugins
description: >
  Core plugins, built into RedAmon's own images, and the access keys and access
  states of every private plugin. The signing key alone decides that a package is
  Core; a plugin adds through the hooks and never replaces a check; an ended access
  stops new work and never reading, exporting or deleting; RedAmon names no plugin.
  Trigger: editing core_hooks/, webapp/src/lib/coreHooks/,
  webapp/src/lib/corePlugins/, webapp/src/lib/plugins/access/, webapp/src/lib/vault/,
  webapp/src/components/corePlugins/, webapp/src/components/coreSlots/,
  webapp/src/app/api/core-plugins/, webapp/src/app/api/plugin-docs/,
  services/core_updater/, tooling/core_plugins/, tests/fixtures/core_plugin_example/,
  agentic/core_plugins.py, recon/core_plugin_stages.py,
  recon_orchestrator/core_plugin_jobs.py, graph_db/core_plugin_mixins.py,
  docker-compose.core-updater.yml, or a _core_* function in redamon.sh.
license: MIT
metadata:
  author: redamon
  version: "1.0.0"
  scope: [root, webapp, agentic, recon, recon_orchestrator]
  auto_invoke:
    - "Adding a hook for Core plugins, or editing core_hooks/ or webapp/src/lib/coreHooks/"
    - "Editing how a Core plugin is installed, updated, locked or removed, or the core updater"
    - "Adding a way to start work (a route, a tool, a scan step, a job) that a Core plugin can reach"
    - "Editing a generator whose output an installed Core plugin adds to (recon settings, node filters, graph schema)"
allowed-tools: Read, Edit, Write, Bash, Grep, Glob
---

## When to Use

- Changing the contract (the hooks), a place that reads it, or how a plugin's code is loaded.
- Changing the updater, the install, update and removal of a Core plugin, or its routes and screens.
- Changing access keys, the daily check or the access states, also for a private Sandboxed plugin.

For the Sandboxed platform (runner, Gateway, SDK) use `plugin-platform`. Also follow the skill of the
area a hook reaches (`agentic-tool-integration`, `recon-tool-integration`, `graph-db-writes`,
`orchestrator-container-spawn`, `mcp-server-tools`), `rbac-authz` for a route and `redamon-testing`
for a test. To add a hook, follow
[PROMPT.ADD_CORE_HOOK.md](../../docs/readmes/coding_agent_prompts/PROMPT.ADD_CORE_HOOK.md).

---

## Critical Rules

### What a plugin may be

- **NEVER name a plugin, or ask which one is installed, in this repository.** No id, prompt, label,
  page name or test of a real plugin, in code, comments, docs, the wiki or a commit message. The one
  exception is the example, in tests and fixtures. When a plugin needs something, add a hook that any
  plugin could use. `tooling/core_plugins/leak_check.py` checks a tree and its history.
- **NEVER let anything but the signing key decide that a package is Core.** Core trust comes from the
  Core keyring or, for `dev-install` only, `REDAMON_CORE_DEV_KEYS`. `PLUGINS_EXTRA_TRUSTED_KEYS` gives
  Sandboxed trust only. A keyring stays empty rather than hold a placeholder. The keyrings are
  generated from `versions/core_keys.json` by
  [gen_core_keyrings.py](../../tooling/scripts/gen_core_keyrings.py): never edit the copies.
- **NEVER create, read or print a real private signing key.** Tests make throwaway keys as they run.
- **A plugin keeps its type and its source for life.** An id that is Sandboxed never becomes Core, and
  its repository never changes.

### The hooks

- **A hook adds; it never replaces, reorders or switches off something of the core.** A plugin may ask
  for a guard; RedAmon decides, and a plugin's answer never turns a refusal into a yes.
- **Every field of the contract is read by core code in the same change**, and the example plugin uses
  it. No test counts an unused field: check it yourself.
- **ALWAYS regenerate the snapshot with the version bump it asks for**
  ([core_hooks_snapshot.py](../../tooling/scripts/core_hooks_snapshot.py)). `CORE_HOOKS_VERSION` stands
  in three files. An entry in [allowed_imports.yaml](../../core_hooks/allowed_imports.yaml) freezes
  every name it lists: prefer a hook.
- **What [webapp.ts](../../webapp/src/lib/coreHooks/webapp.ts) imports reaches the browser.** Server
  code goes in [server.ts](../../webapp/src/lib/coreHooks/server.ts).
- **A broken plugin never stops a service.** Its part is refused at load with a reason that
  `GET /core-hooks/status` shows; at run time its exception ends its own part and is logged.
- **RedAmon without a plugin does not change**: same routes, prompt bytes, tools and settings
  (`tests/test_core_no_plugin.py`, `webapp/src/lib/corePlugins/noPlugin.test.ts`).
- **Import or build only what the build record names, at the hash it names.** Python goes through
  `load_service` ([loader.py](../../core_hooks/_runtime/loader.py)), the webapp through
  [place-core-plugins.mjs](../../webapp/scripts/place-core-plugins.mjs). Never read `core-plugins/<id>`
  yourself.

### Access

- **ALWAYS ask for the plugin's access before its code runs, at every door that starts work.** Python:
  [access.py](../../core_hooks/_runtime/access.py). Webapp server:
  [requireCoreAccess.ts](../../webapp/src/lib/corePlugins/requireCoreAccess.ts). A button:
  `PluginAccessGate`. A new door joins
  [core_access.json](../../tests/fixtures/core_access.json).
- **NEVER make an ended access stop a read, an export, a deletion, a Stop, a new key or a removal.**
  That list is code ([safetyFloor.ts](../../webapp/src/lib/corePlugins/safetyFloor.ts) and
  [safety_floor.py](../../core_hooks/safety_floor.py)); a manifest only adds to it. What was running
  finishes.
- **A stage that is left out deletes nothing.** Its finding sources are noted as degraded, so the
  prune keeps what it found before.
- **NEVER store the access state.** `accessState(record, now)` computes it at every read. No answer
  from GitHub changes nothing: only the recorded end date or a refusal starts the 14 days.
- **NEVER log, return or show an access key**, and never send it anywhere but `api.github.com`: a
  download follows its redirect without it. A new place that masks secrets reads
  [access_key_redaction_vectors.json](../../agentic/tests/fixtures/access_key_redaction_vectors.json).

### Operations

- **ALWAYS open a Core route with [routeGuard.ts](../../webapp/src/lib/corePlugins/routeGuard.ts)**:
  `coreOperation` for a change (Root's password), `coreRead` for a read. It fixes the order; read
  nothing of the request before it. A route without a dynamic part gets no `params` from Next: test it
  with `{ params: undefined }`, as [routes.test.ts](../../webapp/src/app/api/core-plugins/routes.test.ts) does.
- **NEVER add an MCP tool that installs, updates, removes or renews a plugin.** `list_plugins` reads.
- **NEVER trust the webapp in the updater.** It checks the package again, with the keys in its own
  image. It has no network, one request with a fixed schema and a fixed list of operations; a new
  operation needs the same care as a new root command. A rule both sides hold (limits, manifest,
  catalog, `owns`) changes in both, with its vectors in `tests/fixtures/core_*`.
- **NEVER delete a plugin's data outside `dataDeletion.ts`.** Only Root's **Remove and delete its
  data**, only what `owns` names, and a column or table only when `schema.prisma` marks it
  `/// owner: core-plugin <id>`. A plain removal and a lock delete nothing.
- **NEVER write something of a plugin into a tracked file.** A generator that a plugin adds to takes
  `--edition <folder> --plugin <folder>` and writes there. A new generated file joins
  [test_generator_inventory.py](../../tests/test_generator_inventory.py).
- **A plugin's docs are untrusted.** Render them only through the docs viewer's parser, look a name up
  in the listing, and never build a path from a request. The Navigator's parser and the viewer's give
  the same anchors ([page_vectors.json](../../tests/fixtures/core_plugin_docs/page_vectors.json)).

---

## Pattern: a door that starts work

```python
from core_hooks._runtime.access import new_work_refusal

refused = await asyncio.to_thread(new_work_refusal, plugin.id, tool.action,
                                  plugin.manifest.get("alwaysAvailable", ()))
if refused:
    raise RuntimeError(refused)          # the sentence a person reads
return str(await tool.run(args, context))
```

From [agentic/core_plugins.py](../../agentic/core_plugins.py). It asks the webapp, so it runs in a thread.

---

## Commands

```bash
./agentic/run_tests.sh ../tests/test_core_hooks_snapshot.py   # the contract's snapshot alone
./redamon.sh test unit                       # the registries, the loader, S1-S20: core_updater, root-agent, shell, vitest
cd webapp && npx vitest run --no-file-parallelism src/lib/coreHooks src/lib/corePlugins src/lib/plugins/access \
  src/components/corePlugins src/app/api/core-plugins src/app/api/plugin-docs
python3 tooling/scripts/core_hooks_snapshot.py --check
python3 tooling/scripts/gen_core_keyrings.py --check
docker compose -f docker-compose.yml -f docker-compose.core-updater.yml --profile core-updater build core-updater
./redamon.sh core-plugin status              # what is installed, and the keys this server trusts
```

---

## Resources

- [README.CORE_PLUGINS.md](../../docs/readmes/README.CORE_PLUGINS.md) - how it works, end to end
- [STRIDE.CORE_PLUGINS.md](../../docs/readmes/STRIDE.CORE_PLUGINS.md) - what protects it, and what is accepted
- [core_safety_rules.json](../../tests/fixtures/core_safety_rules.json) - the twenty safety rules, each with its tests
- [core_plugin_example](../../tests/fixtures/core_plugin_example/) - a plugin that uses every hook
- Related skills: `plugin-platform`, `rbac-authz`, `navigator`, `redamon-testing`
