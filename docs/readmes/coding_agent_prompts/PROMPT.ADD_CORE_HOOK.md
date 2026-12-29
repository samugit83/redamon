# NEW HOOK IN THE CORE PLUGIN CONTRACT

Add **[HOOK_NAME]**, a new place where a Core plugin can add something to RedAmon.

> **Scope**: this prompt changes RedAmon's own code: the contract (`core_hooks/`,
> `webapp/src/lib/coreHooks/`) and the place that reads it. It does NOT cover writing a plugin. Read
> [README.CORE_PLUGINS.md](../README.CORE_PLUGINS.md) §5 and §6 first.

### Critical Rules

- **A hook only adds.** It never replaces, removes, reorders or switches off anything of RedAmon, and
  it never turns a guard off. A plugin may *ask*; RedAmon decides.
- **No hook without its reader.** Every field of the contract is read by RedAmon's code in the same
  change. A hook nobody reads is a promise nobody keeps.
- **No plugin logic in this repository.** No plugin's id, prompt or behaviour in the code. The only
  plugin that may be named is the example, in tests and fixtures.
- **RedAmon without a plugin does not change.** Same routes, same prompt bytes, same tool list, same
  settings. `tests/test_core_no_plugin.py` and `webapp/src/lib/corePlugins/noPlugin.test.ts` hold it.
- **A broken plugin never stops a service.** The hook's method refuses a wrong value at registration,
  with a message that names it; at run time an exception of the plugin ends its own part only, and is
  logged.
- **Whatever can start work asks first.** A new way to start work checks the plugin's access before
  the plugin's code runs, and joins the list of doors in `tests/fixtures/core_access.json`.
- **The project and the person come from RedAmon**, never from what the plugin's caller sent.

---

### Phase 0: Pre-flight. Is a hook the right answer?

1. **Does one exist?** Read `core_hooks/contract.snapshot.json`: every name, field and value of the
   contract, for Python and TypeScript. If an optional field on an existing hook is enough, add that.
2. **Is it the same for every plugin?** If only one plugin could ever use it, describe the need in
   general words until it isn't, or stop and say so.
3. **Could a plugin import the module instead?** `core_hooks/allowed_imports.yaml` lists the few core
   modules a plugin may use, each with the reason no hook covers it. An entry there freezes every name
   it lists: prefer a hook.

### Phase 1: Where it goes

| The plugin adds something to | Contract | Reader in RedAmon |
|---|---|---|
| the agent | `core_hooks/agent.py` | `agentic/core_plugins.py` |
| a scan | `core_hooks/recon.py` | `recon/core_plugin_stages.py` |
| the orchestrator | `core_hooks/orchestrator.py` | `recon_orchestrator/core_plugin_jobs.py` |
| the graph client | `core_hooks/graph.py` | `graph_db/core_plugin_mixins.py` |
| a screen | `webapp/src/lib/coreHooks/webapp.ts` | `webapp/src/components/coreSlots/CoreSlot.tsx` and the page |
| the webapp's server | `webapp/src/lib/coreHooks/server.ts` | `webapp/src/lib/corePlugins/serverRuntime.ts` |

Something the browser sees and something the server runs are two files on purpose: what `webapp.ts`
imports reaches the browser.

### Phase 2: The change

1. **The contract.** A frozen dataclass (Python) or an interface (TypeScript), and an `add_<thing>` /
   `add<Thing>` method on the hooks class that checks everything it can: the name's form, a duplicate,
   an empty text, a value outside a fixed list. Names start with the plugin's id where two plugins
   could choose the same one. Say in the docstring what RedAmon does with each field.
2. **Clashes.** A name that RedAmon or another plugin already has refuses that part of the plugin.
   Each reader does this for its own names, the webapp's in `webapp/src/lib/corePlugins/runtime.ts`
   and `serverRuntime.ts`. Add yours.
3. **The reader**, at the one place where RedAmon does the same for its own things. Load the skill of
   that area first (the table in the root `AGENTS.md`): the area's rules hold for a plugin's entry too.
4. **Locking.** Decide which `action` the hook asks for and call the area's check before the plugin's
   code: `core_hooks/_runtime/access.py` in Python, `webapp/src/lib/corePlugins/requireCoreAccess.ts`
   on the server, `PluginAccessGate` around a button. Add the hook to `tests/fixtures/core_access.json`, with
   its question or the reason it has none: `tests/test_core_safety_index.py` asks for a row per hook.
5. **The example plugin**, `tests/fixtures/core_plugin_example/`, uses the hook in every way it
   allows, optional fields included. No test counts that, so check it yourself: what the example does
   not use, nothing tries.
6. **What a removal leaves.** If the hook can store something, extend the manifest's `owns`, both
   checks of it (`webapp/src/lib/corePlugins/owns.ts`, `services/core_updater/core_updater/owns.py`)
   and the deletion.

### Phase 3: The version

`CORE_HOOKS_VERSION` stands in three places, held equal by a test: `core_hooks/version.py`,
`webapp/src/lib/coreHooks/version.ts`, `redamon.sh`.

- **Minor**: a new hook, a new optional field, a new value a plugin may choose.
- **Major**: anything a working plugin could break on: a name removed or renamed, a field that becomes
  required, a type narrowed, a value withdrawn.

Then write the snapshot, which refuses a change without the right bump:

```bash
python3 tooling/scripts/core_hooks_snapshot.py
```

Two changes that bump at once: the one committed later bumps again and writes the snapshot again.
Never merge the snapshot by hand.

### Phase 4: Tests

- the contract refuses each wrong value (`tests/test_core_hooks_registries.py`,
  `webapp/src/lib/coreHooks/hooks.test.ts`);
- the reader shows, runs or offers what the example adds, for real and not through a mock of the hook;
- a second entry with the same name is refused; an exception inside the plugin's part ends only that;
- locked: the door refuses, and reading what is there still works;
- without a plugin: nothing changed.

```bash
./redamon.sh test unit
cd webapp && npx vitest run --no-file-parallelism src/lib/coreHooks src/lib/corePlugins
```

The maintainer then installs the example on a running stack, looks at it and removes it again:
`tooling/core_plugins/stack_snapshot.py` must find nothing left. This needs a package signed with a
development key (README.CORE_PLUGINS.md §12), and the tool that packs one is not in this repository, so
a pull request says that this step is still to be done.

### Phase 5: Documents

- [README.CORE_PLUGINS.md](../README.CORE_PLUGINS.md) §6: one line in the table.
- [STRIDE.CORE_PLUGINS.md](../STRIDE.CORE_PLUGINS.md): when the hook opens a new way in.
- The skill of the area, when a plugin's entry adds a rule to it.
