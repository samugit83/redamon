# README.CORE_PLUGINS

How a **Core plugin** becomes a part of RedAmon, how it is updated, locked and removed, and what a
developer of RedAmon has to know about it.

RedAmon has four types of plugin. Two questions decide the type:

| | **Public**: anyone can read its release repository | **Private**: an access key opens its release repository |
|---|---|---|
| **Sandboxed**: runs isolated in the plugin runner, through the Gateway, with the permissions an administrator approved | the plugins of the official catalog | installed by pasting an access key |
| **Core**: is built into RedAmon's own images and runs as RedAmon does | installed by naming its repository | installed by pasting an access key |

- **The signing key decides Sandboxed or Core**, never a field of a file. A catalog signed with the
  Core key can install a Core plugin; no other key can.
- **GitHub decides Public or Private**: a repository that answers without a token is public.

[README.PLUGINS.md](README.PLUGINS.md) explains the Sandboxed platform. This document explains Core
plugins, and the access keys and access states that every private plugin has, Sandboxed ones
included. The threats are in [STRIDE.CORE_PLUGINS.md](STRIDE.CORE_PLUGINS.md).

> **A Core plugin has full access to the server.** It runs inside the agent, the recon pipeline, the
> orchestrator, the graph client and the webapp, and can add services of its own. Nothing isolates
> it, so there is no list of permissions to choose from. It is trusted like RedAmon itself, because
> the same maintainer signs both. Only Root can install one.

RedAmon without a Core plugin works exactly as a RedAmon that has none of this: no route answers
differently, no image changes, and `./redamon.sh update` asks nothing more.

---

## 1. The parts

| Part | Where | What it does |
|---|---|---|
| The contract | [`core_hooks/`](../../core_hooks/), [`webapp/src/lib/coreHooks/`](../../webapp/src/lib/coreHooks/) | the places where a plugin can add something, and nothing else |
| The build record | `core-plugins/installed.json` | which plugins RedAmon is built with, and the hash of their files |
| The installed files | [`core-plugins/`](../../core-plugins/)`<id>/` | written by the updater only; git ignores them |
| The updater | [`services/core_updater/`](../../services/core_updater/), [`docker-compose.core-updater.yml`](../../docker-compose.core-updater.yml) | checks a package again, builds the images, swaps them |
| The webapp's side | [`webapp/src/lib/corePlugins/`](../../webapp/src/lib/corePlugins/) | reads catalogs, stages packages, removes plugins, answers the Plugins page |
| Access keys and states | [`webapp/src/lib/plugins/access/`](../../webapp/src/lib/plugins/access/) | stores a key, checks it every day, says what a plugin may still do |
| The command line | `./redamon.sh core-plugin` | shows, verifies, carries out what is staged, removes; and the development commands |
| A complete example | [`tests/fixtures/core_plugin_example/`](../../tests/fixtures/core_plugin_example/) | uses every hook in every way; the tests install it |

## 2. What a package is

A Core plugin has a release repository, `redamon-dist/redamon-dist-<id>`. It holds `catalog.json`,
its signature `catalog.json.sig`, and one archive for each version as a release asset.

The archive holds `core-plugin.json`, the manifest
([coreManifest.ts](../../webapp/src/lib/corePlugins/schemas/coreManifest.ts)):

| Field | Meaning |
|---|---|
| `id`, `version`, `displayName` | who it is |
| `coreHooks` | the versions of the contract it works with (`CORE_HOOKS_VERSION`) |
| `redamon` | the versions of RedAmon it was tested with |
| `features` | the names `core_feature_available()` answers for |
| `services` | the folder of its part for the agent, recon, the orchestrator and the graph client |
| `webapp` | the folder of its webapp part |
| `images`, `compose`, `capabilities` | images of its own, services of its own, and the Linux capabilities those ask for (`NET_ADMIN`, `NET_RAW`), each with a reason |
| `generatorInputs` | what it adds to the recon settings, the node filters and the graph schema (§6) |
| `owns` | what **Remove and delete its data** deletes (§9) |
| `alwaysAvailable` | actions that work also when it is locked, beside RedAmon's own (§8) |
| `removalRefusedWhile` | when it may not be removed. RedAmon knows one condition, `work_running`, and refuses a package that names another |
| `docs` | its documentation: a folder, the first page, and optionally the Getting Started page (§10) |
| `tests` | its tests, by part; they are never packed |

A field the running version doesn't know refuses the package. A package also has size limits, the
same in [caps.ts](../../webapp/src/lib/corePlugins/caps.ts) and in the updater's `caps.py`.

## 3. The keys that sign

| Key | Signs | Trust |
|---|---|---|
| Core key | the catalog of a Core plugin | runs as RedAmon |
| Private-catalog key | the catalog of a Sandboxed plugin in a release repository of its own | runs isolated |
| Official key | the public catalog of Sandboxed plugins ([README.PLUGINS.md §6.4](README.PLUGINS.md#64-catalog-signing-keys-ci-and-trust)) | runs isolated |
| Development key | a package on a developer's own server | runs as RedAmon there, and only from the command line |

The Core key's public half is in `versions/core_keys.json`.
`python3 tooling/scripts/gen_core_keyrings.py` writes it into the webapp
([coreKeyring.ts](../../webapp/src/lib/corePlugins/coreKeyring.ts)) and into the updater
(`services/core_updater/core_keys.json`). Both check every package, each with the key in its own
image: a webapp that someone took over cannot make the updater install anything the owner didn't sign.

Private halves are never in a repository, an image or an installation.

## 4. Installing and updating

**On the Plugins page**, as Root: **Add plugin**, then an access key, or the repository of a public
Core plugin. RedAmon checks what it opens and shows it. Then choose a version and confirm with
Root's password.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2F7", "primaryTextColor": "#0F172A", "primaryBorderColor": "#475569", "secondaryColor": "#E2E8F0", "tertiaryColor": "#F8FAFC", "lineColor": "#7B8794", "textColor": "#0F172A", "clusterBkg": "#F8FAFC", "clusterBorder": "#94A3B8", "titleColor": "#0F172A", "edgeLabelBackground": "#FFFFFF"}}}%%
flowchart LR
    R["Root confirms<br/>with a password"] --> W["webapp<br/>downloads, checks,<br/>stages the package"]
    W -- "core-staging volume" --> U["core-updater<br/>checks again<br/>with its own keys"]
    U --> B["builds the agent,<br/>recon and webapp images<br/>under names of their own"]
    B --> S["swaps: files, record,<br/>images, services"]
    S -- "core-status volume" --> W2["the new webapp<br/>records how it ended"]
```

1. The webapp marks the operation in the plugin's row (`core_plugin_installs`). From then on no scan
   and no chat begins; one that runs refuses the installation (`work_running`, with the list). An
   operation from the command line sees only running scans: a chat, triage or CodeFix run stops, and
   the command says so before it starts.
2. It downloads the archive, checks signature, hash, manifest, version ranges and what the plugin
   says it owns, and writes the package into the staging volume. The request comes last.
3. The updater reads the package once and checks all of it again. It builds the images with the
   plugin's files as a named build context. Each image checks at build time that it can load its
   part ([build_check.py](../../core_hooks/_runtime/build_check.py)).
4. Only when everything is built does it swap, under a journal: a server that restarts in the middle
   finishes the same swap. A failure before the swap changes nothing. After it nothing is taken back:
   the new version stays, and the report names the service that did not start.
5. The new webapp was built with the plugin. It brings the row and the updater's report together.

It takes up to 20 minutes, most of it building. The page connects again by itself. When a first
installation fails, the Plugins page tells Root why for a day.

- **Going back** to an older version: remove the plugin, which keeps its data, and install the older
  version. The page offers only newer ones for an installed plugin. An older one that is asked for
  through the route is refused by the updater and stays staged for a day; `./redamon.sh core-plugin
  apply --allow-downgrade` carries it out.
- **Nobody answers for 30 minutes**: the operation is shown as stuck. Root gives it up and starts
  again.

**The updater** holds the Docker socket, so it controls the server. For that reason it has no
network, runs as the owner of the checkout with every capability dropped, sees the checkout
read-only except `core-plugins/`, takes one fixed request, and trusts nothing the webapp says about
a package. `REDAMON_CORE_UPDATER=off` in `.env` leaves the service out;
`./redamon.sh core-plugin apply` then carries out what was chosen on the page.

### The command line

```text
./redamon.sh core-plugin status                     what is installed, and which keys this server trusts
./redamon.sh core-plugin verify                     check the installed files against the build record
./redamon.sh core-plugin apply [--allow-downgrade]  carry out what was chosen on the Plugins page
./redamon.sh core-plugin remove <id>...             remove, and keep the data and the access key
./redamon.sh core-plugin remove <id> --delete-data  remove, and delete the data after you confirm
./redamon.sh core-plugin reset-clock [<id>]         after this machine's clock was corrected backwards
./redamon.sh core-plugin dev-install <folder>       install a package signed with a development key
./redamon.sh core-plugin dev-link <plugin folder>   copy a plugin's webapp part for type checks and tests
```

### RedAmon's own update

`./redamon.sh update` asks first whether each installed Core plugin works with the new version. It
does so before it merges anything:

- A plugin that fits stays, and is built into the new images.
- For one that doesn't, RedAmon looks for a version that does, and installs it with the update. It
  is all or nothing: when one plugin can't follow, no version of any plugin is staged.
- Otherwise the update stops, says why, and names the way out:
  `./redamon.sh update --without-core-plugin <id>` removes that plugin first and keeps its data.

The update notice in the webapp says the same before anyone starts.

## 5. How the code is loaded

[`record.py`](../../core_hooks/_runtime/record.py) reads the build record, and
[`loader.py`](../../core_hooks/_runtime/loader.py) imports a plugin only when the record names it and
the hash of its files is the recorded one. It imports the bytes it hashed, never the disk again. A
folder put into `core-plugins/` by hand does nothing.

| Service | Reads it from | Reader |
|---|---|---|
| agent | its image, `/opt/redamon/core-plugins` | [`agentic/core_plugins.py`](../../agentic/core_plugins.py) |
| recon | its image | [`recon/core_plugin_stages.py`](../../recon/core_plugin_stages.py) |
| orchestrator | a read-only mount | [`recon_orchestrator/core_plugin_jobs.py`](../../recon_orchestrator/core_plugin_jobs.py) |
| graph client | the image of the service that uses it | [`graph_db/core_plugin_mixins.py`](../../graph_db/core_plugin_mixins.py) |
| webapp | compiled into its image | `index.generated.ts`, `server.generated.ts` in [`webapp/src/lib/corePlugins/`](../../webapp/src/lib/corePlugins/) |

`GET /core-hooks/status` of the agent and the orchestrator say what each one loaded and why a part
was refused. A part that fails to load never stops a service.

`REDAMON_CORE_PLUGINS_DIR` names another folder. The tests set it to `/nonexistent`.

## 6. The contract

A plugin may import `core_hooks`, `coreHooks` and what
[`allowed_imports.yaml`](../../core_hooks/allowed_imports.yaml) lists, and nothing else of RedAmon.
[`contract_check.py`](../../tooling/core_plugins/contract_check.py) refuses any other import. Its other
half, [`core-plugin-contract-check.mjs`](../../webapp/scripts/core-plugin-contract-check.mjs), also
refuses a screen (`.tsx`) that does not begin with `'use client'`: with a React hook in it, the image
of the webapp would not build.
Every name, field and value of the contract is in
[`contract.snapshot.json`](../../core_hooks/contract.snapshot.json).

| Part | What a plugin can add |
|---|---|
| agent | a tool, an attack skill, text in the prompt of a phase |
| recon | a stage of the scan (`osint` or `active_scan`), a tool of partial recon |
| graph client | a mixin |
| orchestrator | a job in a container, a log group, a route |
| webapp, browser | a tab of the graph page, a section of the Red Zone, of Insights and of the project settings, and what the chat shows of its tools and skills |
| webapp, server | an MCP tool, a section of the report, API routes |
| its screens | [docs.tsx](../../webapp/src/lib/coreHooks/docs.tsx): buttons that open its docs, a hint at the first use; [access.tsx](../../webapp/src/lib/coreHooks/access.tsx): a gate around a button that starts work, a notice about the access |

`core_feature_available(feature)` and `coreFeatureAvailable(feature)` say whether a feature can be
used now: installed, loaded by every part that it needs, and not locked.

**Generated files.** A plugin can add entries to the recon settings, the node filters and the graph
schema. The installation then makes an *edition*: RedAmon's generated files with the plugin's entries
added, in `core-plugins/.edition/`, sealed by a hash that the build record names. The files in the
repository never change. A plugin only adds: a name RedAmon or another plugin uses is refused.

**Adding a hook** is a change of the contract:
[PROMPT.ADD_CORE_HOOK.md](coding_agent_prompts/PROMPT.ADD_CORE_HOOK.md).

**No plugin logic in this repository.** RedAmon's code never names a plugin and never asks which one
is installed. When a plugin needs something that RedAmon doesn't offer, a hook is added.

## 7. Access keys

A private plugin, Core or Sandboxed, is opened by an access key:

```text
rdmk1.<the release repositories it opens>.<a GitHub token that can only read them>
```

- The publisher sends it over a private channel. Its end date is the token's own.
- **A Core plugin's key**: only Root can add it, with the password. **A Sandboxed plugin's key**:
  whoever holds `platform:plugins`, on the same page.
- RedAmon checks it with GitHub, then stores it encrypted (`plugin_access_keys`). The encryption key
  is `secrets/vault/redamon_vault.key`, which `redamon.sh` makes and only the webapp can read.
  **Without that file no stored key can be read**: back it up with the database.
- It is sent only to `api.github.com`, and never to the host a download is redirected to. It is
  never logged, never shown again and never sent to a browser, an agent or a scan container. All
  log redaction knows its shape.
- One key can open several plugins. It is deleted when no plugin uses it any more.

## 8. Access states

| State | When | What works |
|---|---|---|
| active | until 30 days before the end | everything |
| ending | the last 30 days | everything; whoever manages the plugin is told |
| grace | 14 days after the end, or after GitHub refused the key | everything; whoever manages it is told on every page |
| locked | after the grace | **no new work**; reading, exporting, deleting, stopping and removing go on |

The state is computed at every read from what is on record
([accessState.ts](../../webapp/src/lib/plugins/access/accessState.ts)) and never stored. RedAmon asks
GitHub once a day and at each start of the webapp. No answer changes nothing: only the recorded end
date or a refusal starts the grace. A new key brings everything back at once, without a rebuild.

**What a locked plugin still does** is code, not a setting: `delete`, `export`, `paste_key`, `read`,
`remove`, `remove_and_delete_data`
([safetyFloor.ts](../../webapp/src/lib/corePlugins/safetyFloor.ts), and the same list in
[safety_floor.py](../../core_hooks/safety_floor.py)). A manifest only adds to it, so no plugin can
lock a person out of their own results. What was running when the lock came finishes. A scan that
leaves out a locked plugin's stage deletes nothing that the plugin found before.

Every door through which a plugin adds work asks before the plugin's code runs. The doors, and the
action each asks for, are in [`tests/fixtures/core_access.json`](../../tests/fixtures/core_access.json).

**The clock.** RedAmon keeps the latest time GitHub gave with a good answer. While the server's clock
is more than a day behind it, access counts as ended: grace, or locked when the kept time is already
past the grace. Setting the clock right ends it. `./redamon.sh core-plugin reset-clock` forgets the kept time,
until the next good answer. What this does not catch is in
[STRIDE.CORE_PLUGINS.md](STRIDE.CORE_PLUGINS.md).

**Who sees what.** Everyone signed in sees which Core plugins are installed, in which version, and
their docs. The end date, the repository, the buttons and the publisher's words on renewing are left
out of the answer to anyone but the confirmed Root. One exception: on the plugin's own screens everyone
is told the day access ends in its last 7 days, and the day it locks during the grace.

## 9. Removing

| | **Remove plugin** | **Remove and delete its data** |
|---|---|---|
| Its code, images, containers, network | gone | gone |
| Its rows, graph nodes, workspace files, logs, volumes | stay, and are found again when it is installed again | deleted, for every user and project |
| Its access key | stays | deleted, when no other plugin uses it |
| Which messages about it each person has seen or put off | stays | deleted |

Both ask for Root's password; the second also for the plugin's id. Both are refused while work runs
(from the command line: while a scan runs, §4).
What the second deletes is the manifest's `owns` list, and what older versions owned. It is shown
before the confirmation. A table or column belongs to a plugin only when `schema.prisma` says so
(`/// owner: core-plugin <id>`). Export the projects you want to keep first.

[`stack_snapshot.py`](../../tooling/core_plugins/stack_snapshot.py) compares a stack before an
installation and after a removal; nothing of the plugin may be left.

## 10. A plugin's documentation

A plugin's `docs/` folder holds Markdown pages, `_Sidebar.md` and `images/`. There are three ways to
read it, all of them inside RedAmon, because the pages of a private plugin are private:

- the **docs viewer**, `/plugin-docs/<id>`: from the plugin's card, from the book icon in the header,
  and from the buttons on the plugin's own screens;
- **AI Navigator**, which reads an installed plugin's pages as `<id>:<Page>` and cites them;
- **Getting Started**, offered once to Root after the installation.

A page is untrusted Markdown: no HTML, no image from outside, and links only to the plugin's own
pages and to `https:` addresses. The three routes under `/api/plugin-docs/` look a name up in a
listing and never build a path from a request. The viewer and the Navigator give a heading the same
anchor; [`page_vectors.json`](../../tests/fixtures/core_plugin_docs/page_vectors.json) holds both to
it. [`docs_lint.py`](../../tooling/core_plugins/docs_lint.py) checks a docs folder before it is packed.

## 11. The routes

| Route | Who | What |
|---|---|---|
| `POST /api/core-plugins/add` | Root, with password | stores a key, or reads a public repository, and says what it opens |
| `GET /api/core-plugins/[id]/versions` | Root | the versions its repository offers |
| `POST …/install`, `…/update`, `…/remove`, `…/give-up`, `…/access-key` | Root, with password | the operations |
| `GET …/operation`, `…/removal-plan` | Root | how far an operation is; what a removal deletes |
| `GET /api/core-plugins/update-follow` | Root | which plugins the newest RedAmon leaves behind |
| `GET /api/core-plugins/state`, `POST …/notice` | everyone signed in | what is installed, and this person's own notices |
| `GET /api/plugin-docs/…` | everyone signed in | the docs |
| `POST /api/plugins/access-keys` | `platform:plugins` | the key of a Sandboxed plugin |

[`routeGuard.ts`](../../webapp/src/lib/corePlugins/routeGuard.ts) holds the order of the checks for
every operation: identity switched on, a session read fresh, the same origin, a JSON body, not acting
as someone, the confirmed Root, Root's own password. Nothing else of the request is read before. Each
operation leaves an audit row. With the identity switch off there is no Root and the routes answer
404. The command line then still shows, verifies, updates with `./redamon.sh update` and removes what
is installed; adding a plugin from a repository, storing a key and choosing a version need the switch on.

MCP has one tool, `list_plugins`, which only reads. No MCP tool installs, removes or renews anything.

## 12. Developing a Core plugin

1. **A development key.** It lasts 30 days at most and lives outside every repository. Its public
   half goes into `REDAMON_CORE_DEV_KEYS` in `.env`. While one is there, the Plugins page and
   `./redamon.sh` show a warning: whoever holds the key can put code into this server.
2. `./redamon.sh core-plugin dev-install <package folder>` installs a package signed with it. Such an
   installation has no release repository, so its access never ends.
3. `./redamon.sh core-plugin dev-link <plugin folder>` keeps a copy of the webapp part in
   `webapp/src/core-plugins/<id>/`, for the editor, type checks and tests. Git ignores the copy, and
   no image build reads it.
4. The plugin's tests run in the last section of the gate, `private plugins:`. See
   [README.TESTING.md](README.TESTING.md).

A change to RedAmon itself is a pull request, never a Core plugin: Core plugins are signed only by
RedAmon's maintainer.
