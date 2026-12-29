# STRIDE: Core plugins, access keys and the updater

The threat model of everything that brings a Core plugin into RedAmon, and of the access keys that
every private plugin has. How it works is in [README.CORE_PLUGINS.md](README.CORE_PLUGINS.md); the
Sandboxed platform has its own trust model in
[README.PLUGINS.md §10](README.PLUGINS.md#10-trust-and-security-model).

> **A Core plugin is root on the server that installs it.** Its Python runs in the orchestrator,
> which holds the Docker socket, and its TypeScript in the webapp, which holds the database and the
> vault key. The closed contract and the import check keep a plugin tidy; they do not contain it.
> What protects a server is the signature, the release process behind it, and that only Root can
> install. Whoever controls the Core key, or gets one malicious change through its review, controls
> every server that installs the result.

---

## 1. What is protected

| Asset | Where |
|---|---|
| The server itself: the Docker socket, the checkout, the images | the host |
| The decision what runs as RedAmon | the Core key; the keyrings in the webapp's and the updater's images |
| Access keys (GitHub tokens that can read release repositories) | `plugin_access_keys`, encrypted with `secrets/vault/redamon_vault.key` |
| People's results | Postgres, Neo4j, `workspace/`, `logs/` |
| A person's way to read, export, delete and stop, whatever a plugin's state | the safety floor, in code |

## 2. Components and trust

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#EEF2F7", "primaryTextColor": "#0F172A", "primaryBorderColor": "#475569", "secondaryColor": "#E2E8F0", "tertiaryColor": "#F8FAFC", "lineColor": "#7B8794", "textColor": "#0F172A", "clusterBkg": "#F8FAFC", "clusterBorder": "#94A3B8", "titleColor": "#0F172A", "edgeLabelBackground": "#FFFFFF"}}}%%
flowchart LR
    B["Root's browser"] -- "password, same origin" --> W
    subgraph host["the server"]
        W["webapp<br/>holds the access keys"] -- "core-staging<br/>(package, request)" --> U["core-updater<br/>Docker socket, no network,<br/>keys of its own"]
        U -- "core-status<br/>(report)" --> W
        U --> D["Docker"]
        C["./redamon.sh core-plugin<br/>whoever has a shell here"] --> U
    end
    W -- "https, the key on the first hop only" --> G["api.github.com<br/>a release repository"]
```

| Component | Trusted for | Not trusted for |
|---|---|---|
| The release repository and GitHub | nothing but the answer whether a key still works | the content: every package is verified |
| The webapp | asking Root, holding the access keys, choosing a version | what a package is: the updater decides that again |
| The updater | building and replacing RedAmon's containers | reaching a network, or knowing an access key |
| A shell on the server | everything; it is root's own | |
| A plugin's docs | nothing: they are rendered as untrusted text | |

## 3. Threats by letter

### S: spoofing

| Threat | Answer |
|---|---|
| A package that pretends to be a Core plugin | Ed25519 over the exact bytes of the catalog, checked by the webapp and by the updater, each with the keyring of its own image. The key decides the type; a catalog of a Sandboxed key that lists a Core plugin is refused as a whole |
| A Core key slipped in through the settings | `PLUGINS_EXTRA_TRUSTED_KEYS` gives Sandboxed trust only. A Core development key lasts 30 days at most, verifies only what `dev-install` staged, and is shown on the Plugins page and by `./redamon.sh` while it is there |
| A catalog served from another plugin's repository, or an old one | a catalog names its repository and its plugin; its serial may not go down, and the updater keeps its own record of the serials |
| Someone who took over a session of Root | every operation asks for Root's password again, from the same origin, never while acting as someone. Wrong passwords are limited per account, and per network address where a trusted proxy reports it |
| A repository of a stranger | the owners a release repository may have are compiled in |

### T: tampering

| Threat | Answer |
|---|---|
| The webapp is taken over and stages its own code | the updater reads each staged file once and verifies the bytes it unpacks. It never takes a path, a command or a hash from the request |
| An archive that writes outside its folder, or fills the disk | no `tarfile` extraction: the names are checked one by one, only plain files are accepted, modes come from RedAmon, and size and number are limited |
| Files put into `core-plugins/` by hand, or changed after the installation | only what the build record names, with the same hash, is imported, built or read. `./redamon.sh core-plugin verify` compares them |
| A plugin's compose file that opens the host | an allow-list ([overlay.py](../../services/core_updater/core_updater/overlay.py)): no socket, no host network, no path of the host, only the two capabilities a manifest can ask for |
| A plugin that takes over a setting, a table or a graph label of RedAmon | an edition only adds; a name that exists is refused. What a plugin owns is marked in the schema |
| The server's clock is set back to win time | GitHub's latest time is kept, and a clock more than a day behind it counts as past the end (see Open) |

### R: repudiation

| Threat | Answer |
|---|---|
| "I did not install that" | every operation writes its audit row in the same transaction: who, which version, which repository, which key id. A removal with the data also records what it deletes. What is done from the server's command line is recorded without a person: whoever has a shell there is root |
| An operation nobody can explain later | a failure is an audit row with its reason. The updater also keeps its last 20 reports, until the plugin is removed |

### I: information disclosure

| Threat | Answer |
|---|---|
| An access key leaks through RedAmon | it is encrypted, and only the webapp can decrypt it. It never enters a command line, an environment variable, the staging volume, the updater, an export, an MCP answer or an audit row, and all log redaction knows its shape |
| A redirect takes the key to another host | the header goes only to `https://api.github.com`, on the first hop; a redirect drops it |
| The docs of a private plugin are read by others | they are served to signed-in people of this installation only, from a listing; a request's name is never a part of a path |
| A page of a plugin's docs reaches out from the reader's browser | no HTML, no external image; links only to its own pages and to `https:` addresses |
| The end date, the repository or the publisher's words reach everyone | the server leaves them out of the answer for anyone but the confirmed Root. In the last 7 days everyone signed in is told the end date, and in the grace the day it locks: their work depends on it |

A holder of an access key can read and keep the code of the plugin it opens: it is built on their
server. That is a matter for an agreement, not for technology.

### D: denial of service

| Threat | Answer |
|---|---|
| A lock keeps a person from their own results | the safety floor is code in RedAmon: reading, exporting, deleting, stopping and removing work in every state, and a manifest can only add to it |
| A plugin that does not load takes RedAmon down | each part is loaded on its own; a refusal is logged and shown, and the service starts |
| A failed or interrupted installation leaves a broken stack | everything is built before anything is replaced; the swap has a journal and is finished after a restart |
| A page made to stall the server | size limits on every page, and a parser that takes linear time |
| GitHub does not answer | nothing changes; the recorded end date decides |

### E: elevation of privilege

| Threat | Answer |
|---|---|
| The updater as a way to the host | it holds the Docker socket, so it has no network, no capability, a read-only checkout, one fixed request with a strict schema, and its own keys. `REDAMON_CORE_UPDATER=off` removes it |
| An administrator who is not Root installs code | Core operations ask for the confirmed Root. `core_plugins:manage` cannot be given to anyone else, and there is no MCP tool for any of them |
| A plugin's route or tool forgets its permission | the image build refuses an API route that calls none of RedAmon's guards. For an MCP tool RedAmon checks the scopes and the project before the plugin's code runs |
| A locked plugin still starts work | every door asks before the plugin's code runs; the list of the doors is a test |

## 4. Lifecycle

- **Released**: the maintainer reviews the whole difference to the last release, and only then does
  a signing job run. Core plugins are signed only by RedAmon's maintainer.
- **Installed**: Root, with the password; verified twice; built on this server.
- **Used**: as a part of RedAmon.
- **Access ends**: 14 days later no new work begins. Nothing is deleted, and its code stays in the
  images until Root removes it.
- **Withdrawn**: a catalog can mark a version as revoked. From then on RedAmon refuses to install it;
  where it is already installed, it stays until Root changes the version or removes it. RedAmon does
  not tell Root by itself: the publisher does.
- **Removed**: images, containers and network go; data stays unless Root chose to delete it.

### If a key leaks

| Key | What happens |
|---|---|
| The Core key, or the private-catalog key | a new version of RedAmon carries a new key and drops the old one; every catalog is signed again, and what was signed in between is revoked. **A server that installed a malicious Core version has to be rebuilt from a clean release**: a new keyring cannot clean it |
| An access key | the token is deleted at GitHub, and its holder gets a new one. It could only ever read release repositories |
| A development key | delete it from `REDAMON_CORE_DEV_KEYS`; treat the servers that trusted it like the first row if someone else had it |

To report a leak or a vulnerability, follow [SECURITY.md](../../SECURITY.md).

## 5. Open

These are known and accepted:

- **Core is trust, not isolation.** See the first paragraph.
- **The lock is for honest holders.** Core code runs on the holder's server, and whoever has a shell
  there can edit it. A private Sandboxed plugin is locked by the Gateway, outside its reach.
- **One key works on any number of servers.** RedAmon tells nobody where a key is used.
- **Ending access takes time**: about a day, plus the 14 days of grace. A server that never reaches
  GitHub goes by the recorded end date alone; that is why a key without one is refused.
- **The clock guard moves only with a good answer from GitHub.** After access has ended, someone who
  controls the server's clock can win time back. The same person can run `core-plugin reset-clock`.
- **A plugin's docs go to a person's own model provider** when they ask AI Navigator about them, as
  the public wiki does.
- **Deleting a plugin's data cannot be undone**, and it deletes other people's rows too. RedAmon
  does not ask them: the dialog tells Root to let them export their projects first.
