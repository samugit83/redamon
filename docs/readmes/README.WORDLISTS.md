# The Wordlist Catalog

The agent's tools read wordlists: `ffuf -w`, `hydra -L/-P/-C`, `arjun -w`, `hashcat`, `john`,
`dnsx`, nmap's `userdb=`, Metasploit's `USER_FILE`. Before the catalog, the agent knew a handful
of paths from its prompts and guessed the rest, and a guessed path that does not exist looks,
to hydra, like "0 valid passwords". The catalog gives every Kali sandbox a searchable,
described set of lists, and gives the agent one read-only tool to find the right one.

- [How it fits together](#how-it-fits-together)
- [The categories](#the-categories)
- [The `wordlists` tool and the `wl` CLI](#the-wordlists-tool-and-the-wl-cli)
- [Project lists](#project-lists)
- [What never ships](#what-never-ships)
- [Adding or refreshing lists](#adding-or-refreshing-lists)
- [The cleaning rules](#the-cleaning-rules)
- [Licences](#licences)
- [Tests](#tests)
- [Rollout and rollback](#rollout-and-rollback)

---

## How it fits together

```
mcp/kali-sandbox/wordlists/                committed (the core pack, about 75 MB)
  catalog.yaml        the source of truth: every committed list, every list the image's packages ship
  files/<source>/...  the committed lists, cleaned, sha256-pinned in catalog.yaml
  LICENSES/  NOTICE.md  tech-local.yaml  tech-aliases.json
  build_index.py      the image build step
          |
          |  Dockerfile: COPY to /opt/wordlists/ (early), then build_index.py (after the last apt install)
          v
/opt/wordlists/       in the Kali image
  files/...           the committed lists
  <category>/<id>.txt links to files/... or to a package's own file (/usr/share/...)
  derived/            user:pass copies of space-separated default-login files (for hydra -C)
  index.json          every entry: path, lines, bytes, format, warnings, tech, flags
          |
          |  read by mcp/servers/wordlists_lib.py (bind-mounted at /opt/mcp_servers)
          v
  `wordlists` MCP tool (network_recon_server.py)      `wl` CLI (mcp/servers/wl.py)
          |
          v
agent: the tool's registry entry carries a short map (agentic/prompts/wordlists_map.json)
```

- **Committed, not downloaded.** The build downloads no wordlist except one documented
  exception: SecLists' xato usernames (82 MB), whose path prompts name.
- **Package lists stay where they are.** Metasploit, nmap, dnsrecon, sqlmap, john, hashcat,
  commix, jwt_tool, arjun and clairvoyance ship their own lists; the catalog indexes them
  (`image:` entries) and the tree only links to them. arjun's and clairvoyance's lists sit under a
  Python-versioned path, so their entries use `package_resolve: python:<module>/<path>`, resolved
  through `importlib`.
- **Old paths keep working.** Every path a prompt or skill named before the catalog is `required`
  (35 of them): a missing one fails the image build. The four files the Dockerfile used to
  download from SecLists (`common.txt`, `big.txt`, `raft-medium-directories.txt`,
  `10k-most-common.txt`) are now links from their old `/usr/share/seclists/...` paths to the
  committed copies.
- **The build step runs after the last package install.** Kali's apt packages cannot be pinned
  (kali-rolling keeps no old versions), so the index has to describe the packages this build
  actually installed; an index built before an install would miss what it changed. The
  committed files are copied early, so that 75 MB layer stays cached.
- **Derived colon files.** Metasploit's `*_userpass.txt` files are space-separated (`root toor`),
  which `hydra -C` cannot read. The build writes a `user:pass` copy of each to
  `/opt/wordlists/derived/<id>-colon.txt`: split on the first space only (passwords may hold
  spaces), a one-field line becomes `user:` (empty password), blank lines go, the file ends with
  LF. CSV and `user/pass` files (Oracle, SAP, nmap) get the same treatment. Metasploit's own
  `USERPASS_FILE` takes the space-separated original.
- **Remembered paths (`links`).** A model types wordlist paths from its training, and the prompt's
  "never guess a path" does not stop it. Each shipped SecLists list is therefore linked from its
  SecLists path (`/usr/share/seclists/<upstream path>`, about 360 links; the DirBuster lists also
  from their name before SecLists added the `DirBuster-2007_` prefix), and each hashcat-syntax
  rule file of john's package that hashcat's folder lacks from `/usr/share/hashcat/rules/`
  (`best64.rule`, `OneRuleToRuleThemAll.rule`...). A real file already at the path stays. Unlike an
  alias, a link is never shown as a start's path: a sandbox on an older image has none.
- **The build fails** on a missing committed file of the shipped pack, a sha256 or size mismatch,
  a missing licence file, a category outside the nine, a missing description, a duplicate id, and
  a missing required package file. A missing optional package file is logged and left out. A
  smoke step then runs `wl`, and checks the size of `/opt/wordlists` against a budget.

## The categories

| Category | Holds | Typical consumer | Start |
|---|---|---|---|
| `web/dirs` | directory and path names, generic or per technology | `ffuf -w`, `httpx -path` | `/usr/share/seclists/Discovery/Web-Content/common.txt` |
| `web/files` | file names by extension, extension lists | `ffuf -w`, `ffuf -e` | `sl-raft-small-files` |
| `web/params` | parameter, header and GraphQL names | `arjun -w`, `ffuf`, `clairvoyance -w` | `sl-burp-parameter-names` |
| `web/vhosts` | virtual host labels (plus small subdomain lists, linked with `also:`) | `ffuf -H "Host: FUZZ.domain"` | `vhs-virtual-host-scanning` |
| `dns/subdomains` | subdomain labels; permutation words (`use: permutation`) only on request | `dnsx`, `dnsrecon -D`, `amass -w` | `sl-subdomains-top1million-5000` |
| `creds/users` | usernames, first and last names | `hydra -L`, `kerbrute`, `nxc -u` | `sl-top-usernames-shortlist` |
| `creds/passwords` | passwords, default passwords by service, JWT secrets, SNMP communities | `hydra -P`, `hashcat`, `john`, `jwt_tool -C -d` | online: `sl-top-passwords-shortlist`; offline: `/usr/share/wordlists/rockyou.txt` |
| `creds/combos` | `user:pass` default logins by product | `hydra -C` | search by `tech`; generic: `dc-defaultcreds-combos` |
| `cracking/rules` | hashcat and john rules, hashcat masks | `hashcat -r`, `john --rules` | `/usr/share/hashcat/rules/best66.rule` |

A technology (tomcat, wordpress, ssh, postgres, jwt...) is a **tag**, not a category: a technology
has both paths and default logins, used in different ways. Tags come from Tradecraft's
`agentic/tradecraft/vocab.json` plus the wordlist-local ids of `tech-local.yaml`; `tech-aliases.json`
maps names and spellings ("Apache Tomcat", `apache-tomcat`) onto them, because the Kali build
context (`mcp/`) cannot read Tradecraft's file.

There is no payload category, and never will be: payload knowledge stays in the attack skills,
Tradecraft and the scanners.

## The `wordlists` tool and the `wl` CLI

Both call `mcp/servers/wordlists_lib.py` in process; neither runs the other.

| `wordlists` (agent) | `wl` (Kali shell) | Answers |
|---|---|---|
| `action="tree"` | `wl tree [category]` | categories with counts and starts, or one category's lists |
| `action="search", category=...` | `wl search <category> [--tech T] [--query Q] [--max-lines N] [--format F]` | ranked lists |
| `action="info", id=... or path=...` | `wl info <id\|path>` | size, format, warnings and the first 10 lines |
| | `wl path <id>` | the path alone, for `$(wl path sl-common)` inside a `kali_shell` command |

**Ranking.** Start and recommended lists first; then general lists before product-specific ones
(a search that names no product wants the general lists), smallest first; lists that are mostly a
compiled stack's source tree (`source_tree`, for example trickest's Tomcat list, 68% `*.java`)
after curated ones; rules in a curated order (best66, OneRuleToRuleThemAll, dive), then the named
rule sets, then the append/prepend/toggle families, since size means nothing for rules. Masks
join a `cracking/rules` search only with `format="mask"` or a query naming masks (they drive
`-a 3`, not `-r`). `tech` is a filter: when no list carries it, the answer says "no list tagged X"
and returns only untagged lists, never another product's. In stealth mode a search defaults to
`max_lines=5000`.

**The agent side.** The tool is a companion of every tool that reads wordlists
(`WORDLIST_CONSUMER_TOOLS` in `agentic/project_settings.py`): it is offered in a phase when ANY of
them is, has no Tool Matrix row of its own (a note sits on the `kali_shell` row), is not dangerous
(no approval click), has no stealth rule, and is outside the recon budget. The Rules of Engagement
refuse it only once every consumer is forbidden, through its own rule in `roe_block_reason`. A
fireteam member that declares a consumer gets it among its primary tools. Its registry
description carries the map (about 500 tokens): the categories, their counts and starts,
generated from `catalog.yaml` into `agentic/prompts/wordlists_map.json` by
`tooling/scripts/wordlists/gen_prompt_map.py` (a test runs its `--check`). The other tool
descriptions no longer hardcode wordlist paths; they point at the tool.

**Old images.** The library is bind-mounted, so it can be newer than an image's index. A sandbox
whose image predates the catalog has no `index.json`: the tool says so and lists the paths that
exist there. An index with an unknown `schema_version` is refused. The map prints stable
`/usr/share/...` paths for the starts that have one.

## Project lists

A project's own lists live in its workspace's `wordlists/` folder (fixed, created with the
others), each in the subfolder of its category, `wordlists/<category>/`, made when first needed.
A file right in `wordlists/` and text files in `uploads/` show up as unsorted lists, with a
category suggested from their shape; URLs and `host:port` lines are flagged as targets, never as
`user:pass` lines. They need no rebuild: the tool profiles them live, only on the calls that need
them, with caps on the number of files and on the bytes read per file and in total. A list with
CRLF line endings is read without the CR and carries a warning, since tools would send the CR with
every word. Files it cannot list are counted by reason (a name outside the safe set, a link out of
the folder, a folder that is not a category, past the file cap), so the agent can say why one is
missing. An optional `wordlists.yaml` in that `wordlists` folder adds descriptions and
technologies:

```yaml
web/dirs/custom-dirs.txt:
  description: Paths from the client's staging inventory
  tech: [tomcat]
```

- **Scoping, not isolation.** The agent's executor stamps the run's project on every call as
  `_redamon_project`, over anything the model wrote (like Metasploit's `_redamon_owner`), and the
  Kali side accepts it only when it is a well-formed id and a mounted project folder. The tool
  therefore only ever offers the run's own project's lists. A person's sandbox still mounts every
  project that person can reach, so `kali_shell` can read them; the point is that the agent is
  never led to use one client's lists on another client's engagement.
- **Untrusted text.** File names, descriptions and tags are written by people or by the agent,
  sometimes from target content (`cewl`). They, and every list's sample lines, are shown inside
  the untrusted-data envelope. File names outside `[A-Za-z0-9._-]` are skipped and counted.
- **Links.** A file is opened first and checked after: its real path must stay inside that
  project's own list folder, which is never resolved through a link: a `wordlists/` or `uploads/`
  that is itself a link is not read. `info` reads only two folders (`/opt/wordlists` and the run's
  project folder) plus the exact package files the index lists, never a package's whole folder.
- **Output.** An answer stays under 4,000 characters, and the project's own lists take their room
  first: a full answer drops built-in rows and says how many more there are.

RedAmon distributes no list without a licence; a person may add lists they have the right to use.

## What never ships

- **Payloads**, in any encoding (see the cleaning rules).
- **Passwords from the breach of one named service** (SecLists `Passwords/Leaked-Databases/*`
  except the rockyou frequency slices and Twitter's banned-password list, jeanphorn `leaked/`,
  fuzzdb `faithwriters.txt` and `passwds/phpbb.txt`). Frequency-ranked aggregates, a blocklist and
  honeypot captures already hold every frequent password.
- **Lists whose source has no licence.** The import tooling writes them to a separate pending
  library that lives outside git.
- **Real-world data**: hosts, public addresses and e-mail addresses of real people.
- **The extended pack**: lists over 1 MiB that are neither a start nor recommended. They stay
  listed in `catalog.yaml` with `pack: extended` and are not committed. A larger list a model types
  from memory ships anyway (`REMEMBERED` in `write_catalog.py`: the DirBuster medium list), so the
  path it remembers works.

## Adding or refreshing lists

The import tooling is `tooling/scripts/wordlists/`, run by hand by a maintainer; its output is a
normal commit. It is the only part that touches the internet. Keep its work folder and the
pending library out of git: the scripts refuse a path inside this worktree that git could commit
(a gitignored folder is fine).

```bash
T=tooling/scripts/wordlists; W=_local/wordlists/work; P=_local/wordlists/pending
$T/clone_all.sh $T/repos.txt $W/raw/git $W/clone.log    # shallow partial clones, blobs <= 5 MiB, no checkout, no hooks
export GIT_NO_LAZY_FETCH=1                               # a missing blob must fail, never be fetched
python3 -I $T/fetch_assetnote.py $W/raw/git/assetnote__wordlists $W/raw/files/assetnote
python3 -I $T/inventory.py $W/raw/git $W/profiles/inventory_git.json
docker run --rm -i --network none --entrypoint python3 redamon-kali-sandbox:latest - < $T/inventory_image.py > $W/inventory-image.json
python3 -I $T/select_lists.py  --work-dir $W
python3 -I $T/build_library.py --work-dir $W --pending-out $P     # --library-out defaults to mcp/kali-sandbox/wordlists
python3 -I $T/write_catalog.py --work-dir $W --pending-out $P
python3 -I $T/report.py        --work-dir $W --pending-out $P     # SOURCES.md and REPORT.md in the work dir
python3 -I $T/gen_prompt_map.py                                   # the agent's map
```

1. A new source: add it to `repos.txt` and to `SOURCES` in `select_lists.py` with its SPDX id,
   licence file and status (`redistributable` only with a licence file you have read).
2. A new list from a known source: a rule in that source's `r_<source>()` function: category,
   technologies, description. A description the file name cannot give goes in
   `tooling/scripts/wordlists/descriptions.yaml` (written from a sample of the list); a technology
   tag it cannot give, in `TECH_ADD` of `write_catalog.py`.
3. Run the steps above, read `research/removed/` (lines the cleaning dropped) and the report,
   then run the tests below.
4. Commit the library files in a commit of their own, then rebuild the Kali image.

Run Python that reads the clones with `python3 -I`, and never execute anything from them: they are
third-party data. The work folder's `removed/` may hold real-world data and never leaves it.

## The cleaning rules

Category-aware (`tooling/scripts/wordlists/wl_common.py`):

| | `web/*`, `dns/*` | `creds/*` | `cracking/rules` |
|---|---|---|---|
| LF, no BOM | yes | yes; Latin-1 lines re-encoded as UTF-8 | yes |
| `#` comment lines | removed | a prose `#` header in the first 5 lines only (`#`-prefixed tokens stay) | kept |
| whitespace | trimmed | never | never (`$ ` appends a space) |
| duplicates | removed, first kept | removed, first kept | kept |
| real-world data | hosts, addresses, public IPs | free-mail and other addresses (vendor defaults kept); public IPs; not domains (`hotmail.com` is a real password) | none |
| payloads | removed: checked raw and after up to 3 rounds of URL and HTML decoding, with overlong UTF-8 and `%uXXXX` forms mapped first | never (a password may contain anything) | never |
| control, zero-width, bidi, C1 characters | removed | kept | kept |
| junk (over 200 characters, prose, markup, quoted) | removed | kept | kept |
| robots.txt lists | `*` lines removed, `$` anchors stripped, a warning | | |
| `creds/combos` | | every line must contain `:` | |

A list that loses more than 30% of its lines to the payload, control and junk filters is dropped
whole, and so is a list left with fewer than 3 entries. The three default-login databases
(DefaultCreds, many-passwords, changeme) are also split per product from that same floor of 3 pairs
up, so `tech=gitlab` answers with GitLab's pairs; two products with the same pairs keep a list
each. Two SecLists password files that hold logins become `creds/combos`: Mirai's `user pass`
lines and the heralding honeypot's `password,username` lines, both rewritten as `user:pass`. Duplicates of a package file (exact, or a
near-copy at Jaccard 0.95 on a stable bottom-k sketch) yield to the package's own path;
near-duplicates between library lists (same category and technologies, within 15% in size,
Jaccard 0.9) keep the preferred source.

## Licences

The files under `mcp/kali-sandbox/wordlists/files/` are third-party data, not RedAmon code, and are
**not** MIT-licensed: each keeps its own licence (`LICENSES/`, named per entry in
`catalog.yaml`). `NOTICE.md`, generated by `write_catalog.py`, states per source what was modified
and when; each modified entry carries `cleaning` and a `modified` date (GPL-2.0 §2(a), GPL-3.0
§5(a), CC-BY-SA). The AGPL-3.0 lists stay byte-identical to upstream. `THIRD-PARTY-LICENSES.md`
has the full list under "Bundled wordlists".

## Tests

All unit tier, in the Docker gate (`./redamon.sh test unit`):

| File | Checks |
|---|---|
| `tests/test_wordlist_catalog.py` | catalog schema, committed files, notices and licences, pending and breach exclusions, the Dockerfile order, `tech-aliases.json` and the prompt map `--check` |
| `tests/test_wordlist_library_content.py` | every committed line: the tooling's filters and an independent decoder-based payload scan that shares no regex with the tooling |
| `tests/test_wordlist_import.py` | the cleaning regressions, conversions, the stable sketch, selection rules, the worktree guard |
| `mcp/servers/tests/test_wordlists_build_index.py` | the build step's failures, derivation, links, aliases, bounded profiling |
| `mcp/servers/tests/test_wordlists_lib.py`, `test_wl_cli.py` | ranking, info roots, open-then-check, project scoping, the untrusted envelope, versions |
| `agentic/tests/test_wordlists_tool.py` | the companion rule, RoE, the project stamp, plan waves, fireteam, the workspace folder |
| `agentic/tests/test_wordlist_paths_guard.py` | every wordlist path a prompt, skill or tool description names exists in the image |

The lab `testing/guinea_pigs/wordlist_lab/` checks end to end that each capability needs the right
list.

## Rollout and rollback

`redamon.sh update` rebuilds the Kali image when a file under `mcp/kali-sandbox/` changes, and the
agent image for `agentic/`. A failed Kali build does not stop the update, so the tool degrades on
an old image (above) and the map's starts use stable paths. A change to how the index is
produced must touch a file under `mcp/kali-sandbox/wordlists/`; `wordlists_lib.py` and `wl.py`
change without a rebuild (sandboxes on old server code drain within about a minute). No database
change is involved. To roll back, revert the commits: every old path works throughout.
