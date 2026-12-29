# Pinned versions

Every image RedAmon builds or pulls, every tool it downloads and every Python and npm
dependency it installs is pinned in this repository. `./redamon.sh install` and
`./redamon.sh update` build exactly what the checked-out commit names, so two hosts on
the same commit run the same software, and nothing changes on a rebuild unless a commit
changed it.

This page covers how the pins work, the two commands that read them, how to move a
version, and the few things that cannot be pinned.

## 1. What is pinned, and how

| What | How it is pinned | Where |
|---|---|---|
| Base images (`FROM`) and compose images | `name:tag@sha256:<index digest>`: the tag is for people, the digest is what Docker pulls. The GVM images are the exception (section 5) | every `Dockerfile`, `docker-compose*.yml`, `graph_db/` and `services/postgres_db/` compose files |
| Tool images run at scan time (nuclei, httpx, naabu, ...) | `repo@sha256:<digest>` in the recon defaults; the docker broker allowlists those digests only, so a pull by tag of an allowlisted repository is refused | `recon/project_settings.py`, `recon/entrypoint.sh`, `services/docker_broker/broker.py` |
| Debian packages (`apt-get` in Debian-based images) | `snapshot.debian.org` at one date, `ARG DEBIAN_SNAPSHOT` | every Debian-based Dockerfile (the `apt:debian-snapshot` pin's sites in `pins.json`; a gate test fails one that skips it) |
| Python packages | hash-locked files (`*.lock`) resolved by `uv`, installed with `pip install --require-hashes` | 17 locks, listed by `./versions/lock.py --list` |
| Python packages from git | stripped from the lock (pip refuses a VCS line under `--require-hashes`) and installed `--no-deps` at the commit `pins.json` names; their own dependencies are in the lock | agent, recon, Kali |
| npm tools | `npm ci` from a committed `package-lock.json` per tool; single-file tools (`yarn`, `pnpm`) at an exact version | `scanners/*/`, `agentic/Dockerfile` |
| Go tools | `go install module@vX.Y.Z` or a pseudo-version for a commit | recon builder stages, Kali |
| Downloads (binaries, scripts) | an exact release URL plus its `sha256` | Dockerfiles |
| Git clones | an exact commit, checked out after the clone | Dockerfiles |
| Kali venv (`/opt/venv`) | a frozen, hashed `--no-deps` lock of the tested set (`mcp/kali-sandbox/venv.lock`) | Kali |
| Kali apt packages | **cannot be pinned** (section 5); the tested set is recorded in `mcp/kali-sandbox/kali-packages.lock` and every build reports its drift from it | Kali |

## 2. `versions/pins.json`, the one source of truth

A version is written once, in `versions/pins.json`, even when it appears in many files.
Each pin has:

- `kind` (`base-image`, `image`, `apt-snapshot`, `pip`, `npm`, `go-module`, `git`,
  `download`, ...), and `floating-image` for an image that cannot be pinned (the GVM
  images, section 5): its value is the tag both compose files name, and nothing pulls it
  by digest, protects it as a pinned image or checks its digest; a `group` (`images`, `gvm`, `recon-tools`, `agent`, `recon`,
  `scanners`, `kali`) and a sentence `what`;
- `track`: where a newer version is announced (a registry tag, a GitHub release, PyPI);
- `values`: the pinned data, for example `{"tag": "...", "digest": "sha256:..."}` or
  `{"version": "...", "sha256_amd64": "...", "sha256_arm64": "..."}`;
- `sites`: every file (or glob) that carries the version, each with a `match` template,
  the literal text around the value with `{name}` where a value goes.

`locks` names each Python lock with its intent files (the hand-written `requirements*.txt`),
its interpreter and any extra lines, which may reference a pin as `{pin-id.key}`.
`images` tells `verify.py` which locks each built `redamon-*` image must match, per
interpreter (the AI-attack-surface image has four venvs, Kali two).

Edit `pins.json` by hand, then run `./versions/sync.py`: it writes each value into every
site. `after_write` hooks run when a written file needs a build step of its own (a tool
image digest in `recon_settings/registry.yaml` rebuilds the settings registry).

## 3. Tools

| Command | What it does | Needs |
|---|---|---|
| `./redamon.sh versions` | the table of every pin, by group (`--group kali`, `--json`, `--kali-drift`) | python3 |
| `./redamon.sh verify` | every check below; exit 1 when one fails (`--static` for the checks without Docker, `--tag pinned` to inspect `redamon-*:pinned`) | python3, Docker for the image checks |
| `./versions/sync.py [--check]` | write the pins into their sites, or report the sites that differ | python3 |
| `./versions/lock.py <name> [--upgrade \| --upgrade-package P] [--re-resolve]` | re-resolve a lock inside the agent image (`uv`); without `--upgrade` it keeps every version the lock already has. A frozen lock (`kali-venv`, the tested Kali venv) refuses without `--re-resolve`. A lock resolved with an extra index (the PyTorch one) also gets PyPI's hashes of each pinned version, since that index mirrors PyPI packages without hashes | Docker, an agent image with `uv` (`redamon-agent:latest`, or the image in `REDAMON_UV_IMAGE`); network access to PyPI |
| `./versions/floating.py` | list every version that would be resolved at build or run time | python3, git |
| `./versions/kali_packages.sh [tag]` | write `kali-packages.lock` from a built Kali image, after it passed its tests | Docker |

`verify` checks:

- **pins**: every site carries its pinned value (`sync.py --check`);
- **floating**: no `:latest`, no tag without a digest, no `@latest`, no unhashed `pip install`,
  no `npm install` without a lock, no branch-head clone, no Debian apt outside the snapshot,
  no `apk` in the stage that ships;
- **locks**: every lock exists, is hashed, has no VCS line and covers every requirement its
  intent files name;
- **images**: each built image's installed Python packages are exactly its locks;
- **kali**: the Kali image's apt drift file is empty; drift is a note, not a failure, since
  Kali's archive cannot be held still (build with `STRICT_PINS=true` to refuse it);
- **baked**: the recon image's `/app/entrypoint.sh` and `/app/.image-inputs/requirements.lock`,
  and the broker's `/app/broker.py` (in its image and its running container), are this
  checkout's files. A scan runs the checkout's recon code on them, and neither is a package the
  `images` check can see. `update` and `status` read the same files (`_stale_baked_services`),
  and a scan refuses to start on a recon image built from other code
  (`recon/helpers/image_freshness.py`);
- **plugins**: an installed Core plugin's images float no version and carry the values of the
  plugin's own `pins.json`, which has this file's format and stays in the plugin's folder;
- **pulled**: the pinned service and tool images are present, and every running container of
  a pinned service runs its pinned digest.

An image not built yet, or a service image not pulled yet, is reported, not failed:
`install` and `update` build and pull them. The unit gate runs the static checks
(`tests/test_versions_pins.py`), so a commit that edits one copy of a version, adds a
floating reference or leaves a lock behind its intent file is red.

## 4. What `install` and `update` do

- **install** builds every image from the pins of the checked-out commit.
- **update** pulls `master` and rebuilds only what the pulled commits changed (the update
  map, `tests/redamon_update_map_test.sh`). Following `master` means following its pins: a
  version moves only when a commit on `master` moved it, after the procedure below.
- **No scheduled refresh.** Nothing rebuilds an image because time passed. The Kali image,
  and the Metasploit modules in it, change only when the Kali image's own files change.
- **Kali drift.** A Kali rebuild installs whatever kali-rolling serves that day. The build
  compares it with `kali-packages.lock` and writes the difference to
  `/etc/redamon/kali-apt-drift.txt` (`- pkg=old` / `+ pkg=new`); `./redamon.sh verify` and
  `./redamon.sh versions --kali-drift` show it. Building with
  `--build-arg STRICT_PINS=true` makes any drift fail the build.

## 5. What cannot be pinned

| What | Why | What RedAmon does |
|---|---|---|
| Kali apt packages | kali-rolling keeps no old versions and has no snapshot service | records the tested set, reports drift at build time (section 4) |
| `apk add` in Alpine builder stages | Alpine's index drops old versions | builder stages only (compilers); nothing from them ships but the binary they build. `floating.py` fails an `apk` in the final stage, or in a stage the final one is built `FROM` |
| Runtime data feeds | they are data, meant to be current | nuclei templates (the recon setting `nucleiAutoUpdateTemplates`, on by default, and the Kali templates volume, refreshed daily), the OSV database and incident intel (24 h TTL sidecars), the opt-in KB refresh |
| GVM images (the 4 services and the 8 feed images) | Greenbone's registry (`registry.community.greenbone.net`) publishes no version tags, only `stable`, `latest` and `edge`, and deletes a digest once its tag moves on: the feed images are rebuilt daily, and the digests pinned on 10 December 2026 could no longer be pulled on the 15th (#271). A digest pin breaks `install` and `update` within days | pulled by tag: `:stable` for `gvmd`, `pg-gvm`, `ospd-openvas` and `redis-server`, `:latest` for the feeds, which Greenbone builds for its current `stable` software. `pins.json` lists them as `floating-image`, so both compose files name the same tag. `install` and `up` pull an image the host does not have; `update` pulls them all again when its release changes `docker-compose.yml`. A pull that fails starts the core services without GVM, and `./redamon.sh up` tries again |
| A custom `TORCH_CUDA_INDEX_URL` | no lock exists for an index of the operator's own | the build installs unpinned and warns; the default CPU and `cu124` indexes have locks |

## 6. Moving a version

A bump is a commit like any other: it changes `pins.json` (and the sites `sync.py`
writes), regenerates the locks it touches, and passes the same tests before it reaches
`master`. In order:

1. **Find what is newer.** For each pin, read its `track` source; for a lock, run
   `./versions/lock.py <name> --upgrade` into a scratch copy and diff it. List what moved,
   with the upstream changelog of each major or minor move.
2. **Decide.** Take one group at a time (section 2's groups). Skip a version that drops
   something RedAmon uses, needs a newer base, or is days old.
3. **Apply.** Edit `pins.json`; for an image pin, take the digest of the multi-arch index
   (`docker buildx imagetools inspect <name>:<tag>`), not of one platform. Run
   `./versions/sync.py`, then `./versions/lock.py` for each lock whose inputs changed.
   A Debian move is one new `DEBIAN_SNAPSHOT` date.
4. **Check the tree.** `./redamon.sh verify --static` and `./redamon.sh test unit`.
5. **Build to a side tag.** Build the affected images as `redamon-*:pinned` (never over
   `:latest` while a stack runs), then `./redamon.sh verify --tag pinned` and
   `REDAMON_TEST_IMAGE_TAG=pinned ./redamon.sh test unit`.
6. **Kali.** After a Kali build passes, `./versions/kali_packages.sh pinned` records its
   apt set; a second build must show no drift.
7. **Exercise it.** Bring the stack up on the new images and run what the group touches:
   a recon scan on a guinea pig (`testing/guinea_pigs/`), an agent session, a supply-chain
   scan, a sandbox start.
8. **Commit** one group per commit (`build(deps): ...`), so a regression points at one group.

## 7. Files

```
versions/
  pins.json          every pin, lock and image map
  sync.py            write / --check the sites
  lock.py            regenerate the Python locks (uv in the agent image)
  floating.py        find versions resolved at build or run time
  verify.py          static + image + container checks (./redamon.sh verify)
  report.py          the table (./redamon.sh versions)
  kali_packages.sh   record the Kali apt set of a tested image
mcp/kali-sandbox/kali-packages.lock   the tested Kali apt set
mcp/kali-sandbox/venv.lock            the frozen Kali venv
**/requirements*.lock                 the hashed Python locks
tests/test_versions_pins.py           the static checks in the unit gate
tests/redamon_versions_cmd_test.sh    the two redamon.sh commands
```
