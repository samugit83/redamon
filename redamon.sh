#!/usr/bin/env bash
# =============================================================================
# RedAmon CLI - Simplified installation, update, and lifecycle management
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION_FILE="$SCRIPT_DIR/VERSION"
GVM_FLAG_FILE="$SCRIPT_DIR/.gvm-enabled"
GPU_ENABLED_FLAG_FILE="$SCRIPT_DIR/.gpu-enabled"
GPU_DISABLED_FLAG_FILE="$SCRIPT_DIR/.gpu-disabled"
TORCH_VARIANT_MARKER="$SCRIPT_DIR/.torch-variant"
KBASE_FLAG_FILE="$SCRIPT_DIR/.kbase-enabled"
KBASE_DISABLED_FLAG_FILE="$SCRIPT_DIR/.kbase-disabled"
LEGACY_SKIPKBASE_FLAG_FILE="$SCRIPT_DIR/.skipkbase"

# Service lists
CORE_SERVICES="postgres neo4j docker-broker recon-orchestrator agent webapp"
# Build-only images run on demand (NOT long-running services). All live under the
# compose `tools` profile and the redamon-* tag namespace. ai-attack-surface is the
# AI Attack Surface scanner (garak/pyrit/giskard/promptfoo). wcvs is the Web Cache
# Vulnerability Scanner, run docker-in-docker by the recon container for the web
# cache poisoning module. redamon-kali-sandbox is the image the orchestrator starts
# each person's Kali sandbox from.
TOOL_IMAGES="redamon-recon:latest redamon-vuln-scanner:latest redamon-github-hunter:latest redamon-trufflehog:latest redamon-baddns:latest redamon-ai-attack-surface:latest redamon-codefix-sandbox:latest redamon-wcvs:latest redamon-supply-chain-analyzer:latest redamon-supply-chain:latest redamon-kali-sandbox:latest"
# Core services whose images are BUILT from this repo (postgres/neo4j are pulled,
# so they are absent here). Used to verify `up` has something to start; the tags
# are resolved through `docker compose config` so a renamed compose project or a
# clone directory other than "redamon" still matches.
CORE_BUILD_SERVICES="docker-broker recon-orchestrator agent webapp"
DEV_COMPOSE="-f docker-compose.yml -f docker-compose.dev.yml"

# Free disk (GB) required before a Docker build starts. A full build has to fit
# the whole image set plus BuildKit's cache; a targeted rebuild of one or two
# services needs far less. See preflight_disk_gate().
DISK_FULL_BUILD_GB=40
DISK_PARTIAL_BUILD_GB=15

# Tracked paths that RedAmon REWRITES at runtime. A modified copy makes
# `git pull --ff-only` refuse to fast-forward, which stranded users on an old
# version behind a confusing "you may have local changes" error. They are
# machine-local bookkeeping (never user edits), so `update` restores them before
# pulling, and a commit that touches ONLY these is safe to discard when the
# branch has diverged (see _diverged_by_runtime_scribbles_only).
#
# recon/ is bind mounted rw into the spawned recon container, and two of its
# TRACKED data directories are re-downloaded there on a cache miss:
#   * mitre_db          - add_mitre.py, the 4 CAPEC/CWE resources, 24h TTL (the
#                         CVE year files are downloaded too, but untracked)
#   * wappalyzer_cache  - http_probe.py, technologies.json, 24h TTL
# Both drift whenever their upstream publishes. Directories are listed rather
# than files so a new sibling is covered automatically; entries may be either
# form, both are valid git pathspecs.
RUNTIME_TRACKED_PATHS="recon/main_recon_modules/data/mitre_db recon/main_recon_modules/data/wappalyzer_cache"

# Set by _update_pull ONLY when it self-heals a diverged checkout: the commit the
# checkout was really on before the discarded local commits. cmd_update must diff
# its changed-file -> service map from this, not from the commit it threw away.
UPDATE_BASE_HEAD=""

# With a Core plugin installed, the commit that was asked about before the merge
# (_update_core_plugins_first): the one to merge.
UPDATE_CHECKED_COMMIT=""

# The pre-pull commit of an update that has pulled but not yet finished. A stopped
# update has already moved HEAD, so without it a rerun would find nothing new and
# rebuild nothing. Written by the re-exec'd copy, removed when an update or install
# completes. Gitignored.
UPDATE_PENDING_FILE="$SCRIPT_DIR/.update-pending"

# Orchestrator-spawned containers that docker compose does NOT manage (they are
# created at runtime via the Docker API, so `compose down` leaves them behind and
# they must be wiped explicitly):
#   - AI Attack Surface scan containers:  redamon-ai-attack-<proj>-<run>
#   - On-demand local LLM (Ollama) judge/attacker:  redamon-local-llm
#   - CodeFix build sandboxes (T6/E10):  redamon-codefix-<job>
#   - Per-user Kali sandboxes and their nuclei templates refresher: selected by
#     the label redamon.sandbox=1 and this stack's owner label
#     (remove_spawned_containers), never by name, so other plans' containers and
#     another stack's sandboxes are never caught.
# Orchestrator-spawned, NON-compose-managed containers (repeated name filters are
# OR'd by docker ps). Includes the capture proxy + ingest pair: they are spawned by
# the orchestrator with restart:unless-stopped and live in the "capture" profile, so
# `docker compose down` (no --profile capture) would NOT stop them and they would
# leak past down/clean/purge — and hold the capture_* volumes purge tries to drop.
SPAWNED_CONTAINER_NAME_FILTERS=(--filter "name=redamon-ai-attack-" --filter "name=redamon-local-llm" --filter "name=redamon-codefix-" --filter "name=redamon-capture-proxy" --filter "name=redamon-traffic-ingest")
# The on-demand local LLM image (pulled at runtime, not built) + its models volume.
# By digest, like every image (versions/pins.json); compose and the orchestrator
# name the same one.
LOCAL_LLM_IMAGE="${LOCAL_LLM_IMAGE:-ollama/ollama@sha256:8079c3b9ed3c128e1eb2f5f59157f5ad895b7050eb8a9fcd4c06f496b282c3fd}"
LOCAL_LLM_VOLUME="${LOCAL_LLM_VOLUME:-redamon_llm_models}"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

print_banner() {
    echo -e "${RED}${BOLD}"
    echo "  ____          _    _                         "
    echo " |  _ \\ ___  __| |  / \\   _ __ ___   ___  _ __"
    echo " | |_) / _ \\/ _\` | / _ \\ | '_ \` _ \\ / _ \\| '_ \\ "
    echo " |  _ <  __/ (_| |/ ___ \\| | | | | | (_) | | | |"
    echo " |_| \\_\\___|\\__,_/_/   \\_\\_| |_| |_|\\___/|_| |_|"
    echo -e "${NC}"
}

info()    { echo -e "${BLUE}[INFO]${NC} $*"; }
success() { echo -e "${GREEN}[OK]${NC} $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; }

# Read a `KEY=value` line from an env file and print the value (empty if the key
# or file is absent). CRITICAL: this must NEVER return non-zero. Callers assign
# its output as `x="$(_env_get ...)"` under `set -euo pipefail`, where a bare
# `grep` that finds nothing exits 1, `pipefail` propagates it, and `set -e` then
# aborts the whole script mid-assignment with no error message. That is exactly
# what made `./redamon.sh install` die silently right after generating the auth
# tokens on a FRESH install (#157): the new `.env` has no POSTGRES_DB line, so
# the TRAFFIC_INGEST_DATABASE_URL grep failed and killed the install before a
# single container was built. The trailing `|| true` pins the exit status to 0.
_env_get() {
    local key="$1" file="${2:-$SCRIPT_DIR/.env}"
    [ -f "$file" ] || return 0
    grep -E "^${key}=" "$file" 2>/dev/null | head -1 | cut -d= -f2- || true
}

# Where the webapp is on this host, for the messages that name it. WEBAPP_PORT is
# read as compose reads it to publish the port: the environment first, else the last
# line of .env, without quotes or an inline comment; blank is the default.
_webapp_url() {
    local port="${WEBAPP_PORT:-}"
    if [[ -z "$port" && -f "$SCRIPT_DIR/.env" ]]; then
        port="$(grep -E '^WEBAPP_PORT=' "$SCRIPT_DIR/.env" 2>/dev/null | tail -1 | cut -d= -f2- \
                | sed -E 's/[[:space:]]+#.*$//' | tr -d "[:space:]\"'" || true)"
    fi
    echo "http://localhost:${port:-3000}"
}

# ---------------------------------------------------------------------------
# Adaptive build parallelism (memory-safe Docker builds)
# ---------------------------------------------------------------------------
# The Next.js `webapp` image build peaks at several GB of RAM. Building it in
# parallel with the heavy `agent` image (pip install + large layer export) has
# OOM-killed the webapp build on low-memory hosts ("Killed" / exit code 137).
# Two-layer mitigation, applied to EVERY `docker compose build` in this script
# via compose_build():
#   Layer 1: always build `webapp` on its own first. Once built its layers are
#            cached, so it never compiles concurrently with another image.
#   Layer 2: build the remaining images in BATCHES sized from the memory/CPU
#            actually available to the Docker BUILD ENGINE.
#
# Layer 2 pages the service list through `docker compose build` N names at a time
# rather than handing over the whole list with COMPOSE_PARALLEL_LIMIT set. That
# env var is only a hint: Compose v5 / Docker 29 delegate every build to bake,
# which hands all targets to buildx in ONE invocation and starts them together.
# Issue #171 is what that looks like in practice -- a host that logged
# "parallelism=3" then built 16 images at once, starving pip of bandwidth until it
# timed out. A batch cannot exceed its own length, so the cap holds regardless of
# what the builder does with the hint (which is still set, for older Compose).
# The cost is a barrier between batches; that is the point of the guarantee.
#
# Cross-platform: on macOS/Windows the Docker Desktop builder runs inside a Linux
# VM whose memory is capped independently of host RAM, so reading host RAM would
# be misleading. `docker info` reports the engine's real limits and is correct on
# Linux, macOS and Windows alike; host probing (/proc, sysctl) is only a fallback.
#
# Override: REDAMON_BUILD_PARALLEL=N forces the limit (N>=1), =0 leaves it
# unbounded. webapp isolation always applies regardless of the override.

BUILD_MEM_MB=0
BUILD_NCPU=1
BUILD_RES_SOURCE="unknown"
# Set by detect_build_resources. BUILD_NCPU cannot say whether detection ran: it
# starts at 1, a real value on a single-core host.
BUILD_RES_DETECTED=0

# Query a single `docker info` field, guarding against a wedged daemon. `timeout`
# is not present on stock macOS, so use it only when available.
_docker_info_field() {
    local field="$1" out=""
    if command -v timeout >/dev/null 2>&1; then
        out="$(timeout 8 docker info --format "{{.$field}}" 2>/dev/null)" || out=""
    else
        out="$(docker info --format "{{.$field}}" 2>/dev/null)" || out=""
    fi
    printf '%s' "$out"
}

# Populate BUILD_MEM_MB / BUILD_NCPU / BUILD_RES_SOURCE.
detect_build_resources() {
    local mem_bytes ncpu

    # Primary source: the Docker engine's own view (VM-aware on Mac/Windows).
    mem_bytes="$(_docker_info_field MemTotal)"
    ncpu="$(_docker_info_field NCPU)"
    mem_bytes="${mem_bytes//[^0-9]/}"
    ncpu="${ncpu//[^0-9]/}"

    if [[ -n "$mem_bytes" && "$mem_bytes" -gt 0 ]]; then
        BUILD_MEM_MB=$(( mem_bytes / 1048576 ))
        BUILD_RES_SOURCE="docker info"
    else
        # Fallback: probe the host OS directly.
        case "$(uname -s 2>/dev/null || echo unknown)" in
            Darwin)
                mem_bytes="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
                mem_bytes="${mem_bytes//[^0-9]/}"
                if [[ -n "$mem_bytes" && "$mem_bytes" -gt 0 ]]; then
                    BUILD_MEM_MB=$(( mem_bytes / 1048576 ))
                fi
                BUILD_RES_SOURCE="sysctl (host)"
                ;;
            *)  # Linux, WSL2, Git Bash/MSYS all expose /proc/meminfo
                if [[ -r /proc/meminfo ]]; then
                    local mem_kb
                    mem_kb="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
                    mem_kb="${mem_kb//[^0-9]/}"
                    if [[ -n "$mem_kb" && "$mem_kb" -gt 0 ]]; then
                        BUILD_MEM_MB=$(( mem_kb / 1024 ))
                    fi
                    BUILD_RES_SOURCE="/proc/meminfo (host)"
                fi
                ;;
        esac
    fi

    # CPU count: docker info value, else nproc, else sysctl, else 1.
    if [[ -z "$ncpu" || "$ncpu" -lt 1 ]]; then
        if command -v nproc >/dev/null 2>&1; then
            ncpu="$(nproc 2>/dev/null || echo 1)"
        elif [[ "$(uname -s 2>/dev/null || echo unknown)" == "Darwin" ]]; then
            ncpu="$(sysctl -n hw.logicalcpu 2>/dev/null || echo 1)"
        else
            ncpu=1
        fi
        ncpu="${ncpu//[^0-9]/}"
    fi
    if [[ -z "$ncpu" || "$ncpu" -lt 1 ]]; then ncpu=1; fi
    BUILD_NCPU="$ncpu"

    # Third resource that decides whether a build can finish: the filesystem
    # Docker writes images to. Resolved here with the others so a single
    # detect_build_resources() call answers all of "can this build run?", and so
    # stubbing that one function in tests stubs resource detection completely.
    local root; root="$(_docker_info_field DockerRootDir)"
    if [[ -n "$root" && -d "$root" ]]; then
        BUILD_DISK_PATH="$root"
    else
        BUILD_DISK_PATH="$SCRIPT_DIR"
    fi
    BUILD_RES_DETECTED=1
}

# Echo the chosen COMPOSE_PARALLEL_LIMIT. "0" means "leave unbounded".
# Assumes detect_build_resources() has already run.
pick_parallelism() {
    # Explicit override wins and skips heuristics entirely.
    if [[ -n "${REDAMON_BUILD_PARALLEL:-}" ]]; then
        local ov="${REDAMON_BUILD_PARALLEL//[^0-9]/}"
        if [[ -z "$ov" ]]; then ov=1; fi
        printf '%s' "$ov"
        return
    fi

    # Could not detect memory -> be conservative (serial).
    if [[ "$BUILD_MEM_MB" -le 0 ]]; then
        printf '1'
        return
    fi

    # Reserve headroom for the OS plus RedAmon containers that stay running
    # during `update` (neo4j/postgres/agent), and budget ~2GB per concurrent
    # heavy build.
    local reserve=2560 per_build=2048 usable mem_bound parallel
    usable=$(( BUILD_MEM_MB - reserve ))
    if [[ "$usable" -lt "$per_build" ]]; then
        mem_bound=1
    else
        mem_bound=$(( usable / per_build ))
    fi

    parallel="$mem_bound"
    if [[ "$BUILD_NCPU" -lt "$parallel" ]]; then parallel="$BUILD_NCPU"; fi
    if [[ "$parallel" -lt 1 ]]; then parallel=1; fi
    if [[ "$parallel" -gt 6 ]]; then parallel=6; fi
    printf '%s' "$parallel"
}

# Warn when the engine has so little memory that even the isolated webapp build
# may OOM -- no scheduling can fix that, the user must grant more memory.
maybe_warn_low_memory() {
    if [[ "$BUILD_MEM_MB" -gt 0 && "$BUILD_MEM_MB" -lt 5120 ]]; then
        warn "Low build memory: ~$(( BUILD_MEM_MB / 1024 ))GB available to Docker (source: ${BUILD_RES_SOURCE}); the webapp build may still run out of memory."
        case "$(uname -s 2>/dev/null || echo unknown)" in
            Darwin|MINGW*|MSYS*|CYGWIN*)
                warn "  Increase it in Docker Desktop > Settings > Resources > Memory (6GB+ recommended), then re-run."
                ;;
            *)
                if grep -qi microsoft /proc/version 2>/dev/null; then
                    warn "  On WSL2, raise memory via %UserProfile%\\.wslconfig ([wsl2] memory=6GB), run 'wsl --shutdown', then re-run."
                else
                    warn "  Consider adding swap: sudo fallocate -l 8G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile"
                fi
                ;;
        esac
    fi
}

# =============================================================================
# Memory governor (Part 4): startup RAM gate + adaptive per-service cap export.
# Both reuse detect_build_resources() (docker info / /proc / sysctl) so the
# figures match the rest of this script. Sizes accept g/m/k suffixes or bytes.
# =============================================================================

# Convert a Docker-style size ("2g","2048m","1073741824") to whole MB. Empty on
# invalid input. Plain numbers are bytes (matches resource_governor.parse_size).
_size_to_mb() {
    local v="${1:-}"
    v="$(printf '%s' "$v" | tr 'A-Z' 'a-z' | tr -d ' ')"
    [[ -z "$v" ]] && { printf ''; return; }
    v="${v%b}"                              # tolerate trailing 'b' (e.g. 512mb)
    local unit="" num="$v"
    case "$v" in
        *k) unit=k; num="${v%k}" ;;
        *m) unit=m; num="${v%m}" ;;
        *g) unit=g; num="${v%g}" ;;
        *t) unit=t; num="${v%t}" ;;
    esac
    # Allow a decimal (e.g. 1.5g, 0.5g); plain number = bytes.
    [[ "$num" =~ ^[0-9]+([.][0-9]+)?$ ]] || { printf ''; return; }
    # awk keeps the fraction ('1.5g' -> 1536), which pure bash integer math loses.
    awk -v n="$num" -v u="$unit" 'BEGIN{
        m = (u=="k")?1024 : (u=="m")?1048576 : (u=="g")?1073741824 : (u=="t")?1099511627776 : 1;
        printf "%d", int(n*m/1048576);
    }'
}

# Free-space threshold for the RUNTIME warning: max(absolute floor, DISK_RESERVE_PCT
# of the filesystem). DISK_FULL_BUILD_GB stays absolute because it models image
# SIZES (a property of the images, not of the disk); this one models "enough room
# to keep operating", which is proportional to the disk you actually have.
_disk_reserve_gb() {
    local path="${1:-}" total pct floor=10
    pct="$(_pct_env DISK_RESERVE_PCT 10 1 90)"
    total="$(df -BG --output=size "$path" 2>/dev/null | tail -1 | tr -dc '0-9')"
    [[ "$total" =~ ^[0-9]+$ ]] || { printf '%s' "$floor"; return; }
    local want=$(( total * pct / 100 ))
    [[ "$want" -lt "$floor" ]] && want="$floor"
    printf '%s' "$want"
}

# Refuse to start when the host/VM can't hold the always-on core services, with
# a clear message, instead of failing mysteriously later. Returns 1 to abort.
# Override with REDAMON_SKIP_RAM_GATE=1 or REDAMON_MIN_RAM_MB=<mb>.
preflight_ram_gate() {
    [[ "$(_env_knob REDAMON_SKIP_RAM_GATE)" == "1" ]] && return 0
    detect_build_resources
    local required_mb baseline_mb headroom_mb
    if [[ -n "${REDAMON_MIN_RAM_MB:-}" ]]; then
        required_mb="${REDAMON_MIN_RAM_MB//[^0-9]/}"
    elif _mem_pinned SERVICE_BASELINE_MEM || _mem_pinned OS_HEADROOM_MEM; then
        # An operator pinned the budget: honour it verbatim. Not a bare test of the
        # variables: the dispatch exports both before any command reaches this gate,
        # and reading that as a pin left the allocator's refusals below unreachable.
        # _env_knob, because a pin in .env is not in this shell.
        baseline_mb="$(_size_to_mb "$(_env_knob SERVICE_BASELINE_MEM)")"; [[ -z "$baseline_mb" ]] && baseline_mb=6144
        headroom_mb="$(_size_to_mb "$(_env_knob OS_HEADROOM_MEM)")";      [[ -z "$headroom_mb" ]] && headroom_mb=2048
        required_mb=$(( baseline_mb + headroom_mb ))
    else
        # Ask the ALLOCATOR whether this host can actually satisfy the software
        # floors of the services that will run. That makes the gate
        # PROFILE-AWARE: enabling GVM adds five more services with their own
        # minimums, so `--gvm` on an 8 GB host is now refused up front instead of
        # passing a flat 8 GB check and OOM-ing later.
        if allocate_memory; then
            return 0
        fi
        error "Insufficient memory: ~$(( ${BUILD_MEM_MB:-0} / 1024 ))GB available to Docker (source: ${BUILD_RES_SOURCE:-unknown}),"
        error "  which cannot cover the minimums of the services this profile starts"
        error "  (short by ~$(( _ALLOC_SHORTFALL_MB / 1024 + 1 ))GB)."
        is_gvm_enabled 2>/dev/null && error "  The --gvm profile roughly doubles the requirement; try without it."
        is_kbase_enabled 2>/dev/null && error "  The Knowledge Base profile also adds to it."
        error "Free up memory, raise the Docker VM memory, or set REDAMON_SKIP_RAM_GATE=1 to override."
        return 1
    fi
    [[ -z "$required_mb" || "$required_mb" -le 0 ]] && return 0
    # ~512MB slack: docker-info MemTotal on a physical 8GB host reads ~7.7GB
    # (kernel/reserved), which should still pass an 8GB requirement.
    local threshold=$(( required_mb - 512 ))
    [[ "$threshold" -lt 0 ]] && threshold="$required_mb"
    if [[ "${BUILD_MEM_MB:-0}" -gt 0 && "$BUILD_MEM_MB" -lt "$threshold" ]]; then
        error "Insufficient memory for RedAmon core services: ~$(( BUILD_MEM_MB / 1024 ))GB available to Docker (source: ${BUILD_RES_SOURCE}), need ~$(( required_mb / 1024 ))GB."
        error "Free up memory, raise the Docker VM memory, or set REDAMON_SKIP_RAM_GATE=1 to override."
        return 1
    fi
    return 0
}

# =============================================================================
# Disk governor: refuse to START a build that cannot finish.
#
# The memory gate above stops a build from being OOM-killed; this stops it from
# running out of DISK. That failure mode is far nastier: BuildKit dies partway
# through ("no space left on device"), the half-written layers are cleaned up,
# and a host that was one image short can end up with no usable images at all —
# nothing listening on :3000 and a bare 502 from whatever proxy sits in front.
# Checking first costs milliseconds and turns a dead install into a clear message.
#
# Sizing: the built image set is ~70GB on disk after layer dedup (the three heavy
# ones are ai-attack-surface ~16GB, kali-sandbox ~15GB, agent ~11GB), and BuildKit
# needs working room for its cache on top. 40GB is the floor for the incremental
# work of one full build, NOT the total footprint — see "Disk sizing" in README.md
# for what a real deployment needs.
# =============================================================================

# Free space (whole GB) on the filesystem holding <path>. Empty when unknown.
# `df -Pk` is the POSIX form: GNU's --output=avail does not exist on macOS.
_disk_free_gb() {
    local path="${1:-}" kb=""
    [[ -z "$path" ]] && { printf ''; return; }
    kb="$(df -Pk -- "$path" 2>/dev/null | awk 'NR==2{print $4}')"
    kb="${kb//[^0-9]/}"
    [[ -z "$kb" ]] && { printf ''; return; }
    printf '%s' $(( kb / 1048576 ))
}

# The filesystem that Docker actually writes images to, which is often NOT the
# one holding this repo (/var/lib/docker, or a snap/devicemapper path, can be a
# separate volume). On Mac/Windows the root lives inside the Docker VM and is
# invisible from here, so fall back to the repo — the VM's disk image sits on
# that filesystem anyway, making it a fair proxy.
_docker_disk_path() {
    # Already resolved by detect_build_resources()? Reuse it.
    if [[ -n "${BUILD_DISK_PATH:-}" ]]; then
        printf '%s' "$BUILD_DISK_PATH"
        return
    fi
    local root
    root="$(_docker_info_field DockerRootDir)"
    if [[ -n "$root" && -d "$root" ]]; then
        printf '%s' "$root"
    else
        printf '%s' "$SCRIPT_DIR"
    fi
}

# preflight_disk_gate <required_gb> <what> [path]
# Returns 1 (and explains how to reclaim space) when the build cannot fit.
# <path> defaults to the Docker data directory; callers that already ran
# detect_build_resources() pass $BUILD_DISK_PATH so no second `docker info` is
# issued mid-build.
# Override with REDAMON_SKIP_DISK_GATE=1 or REDAMON_MIN_DISK_GB=<gb>.
preflight_disk_gate() {
    local required_gb="${1:-$DISK_FULL_BUILD_GB}" what="${2:-build}" path="${3:-}"
    [[ "${REDAMON_SKIP_DISK_GATE:-}" == "1" ]] && return 0
    if [[ -n "${REDAMON_MIN_DISK_GB:-}" ]]; then
        required_gb="${REDAMON_MIN_DISK_GB//[^0-9]/}"
        [[ -z "$required_gb" ]] && required_gb="$DISK_FULL_BUILD_GB"
    fi
    [[ "$required_gb" -le 0 ]] && return 0

    local free
    [[ -z "$path" ]] && path="$(_docker_disk_path)"
    free="$(_disk_free_gb "$path")"
    if [[ -z "$free" ]]; then
        # Unmeasurable (unusual df output, permissions). Never block on this:
        # a false negative here would be worse than the risk it guards against.
        warn "Could not read free disk space for Docker (${path}); skipping the disk check."
        return 0
    fi

    if [[ "$free" -lt "$required_gb" ]]; then
        error "Not enough disk space for the ${what}: ${free}GB free on ${path}, need ~${required_gb}GB."
        error "RedAmon's images total ~70GB on disk and the build needs working room on top."
        error "Reclaim space, then re-run:"
        error "    ./redamon.sh prune           # unused build cache and old image versions"
        error "    docker system df             # see what is actually using space"
        error "Override with REDAMON_SKIP_DISK_GATE=1 (the build may then fail part-way)."
        return 1
    fi

    # Passing but close: the build will probably finish, yet leaves no room for
    # the next one. Say so now rather than at the next update.
    local comfortable=$(( required_gb + required_gb / 2 ))
    if [[ "$free" -lt "$comfortable" ]]; then
        warn "Disk is tight: ${free}GB free on ${path} (~${comfortable}GB recommended for the ${what})."
        warn "  Free some space soon: ./redamon.sh prune"
    fi
    return 0
}

# =============================================================================
# Proportional memory allocator
#
# ONE input -- the host's MemTotal -- and every limit is a percentage of it.
# There are no fixed sizes here: a bigger host gets bigger limits, at every size,
# without touching config. The previous scheme gave each service an independent
# percentage with a hard ceiling, which meant the always-on services took 89% of
# an 8 GB host and 4% of a 512 GB one, and four services were not sized at all.
#
#   os_reserve = MemTotal x OS_RESERVE_PCT
#   usable     = MemTotal - os_reserve
#   services   = usable x SERVICES_PCT          <- the guaranteed budget
#   scan_pool  = usable - services              <- what admission may hand out
#   service_i  = services x weight_i / SUM(weights)
#
# TIERS. `mem_limit` is a ceiling, not a reservation, so unused headroom costs
# nothing and may be over-committed -- EXCEPT where the process really allocates
# its share up front. Neo4j pre-allocates the page cache and Postgres its
# shared_buffers, so those are `r` (reserved) and are never multiplied. Every
# other service is `b` (burst) and gets BURST_FACTOR x its fair share, so one
# busy service can use the headroom the others are not touching. A third tier
# `t` (transient) is for one-shot containers that exit before the stack is in
# use and whose ceiling covers reclaimable page cache rather than an anonymous
# allocation: those sit outside the over-commit accounting entirely. A fourth
# tier `p` (pool) is a share that is not a container: KALI, the per-user Kali
# sandboxes, which the orchestrator admits from the scan pool like scans, one
# envelope each (recon_orchestrator/sandbox_contract.py). Its fair share is
# computed exactly as a service's, then moved from `services` to `scan_pool`; it
# exports no *_MEM (an operator's KALI_MEM is ignored), takes no part in the
# burst clamp or the services floors, and its floor (one sandbox envelope) is a
# floor on the scan pool after the move.
#
# FLOORS are the only absolute numbers, and they are a property of the SOFTWARE
# (a JVM cannot boot in 128 MB), not of the host. They never bind at >= 8 GB; on
# a smaller host the allocator reports infeasible rather than handing out limits
# that cannot work. The one exception is GVM_DATA, whose requirement is set by
# the size of the Greenbone feed rather than by the host, so its per-container
# floor binds at every realistic host size -- see _GVM_DATA_MIN_MB.
#
# Every knob is a percentage and env-overridable. Keep the weights in sync with
# docs/readmes/README.MEMORY_GOVERNOR.md.
# =============================================================================

# name:weight(per-mille of the services pool):floor(MB):tier(r=reserved,b=burst,t=transient,p=pool)
_MEM_SPECS_BASE="NEO4J:320:1024:r POSTGRES:80:256:r AGENT:180:768:b WEBAPP:180:512:b KALI:100:1024:p RECON_ORCHESTRATOR:60:256:b CAPTURE_PROXY:40:128:b DOCKER_BROKER:20:96:b TRAFFIC_INGEST:20:96:b"
# Optional profiles ADD weight; the sum is renormalised, so enabling one shrinks
# everybody else proportionally instead of over-committing the host.
#
# GVM is a STACK, not a service. Sizing only gvmd left the three other
# long-running containers -- ospd-openvas (the actual scanner), redis (holds the
# whole VT feed, routinely multi-GB) and its own postgres -- with no mem_limit at
# all, so on a --gvm host they sat uncapped next to a carefully budgeted
# everything-else and could eat the scan pool and the OS reserve. GVM_DATA is one
# shared cap for the eight one-shot feed loaders: six of them have no depends_on,
# so they start concurrently and their memory stacks during setup.
_MEM_SPEC_GVM="GVMD:120:768:b GVM_OSPD:110:512:b GVM_REDIS:90:256:b GVM_POSTGRES:50:256:b GVM_DATA:40:192:t"
# GVM_DATA's share is the TOTAL for the loader group; the exported
# GVM_DATA_MEM is that divided by the container count, because ONE compose
# var caps all of them and six start concurrently. Counting the group once
# while applying it eight times would understate the worst case eightfold.
# Keep in step with the number of services carrying `mem_limit: ${GVM_DATA_MEM}`
# in docker-compose.yml (the stale-lock cleanup moved into gvm-postgres itself,
# so the count went 9 -> 8).
_GVM_DATA_CONTAINERS=8
# ...but the divide must not take the slice below what the loader actually needs.
# Every other spec exports its allocated MB, so its floor is a real floor; this
# one divides first, which turned the declared 192 MB into 24 MB per container
# and SIGKILLed the feed copy on every host from 12 GB to ~32 GB (issue #176).
# The images run `cp -r` over a multi-GB tree (the VT feed is ~2 GB / ~180k
# files) and the page cache that generates is charged to the cgroup, so the copy
# dies below ~128 MB. 512 leaves margin for a slower disk and a growing feed.
# Over-committing here is safe in a way it would not be for a service: these are
# one-shot containers that exit before any scan is admitted.
_GVM_DATA_MIN_MB=512
# gvmd's limit must also hold its import of the VT feed. With an empty VT table (a
# first start, or a rebuild of gvmd's data) gvmd loads every VT from ospd-openvas
# in one pass, beside its SCAP import. Measured in December 2026 (196,449 VTs, no
# swap): 3661 MiB of cgroup memory at the peak of a first start, ~3.2 GiB for the
# VT import alone, ~0.5 GiB at rest. gvmd's proportional share is below that on
# every host under ~41 GB without swap: the kernel kills gvmd at its cap, gvmd
# starts the import over, and the VT table stays empty for good while the
# container looks healthy (#268). Like _GVM_DATA_MIN_MB this is set by the feed,
# not by the host, so it binds on most real hosts. It is a floor on gvmd's
# CEILING, applied after the burst and budgeted by the burst clamp, never a claim
# on the guaranteed services budget: the peak lasts only as long as the import.
# A first start was killed at 2710 MiB and finished at 4096 MiB with 435 MiB to
# spare (and the peak counts page cache the kernel reclaims before it kills).
# Raising it raises GVM's minimum host size (allocate_memory refuses a host whose
# other services leave no room for it): 4608 would refuse a 10 GB VM. A feed
# that outgrows it shows in `./redamon.sh status`, which names the pin that fixes it.
_GVMD_MIN_MB=4096
_MEM_SPEC_KB="KB_REFRESH:150:512:b"
# The plugin runner (supervisor + one worker per plugin version). Its floor fits the
# supervisor and one worker at rest; workers are also capped one by one with RLIMIT_AS
# (PLUGIN_WORKER_MEM_MB).
_MEM_SPEC_PLUGINS="PLUGIN_RUNNER:60:256:b"

# Results, published as parallel indexed arrays (NOT associative: redamon.sh
# supports macOS, whose system bash is 3.2). Read by persist_memory_env and
# cmd_status.
_ALLOC_NAMES=()
_ALLOC_MB=()
_ALLOC_FLOORS=()
_ALLOC_TIERS=()
_ALLOC_WEIGHTS=()
_ALLOC_OWNED=()
_ALLOC_OS_MB=0
_ALLOC_SERVICES_MB=0
_ALLOC_SCAN_MB=0
_ALLOC_TOTAL_MB=0
_ALLOC_FEASIBLE=1
_ALLOC_SHORTFALL_MB=0
_ALLOC_BURST_PCT=0

# Markers around the block in .env that the allocator owns and regenerates.
# Anything OUTSIDE it is the operator's and is never touched.
_MEM_BLOCK_BEGIN="# >>> redamon memory governor (auto) >>>"
_MEM_BLOCK_END="# <<< redamon memory governor <<<"

# True when VAR is assigned in .env OUTSIDE the managed block, i.e. an operator
# pin rather than something we wrote ourselves last run.
_env_pin_outside_block() {
    local var="$1" env_file="$SCRIPT_DIR/.env"
    [[ -r "$env_file" ]] || return 1
    # A BARE `VAR=` is a placeholder, not a pin. .env.example lists every knob
    # that way, so treating it as a pin would make the allocator skip the export
    # and leave compose interpolating an EMPTY mem_limit -- which fails to start
    # the whole stack on any .env copied from the example.
    awk -v b="$_MEM_BLOCK_BEGIN" -v e="$_MEM_BLOCK_END" -v v="$var" '
        $0 == b { inblk = 1; next }
        $0 == e { inblk = 0; next }
        !inblk && $0 ~ ("^[[:space:]]*" v "=[[:space:]]*[^[:space:]]") { found = 1 }
        END { exit(found ? 0 : 1) }
    ' "$env_file"
}

# "1.75" -> 175. Percent-integer so the rest stays integer bash math. Anything
# below 1.0 (which would SHRINK a ceiling below its fair share) clamps to 100.
_factor_to_pct() {
    local v="${1:-}"
    [[ "$v" =~ ^[0-9]+([.][0-9]+)?$ ]] || { printf '175'; return; }
    awk -v n="$v" 'BEGIN{ p = int(n*100 + 0.5); if (p < 100) p = 100; printf "%d", p }'
}

# Read a tuning knob from the shell environment, falling back to .env.
#
# redamon.sh deliberately does NOT source .env (it must not inherit every app
# var into its own shell), so a knob documented in .env.example would otherwise
# be SILENTLY INERT -- the operator sets SERVICES_PCT=70, nothing changes, and
# nothing says why. This is the same class of bug as the memory pins that used to
# be overwritten on every `up`. Values inside the governor's own managed block
# are skipped: those are outputs, not knobs.
_env_knob() {
    local var="$1" v="${!1:-}"
    [[ -n "$v" ]] && { printf '%s' "$v"; return; }
    local env_file="$SCRIPT_DIR/.env"
    [[ -r "$env_file" ]] || return 0
    awk -v b="$_MEM_BLOCK_BEGIN" -v e="$_MEM_BLOCK_END" -v v="$var" '
        $0 == b { inblk = 1; next }
        $0 == e { inblk = 0; next }
        !inblk && index($0, v "=") == 1 { val = substr($0, length(v) + 2) }
        END { gsub(/^[[:space:]]+|[[:space:]]+$/, "", val); print val }
    ' "$env_file"
}

# The .env.example keys only this script reads, through _env_knob on the host.
# Compose forwards every other key; tests/test_env_example_keys.py fails on a key
# that is in neither, because that is a documented knob that does nothing.
HOST_ONLY_ENV_KEYS=(
    OS_RESERVE_PCT SERVICES_PCT BURST_FACTOR BURST_SWAP_MIN_PCT BLAST_PCT
    REDAMON_WEIGHT_WEBAPP REDAMON_WEIGHT_NEO4J REDAMON_WEIGHT_AGENT
    REDAMON_SKIP_RAM_GATE REDAMON_ENABLE_ZRAM
    REDAMON_CORE_UPDATER
)

# An integer percentage knob, with a default and a sane range.
_pct_env() {
    local var="$1" def="$2" lo="$3" hi="$4" v
    v="$(_env_knob "$var")"
    [[ "$v" =~ ^[0-9]+$ ]] || { printf '%s' "$def"; return; }
    [[ "$v" -lt "$lo" || "$v" -gt "$hi" ]] && { printf '%s' "$def"; return; }
    printf '%s' "$v"
}

# Total swap in MB (Linux/WSL; 0 elsewhere, which is the safe answer).
_swap_total_mb() {
    local kb=""
    [[ -r /proc/meminfo ]] && kb="$(awk '/^SwapTotal:/ { print $2; exit }' /proc/meminfo 2>/dev/null)"
    [[ "$kb" =~ ^[0-9]+$ ]] || { printf '0'; return; }
    printf '%d' $(( kb / 1024 ))
}

# Burst multiplier. Swap (or zram) lets a simultaneous peak degrade by paging
# instead of OOM-killing, so ceilings can be over-committed further when it
# exists -- but only if there is ENOUGH of it. Measured across 8G..128G hosts,
# burst 2.5 over-commits by a steady ~21% of RAM, so the cushion is required to
# cover that (25% for margin) instead of merely being present. A 64 MB zram
# device must not unlock a multi-GB over-commit.
_burst_pct() {
    local bf; bf="$(_env_knob BURST_FACTOR)"
    if [[ -n "$bf" ]]; then _factor_to_pct "$bf"; return; fi
    local total="${BUILD_MEM_MB:-0}" swap min_pct
    swap="$(_swap_total_mb)"
    min_pct="$(_pct_env BURST_SWAP_MIN_PCT 25 1 100)"
    if [[ "$total" -gt 0 && "$swap" -ge $(( total * min_pct / 100 )) ]]; then
        printf '250'
    else
        printf '175'
    fi
}

# The specs for the profiles that are actually enabled.
_mem_specs() {
    local specs="$_MEM_SPECS_BASE $_MEM_SPEC_PLUGINS"
    is_gvm_enabled 2>/dev/null && specs="$specs $_MEM_SPEC_GVM"
    is_kbase_enabled 2>/dev/null && specs="$specs $_MEM_SPEC_KB"
    printf '%s' "$specs"
}

# True when VAR is pinned by the operator: in the shell environment, or in .env
# OUTSIDE the governor's managed block. Compose gives the shell priority over
# .env, so exporting a computed value over an operator's pin would silently
# override it -- the bug that made hand-tuned limits revert on every `up`.
_mem_pinned() {
    local var="$1"
    # ...but NOT a value this process exported itself on an earlier pass.
    # export_resource_caps runs more than once in a single run (e.g. cmd_update
    # recreates the core services after rebuilding), and without this the second
    # pass would mistake its own exports for operator pins, own nothing, and
    # write an EMPTY managed block.
    _mem_self_exported "$var" && return 1
    [[ -n "${!var:-}" ]] && return 0
    _env_pin_outside_block "$var"
}

# Vars this process has exported itself, as " A B C " for substring matching
# (bash 3.2: no associative arrays).
_MEM_SELF_EXPORTED=" "
_mem_self_exported() {
    case "$_MEM_SELF_EXPORTED" in *" $1 "*) return 0 ;; esac
    return 1
}

# cmd_update re-execs the script it just pulled, and that process inherits every
# variable the old script's dispatch exported (KALI_MEM too, from releases that
# sized a shared Kali container). _MEM_SELF_EXPORTED starts empty here, so each
# would read as an operator pin: this run would keep the old split, call KALI_MEM
# ignored, and write an empty managed block. The old dispatch wrote the same values
# into the block just before the exec, so a value equal to the block's is the
# parent's and is dropped. A pin is never in the block (the block omits what is
# pinned), so a shell value the block does not hold, and any pin in .env, stay.
_mem_forget_parent_exports() {
    [[ -n "${REDAMON_UPDATE_FROM:-}" ]] || return 0
    local env_file="$SCRIPT_DIR/.env" key val
    [[ -r "$env_file" ]] || return 0
    while IFS='=' read -r key val; do
        [[ "$key" =~ ^[A-Z_][A-Z0-9_]*$ ]] || continue
        if [[ -n "${!key:-}" && "${!key}" == "$val" ]]; then
            unset "$key"
        fi
    done < <(awk -v b="$_MEM_BLOCK_BEGIN" -v e="$_MEM_BLOCK_END" '
        $0 == b { inblk = 1; next }
        $0 == e { inblk = 0; next }
        inblk && /^[A-Za-z_][A-Za-z0-9_]*=/ { print }
    ' "$env_file")
    return 0
}

# Compute the allocation. Exports every *_MEM / NEO4J_* var that is not pinned.
# Returns 1 when the host cannot even satisfy the software floors, having still
# exported the floor values so callers that ignore the status get a sane stack.
allocate_memory() {
    detect_build_resources
    # Reset EVERY result, including _ALLOC_OWNED/_ALLOC_TOTAL_MB, before the
    # bail-out below: leaving them set would let persist_memory_env write a block
    # from a previous call's state on a host whose RAM we can no longer read.
    _ALLOC_NAMES=(); _ALLOC_MB=(); _ALLOC_OWNED=()
    _ALLOC_FEASIBLE=1; _ALLOC_SHORTFALL_MB=0; _ALLOC_TOTAL_MB=0
    [[ "${BUILD_MEM_MB:-0}" -le 0 ]] && return 0      # RAM undetectable: fail open

    local total="$BUILD_MEM_MB"
    local os_pct svc_pct burst_pct blast_pct
    os_pct="$(_pct_env OS_RESERVE_PCT 8 1 50)"
    svc_pct="$(_pct_env SERVICES_PCT 65 10 95)"
    burst_pct="$(_burst_pct)"

    local os_mb usable_mb services_mb scan_mb blast_mb
    os_mb=$(( total * os_pct / 100 ))
    usable_mb=$(( total - os_mb ))
    services_mb=$(( usable_mb * svc_pct / 100 ))
    scan_mb=$(( usable_mb - services_mb ))
    # Nothing may take more than this share of the host, so one runaway service
    # cannot starve the databases. Proportional, mirroring PER_CONTAINER_MAX in
    # recon_orchestrator/resource_governor.py.
    blast_pct="$(_pct_env BLAST_PCT 55 20 90)"
    blast_mb=$(( total * blast_pct / 100 ))

    # Parse the specs ONCE into parallel arrays; the passes below then need no
    # re-parsing (and no subshells) per service.
    local spec name weight floor tier w_override wsum=0 floorsum=0
    local pool_names="" pool_weight=0 pool_floor=0
    _ALLOC_FLOORS=(); _ALLOC_TIERS=(); _ALLOC_WEIGHTS=()
    for spec in $(_mem_specs); do
        IFS=':' read -r name weight floor tier <<< "$spec"
        # A per-service weight override keeps the model proportional: it changes
        # the SHARE, never a size.
        w_override="$(_env_knob "REDAMON_WEIGHT_${name}")"
        [[ "$w_override" =~ ^[0-9]+$ ]] && weight="$w_override"
        [[ "$weight" =~ ^[0-9]+$ ]] || weight=0
        wsum=$(( wsum + weight ))
        if [[ "$tier" == "p" ]]; then
            pool_names="$pool_names $name"
            pool_weight=$(( pool_weight + weight ))
            pool_floor=$(( pool_floor + floor ))
            continue
        fi
        floorsum=$(( floorsum + floor ))
        _ALLOC_NAMES+=("$name")
        _ALLOC_WEIGHTS+=("$weight")
        _ALLOC_FLOORS+=("$floor")
        _ALLOC_TIERS+=("$tier")
    done
    [[ "$wsum" -le 0 ]] && wsum=1

    # Pool-tier shares are taken from the FULL services figure, so every other
    # service keeps the share it had, and move to the scan pool.
    local services_full_mb="$services_mb" pool_mb pool_short=0
    pool_mb=$(( services_full_mb * pool_weight / wsum ))
    services_mb=$(( services_mb - pool_mb ))
    scan_mb=$(( scan_mb + pool_mb ))
    [[ "$scan_mb" -lt "$pool_floor" ]] && pool_short=$(( pool_floor - scan_mb ))
    _mem_note_ignored_pool_pins "$pool_names"

    local i n=${#_ALLOC_NAMES[@]}

    # Infeasible: the software's own minimums exceed the services budget. Pin
    # everyone at their floor, skip the burst multiplier (a host that cannot even
    # meet the minimums must not be handed over-committed ceilings), and report
    # it -- preflight_ram_gate turns this into the refusal.
    if [[ "$floorsum" -gt "$services_mb" ]]; then
        _ALLOC_FEASIBLE=0
        _ALLOC_SHORTFALL_MB=$(( floorsum - services_mb + pool_short ))
        for (( i = 0; i < n; i++ )); do _ALLOC_MB[$i]="${_ALLOC_FLOORS[$i]}"; done
        _ALLOC_OS_MB="$os_mb"; _ALLOC_SERVICES_MB="$services_mb"
        _ALLOC_SCAN_MB="$scan_mb"; _ALLOC_TOTAL_MB="$total"
        _mem_export_all
        return 1
    fi

    # --- fair shares, then raise anyone under its floor and reclaim the deficit
    # --- proportionally from those still above theirs. Iterate to a fixpoint.
    for (( i = 0; i < n; i++ )); do
        _ALLOC_MB[$i]=$(( services_full_mb * ${_ALLOC_WEIGHTS[$i]} / wsum ))
    done

    local pass deficit above cur
    for pass in 1 2 3 4 5; do
        deficit=0; above=0
        for (( i = 0; i < n; i++ )); do
            floor="${_ALLOC_FLOORS[$i]}"; cur="${_ALLOC_MB[$i]}"
            if [[ "$cur" -lt "$floor" ]]; then
                deficit=$(( deficit + floor - cur ))
            else
                above=$(( above + cur - floor ))
            fi
        done
        [[ "$deficit" -eq 0 ]] && break
        [[ "$above" -le 0 ]] && break
        for (( i = 0; i < n; i++ )); do
            floor="${_ALLOC_FLOORS[$i]}"; cur="${_ALLOC_MB[$i]}"
            if [[ "$cur" -lt "$floor" ]]; then
                _ALLOC_MB[$i]="$floor"
            else
                _ALLOC_MB[$i]=$(( cur - (cur - floor) * deficit / above ))
            fi
        done
    done

    # --- clamp the burst so the worst case cannot exceed what physically exists.
    #
    # BURST_FACTOR is what the operator ASKS for; it is not automatically safe.
    # A ceiling is only over-committable to the extent there is RAM+swap to
    # absorb a simultaneous peak, and how much headroom that leaves depends on
    # the host AND on which profiles are enabled -- enabling GVM adds five more
    # burst-tier services, and a fixed 2.5 then promised ~10 GB more than a
    # 31.7 GB host could back. Derive the ceiling instead of assuming one:
    #
    #   cushion   = MemTotal + swap - os_reserve - reserved_total
    #   max_burst = cushion / burst_fair_total
    #
    # so `os + reserved + SUM(burst ceilings) <= MemTotal + swap` holds by
    # construction at every host size and every profile combination.
    local reserved_total=0 burst_fair=0 gvmd_fair=0
    for (( i = 0; i < n; i++ )); do
        case "${_ALLOC_TIERS[$i]}" in
            # TRANSIENT: one-shot containers that exit before the stack is in
            # use, and whose ceiling is headroom for RECLAIMABLE page cache (a
            # `cp` of a big tree), not an anonymous allocation. Counting that as
            # a concurrent claim on RAM is what drove the GVM loaders down to
            # 24 MB and OOM-killed the feed copy (#176). Excluded from both sides
            # of the cushion equation.
            t) ;;
            b) burst_fair=$(( burst_fair + _ALLOC_MB[i] ))
               [[ "${_ALLOC_NAMES[$i]}" == "GVMD" ]] && gvmd_fair="${_ALLOC_MB[$i]}" ;;
            *) reserved_total=$(( reserved_total + _ALLOC_MB[i] )) ;;
        esac
    done
    local cushion max_burst others gvmd_short=0
    local swap_mb; swap_mb="$(_swap_total_mb)"
    [[ "$swap_mb" =~ ^[0-9]+$ ]] || swap_mb=0   # never let an empty read poison the sum
    cushion=$(( total + swap_mb - os_mb - reserved_total ))
    if [[ "$burst_fair" -gt 0 && "$cushion" -gt 0 ]]; then
        max_burst=$(( cushion * 100 / burst_fair ))
        # gvmd's ceiling is raised to _GVMD_MIN_MB after the burst. Where that raise
        # binds, budget gvmd at the raised value: the other burst services share
        # what is left, so the worst case still fits.
        if [[ "$gvmd_fair" -gt 0 && $(( gvmd_fair * max_burst / 100 )) -lt "$_GVMD_MIN_MB" ]]; then
            others=$(( burst_fair - gvmd_fair ))
            if [[ "$others" -gt 0 && "$cushion" -gt "$_GVMD_MIN_MB" ]]; then
                max_burst=$(( (cushion - _GVMD_MIN_MB) * 100 / others ))
            else
                max_burst=100
            fi
            # Below 100% even the bare shares do not fit beside the import.
            gvmd_short=$(( others + _GVMD_MIN_MB - cushion ))
        fi
        [[ "$max_burst" -lt 100 ]] && max_burst=100
        [[ "$burst_pct" -gt "$max_burst" ]] && burst_pct="$max_burst"
    fi
    _ALLOC_BURST_PCT="$burst_pct"

    # --- burst multiplier on ceiling-type services only, then the blast bound
    for (( i = 0; i < n; i++ )); do
        cur="${_ALLOC_MB[$i]}"; floor="${_ALLOC_FLOORS[$i]}"
        [[ "${_ALLOC_TIERS[$i]}" == "b" ]] && cur=$(( cur * burst_pct / 100 ))
        [[ "$cur" -gt "$blast_mb" ]] && cur="$blast_mb"
        [[ "$cur" -lt "$floor" ]] && cur="$floor"
        # Never below what the VT feed import needs; the clamp above budgeted it.
        # Not on the infeasible path, which hands out floors only.
        [[ "${_ALLOC_NAMES[$i]}" == "GVMD" && "$cur" -lt "$_GVMD_MIN_MB" ]] && cur="$_GVMD_MIN_MB"
        _ALLOC_MB[$i]="$cur"
    done

    _ALLOC_OS_MB="$os_mb"
    _ALLOC_SERVICES_MB="$services_mb"
    _ALLOC_SCAN_MB="$scan_mb"
    _ALLOC_TOTAL_MB="$total"

    # The services fit but the scan pool cannot hold one Kali sandbox: the same
    # refusal as a services shortfall, by the same path (preflight_ram_gate).
    if [[ "$pool_short" -gt 0 ]]; then
        _ALLOC_FEASIBLE=0
        _ALLOC_SHORTFALL_MB="$pool_short"
    fi
    # Nor a host where the other services, at their bare shares, leave no room for
    # gvmd's VT import: GVM would start there and never import its feed.
    if [[ "$gvmd_short" -gt 0 ]]; then
        _ALLOC_FEASIBLE=0
        _ALLOC_SHORTFALL_MB=$(( _ALLOC_SHORTFALL_MB + gvmd_short ))
    fi

    _mem_export_all
    [[ "$_ALLOC_FEASIBLE" -eq 1 ]]
}

# Pool-tier specs export no <NAME>_MEM, so an operator's pin of one (in the shell,
# or in .env outside the managed block) changes nothing; say so once per run
# rather than leave a dead knob looking live.
_MEM_POOL_PIN_NOTED=""
_mem_note_ignored_pool_pins() {
    local name var
    for name in $1; do
        var="${name}_MEM"
        case " $_MEM_POOL_PIN_NOTED " in *" $var "*) continue ;; esac
        if [[ -n "${!var:-}" ]] || _env_pin_outside_block "$var"; then
            info "${var} is set but ignored: each person's Kali sandbox is admitted from the scan pool with its own fixed limits."
            _MEM_POOL_PIN_NOTED="${_MEM_POOL_PIN_NOTED} ${var}"
        fi
    done
    return 0
}

# Export the computed values, skipping anything the operator pinned. Neo4j is
# special: its container limit must exceed heap + page cache or the JVM is
# OOM-killed at boot, so the three are derived together from its one share.
_mem_export_all() {
    local i n=${#_ALLOC_NAMES[@]} name mb var
    _ALLOC_OWNED=()
    for (( i = 0; i < n; i++ )); do
        name="${_ALLOC_NAMES[$i]}"; mb="${_ALLOC_MB[$i]}"
        if [[ "$name" == "NEO4J" ]]; then
            local heap pc eff_heap eff_pc
            heap=$(( mb * 50 / 100 ))
            pc=$(( mb * 35 / 100 ))
            # The remaining 15% is JVM overhead (metaspace, threads, direct
            # buffers) -- proportional, replacing a flat +1024m that made the
            # container limit drift relative to the heap on large hosts.
            _mem_own NEO4J_HEAP      "${heap}m"
            _mem_own NEO4J_PAGECACHE "${pc}m"
            # Derive the container limit from the EFFECTIVE heap/pagecache so an
            # operator's pin can never produce a cap below the JVM heap.
            eff_heap="$(_size_to_mb "${NEO4J_HEAP:-${heap}m}")"; [[ -z "$eff_heap" ]] && eff_heap="$heap"
            eff_pc="$(_size_to_mb "${NEO4J_PAGECACHE:-${pc}m}")"; [[ -z "$eff_pc" ]] && eff_pc="$pc"
            [[ $(( eff_heap + eff_pc )) -ge "$mb" ]] && mb=$(( (eff_heap + eff_pc) * 100 / 85 ))
            _mem_own NEO4J_MEM "${mb}m"
            _ALLOC_MB[$i]="$mb"
            continue
        fi
        if [[ "$name" == "GVM_DATA" ]]; then
            # One var caps N containers: export the PER-CONTAINER slice, never
            # below the floor the copy needs (see _GVM_DATA_MIN_MB).
            local per=$(( mb / _GVM_DATA_CONTAINERS ))
            [[ "$per" -lt "$_GVM_DATA_MIN_MB" ]] && per="$_GVM_DATA_MIN_MB"
            _mem_own GVM_DATA_MEM "${per}m"
            _ALLOC_MB[$i]=$(( per * _GVM_DATA_CONTAINERS ))
            continue
        fi
        _mem_own "${name}_MEM" "${mb}m"
    done
    # Feed the scan governor from the SAME computation, so admission stops
    # guessing. service_baseline is the guaranteed services budget (NOT the sum
    # of burst ceilings: modelling ceilings as usage would refuse scans while RAM
    # sat free), which makes the orchestrator's
    #   scan_pool = total - os_headroom - service_baseline
    # identical to ours by construction.
    _mem_own OS_HEADROOM_MEM      "${_ALLOC_OS_MB}m"
    _mem_own SERVICE_BASELINE_MEM "${_ALLOC_SERVICES_MB}m"
}

# Export VAR unless the operator pinned it, recording the ones we own so
# persist_memory_env writes exactly those into the managed block. Without this
# record a pinned var would be written back as an EMPTY assignment, which makes
# compose interpolate `mem_limit:` to nothing and refuse to start.
_mem_own() {
    local var="$1" val="$2"
    _mem_pinned "$var" && return 0
    export "$var=$val"
    _ALLOC_OWNED+=("$var")
    _mem_self_exported "$var" || _MEM_SELF_EXPORTED="${_MEM_SELF_EXPORTED}${var} "
}

# Export a CPU cap of min(compose default, detected cores) for VAR, unless the
# operator pinned it. Skips when the core count is unknown, leaving the compose
# default in place. Callers run detect_build_resources first.
_export_cpu_cap() {
    local var="$1" default="$2" n="${BUILD_NCPU:-0}"
    [[ -n "${!var:-}" ]] && return 0                 # shell/env override wins
    # A pin in .env must win too: compose gives the shell environment priority
    # over .env, so exporting here would silently override the operator's value.
    [[ -r "$SCRIPT_DIR/.env" ]] && grep -q "^[[:space:]]*${var}=" "$SCRIPT_DIR/.env" && return 0
    [[ "$n" -lt 1 ]] && return 0
    [[ "$default" -gt "$n" ]] && default="$n"
    export "$var=$default"
}

# The always-on services (postgres, neo4j, recon-orchestrator, agent, webapp,
# docker-broker) have no CPU limit unless the operator sets <SVC>_CPUS: compose
# defaults them to 0. The kernel already shares the cores fairly between busy
# containers, so a limit only keeps a service off idle cores during a page load
# or a graph query.
#
# The plugin runner keeps a default cap because it runs third-party plugin code;
# the plugin docs name its `cpus:` as the hard bound on a plugin's CPU. The
# Docker daemon REJECTS a cpus value above the host's core count ("range of
# CPUs is from 0.01 to 4.00", #163), so that default is clamped to the detected
# cores. Keep it in sync with docker-compose.yml and deploy.sh's cap_cpus.
export_cpu_caps() {
    [[ "${BUILD_RES_DETECTED:-0}" == 1 ]] || detect_build_resources
    _export_cpu_cap PLUGIN_RUNNER_CPUS 2
}

# The Docker host's LAN IP, exported so the agent can SUGGEST it as the reverse-
# shell LHOST (issue #180). The tools run inside each person's Kali sandbox on a
# private bridge that a real target cannot reach; the reachable address is the
# host's own LAN IP, with the sandbox's KALI_SANDBOX_PORT_POOL port forwarded to it.
# A container cannot discover this itself, so it is detected here on the host and
# passed in via env.
#
# IPv4 only: the webapp validates agentLhost against an IPv4 regex, so a v6/zoned
# value would produce a suggestion the form then refuses to save. Best-effort:
# on any failure it stays empty and the agent falls back to asking the operator.
detect_host_lan_ip() {
    local ip=""
    # `ip route get` reveals the src address of the default route -- the interface
    # that reaches off-box. `-4` forces IPv4. On a VPN/multi-homed host this may be
    # the wrong NIC; the operator overrides with a HOST_LAN_IP pin (see export).
    if command -v ip >/dev/null 2>&1; then
        ip="$(ip -4 route get 1.1.1.1 2>/dev/null | grep -oE 'src [0-9.]+' | awk '{print $2}' | head -n1)"
    fi
    # Fallback: first IPv4 that `hostname -I` lists (skips v6 tokens).
    if [[ -z "$ip" ]] && command -v hostname >/dev/null 2>&1; then
        ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n1)"
    fi
    # Reject anything that is not a bare IPv4 dotted quad.
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || ip=""
    printf '%s' "$ip"
}

# Export HOST_LAN_IP for the agent container. Mirrors _export_cpu_cap's pin
# precedence (shell env, then .env) with ONE deviation: a .env pin must carry a
# NON-EMPTY value. `.env.example` ships a bare `HOST_LAN_IP=` placeholder, and a
# plain `grep var=` (as _export_cpu_cap uses) would read that empty line as a pin
# and suppress detection for anyone who seeds .env from the example. Never
# persisted into the managed .env block: a saved IP becomes a stale pin the moment
# the operator switches networks, so it is recomputed every run.
export_host_lan_ip() {
    [[ -n "${HOST_LAN_IP:-}" ]] && return 0        # shell/env override wins
    [[ -r "$SCRIPT_DIR/.env" ]] && grep -qE "^[[:space:]]*HOST_LAN_IP=[^[:space:]]" "$SCRIPT_DIR/.env" && return 0
    local detected
    detected="$(detect_host_lan_ip)"
    if [[ -z "$detected" ]]; then
        warn "could not detect the host LAN IP -- the agent will ask for LHOST instead of suggesting it (set HOST_LAN_IP=<ip> to override)"
        return 0
    fi
    export HOST_LAN_IP="$detected"
}

# Every var the allocator owns. Used by the migration and the managed block.
_mem_managed_vars() {
    local spec name
    for spec in $(_mem_specs); do
        name="${spec%%:*}"
        # A pool-tier share has no container, hence no var (see allocate_memory).
        [[ "${spec##*:}" == "p" ]] && continue
        if [[ "$name" == "NEO4J" ]]; then
            printf 'NEO4J_MEM\nNEO4J_HEAP\nNEO4J_PAGECACHE\n'
        else
            printf '%s_MEM\n' "$name"
        fi
    done
    printf 'OS_HEADROOM_MEM\nSERVICE_BASELINE_MEM\n'
}

# One-time migration, run only when .env has no managed block yet (i.e. the first
# `up` after this feature landed). Hand-pinned sizes from before the allocator
# existed -- typically an operator firefighting an OOM with WEBAPP_MEM=4g -- are
# reported and folded into the block, so the host actually adopts the
# proportional values. Once the block exists, anything outside it is a DELIBERATE
# pin and is left alone forever.
_mem_migrate_legacy_pins() {
    local env_file="$SCRIPT_DIR/.env"
    [[ -r "$env_file" ]] || return 0
    grep -qF "$_MEM_BLOCK_BEGIN" "$env_file" 2>/dev/null && return 0   # not the first run

    local var found=0 old
    while read -r var; do
        [[ -z "$var" ]] && continue
        # Only a real value counts; a bare `VAR=` placeholder (as .env.example
        # ships them) is nothing to migrate and must be left in place.
        old="$(grep -E "^[[:space:]]*${var}=[[:space:]]*[^[:space:]]" "$env_file" 2>/dev/null | tail -1)" || true
        [[ -z "$old" ]] && continue
        if [[ "$found" -eq 0 ]]; then
            info "memory governor: folding hand-pinned limits into the managed block"
            info "  (to keep one, re-add it BELOW the block after this run)"
            found=1
        fi
        info "  ${old#*=} -> computed   (${var})"
        _env_strip_var "$env_file" "$var"
    done <<< "$(_mem_managed_vars)"
    return 0
}

# Remove every assignment of VAR from a .env file, in place, preserving mode.
_env_strip_var() {
    local env_file="$1" var="$2" tmp
    tmp="$(mktemp "${env_file}.XXXXXX")" || return 0
    grep -vE "^[[:space:]]*${var}=" "$env_file" > "$tmp" 2>/dev/null || true
    chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$env_file"
}

# Write KEY=VALUE where KEY's last assignment in .env stands, so the comment above it
# stays with it; earlier assignments are dead under compose's last-wins rule and are
# dropped. With no assignment, the line is appended.
_env_set_in_place() {
    local env_file="$1" key="$2" value="$3" last tmp
    last="$(grep -nE "^[[:space:]]*(export[[:space:]]+)?${key}=" "$env_file" 2>/dev/null | tail -1 | cut -d: -f1 || true)"
    if [[ -z "$last" ]]; then
        echo "${key}=${value}" >> "$env_file"
        return 0
    fi
    tmp="$(mktemp "${env_file}.XXXXXX")" || return 0
    awk -v k="$key" -v v="$value" -v last="$last" '
        NR == last { print k "=" v; next }
        { line = $0; sub(/^[ \t]+/, "", line); sub(/^export[ \t]+/, "", line) }
        index(line, k "=") != 1' "$env_file" > "$tmp"
    chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$env_file"
}

# Write the computed allocation into a managed block in .env.
#
# WHY THIS EXISTS: the values used to be `export`ed into a shell that then
# exited, so they lived exactly as long as one redamon.sh process. Any later
# bare `docker compose up -d` -- which is what most people run locally, and what
# had been run on the server this feature came from -- silently fell back to the
# compose defaults, a fixed ~12.6 GB budget with no relation to the machine.
# Persisting makes the allocation hold no matter how the stack is started, and
# makes it visible to the operator.
#
# The block is REGENERATED every run (so resizing the host re-tunes automatically)
# and everything outside it is left untouched.
persist_memory_env() {
    local env_file="$SCRIPT_DIR/.env"
    [[ "${_ALLOC_TOTAL_MB:-0}" -gt 0 ]] || return 0     # nothing computed; leave .env alone
    touch "$env_file" 2>/dev/null || return 0

    local tmp
    tmp="$(mktemp "${env_file}.XXXXXX")" || return 0
    # Everything outside the block, verbatim (secrets, operator pins, comments).
    awk -v b="$_MEM_BLOCK_BEGIN" -v e="$_MEM_BLOCK_END" '
        $0 == b { inblk = 1; next }
        $0 == e { inblk = 0; next }
        !inblk { print }
    ' "$env_file" > "$tmp"
    # Trim trailing blank lines, or the leading newline we print below would make
    # the file grow by one line on every run.
    awk '{ l[NR] = $0 }
         END { last = NR; while (last > 0 && l[last] ~ /^[[:space:]]*$/) last--;
               for (i = 1; i <= last; i++) print l[i] }' \
        "$tmp" > "${tmp}.2" && mv -f "${tmp}.2" "$tmp"

    {
        printf '\n%s\n' "$_MEM_BLOCK_BEGIN"
        printf '# Generated by redamon.sh from MemTotal=%sMB. Do not edit: this block is\n' "$_ALLOC_TOTAL_MB"
        printf '# rewritten on every `up`, so it re-tunes itself when the host is resized.\n'
        printf '# To pin a value, set it ANYWHERE OUTSIDE this block: the block then omits it\n'
        printf '# entirely, so there is never a competing assignment and order does not matter.\n'
        printf '# os_reserve=%sMB  services=%sMB  scan_pool=%sMB\n' \
            "$_ALLOC_OS_MB" "$_ALLOC_SERVICES_MB" "$_ALLOC_SCAN_MB"
        # ONLY the vars we own. A pinned one is deliberately absent, so compose
        # keeps reading the operator's value from outside the block.
        local var
        for var in "${_ALLOC_OWNED[@]:-}"; do
            # `${!var:-}` (never a bare `${!var}`): the caller runs under `set -u`,
            # so a var that vanished between the export and now must not abort the
            # whole command mid-write.
            [[ -z "$var" || -z "${!var:-}" ]] && continue
            printf '%s=%s\n' "$var" "${!var}"
        done
        printf '%s\n' "$_MEM_BLOCK_END"
    } >> "$tmp"

    chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$env_file"
}

# Public entry point: CPU caps + the proportional memory allocation, exported so
# docker-compose.yml `${VAR:-default}` picks them up, and persisted to .env so a
# bare `docker compose up` gets the same numbers. Kept as the name every cmd_*
# already calls. Never fails the caller -- an undersized host is reported by
# preflight_ram_gate, which reads allocate_memory's status directly.
export_resource_caps() {
    detect_build_resources
    # CPU caps first: unlike the memory caps they do not depend on RAM
    # detection, so they must be applied before the undetectable-RAM bail-out.
    export_cpu_caps
    export_host_lan_ip
    _mem_migrate_legacy_pins
    allocate_memory || true
    persist_memory_env
    return 0
}

# Optional one-time compressed-RAM (zram) swap cushion so brief memory overshoots
# degrade gracefully (swap to compressed RAM) instead of OOM-killing. Linux-native
# host only; a NO-OP on macOS/Windows (Docker Desktop's VM manages its own swap)
# and when REDAMON_ENABLE_ZRAM != 1. Best-effort: never fatal, never interactive.
setup_zram() {
    [[ "$(_env_knob REDAMON_ENABLE_ZRAM)" == "1" ]] || return 0

    # Docker Desktop / WSL2 / mac: cannot add zram to the host VM from here.
    case "$(uname -s 2>/dev/null || echo unknown)" in
        Linux) ;;
        *) info "zram: skipped (not a native Linux host)"; return 0 ;;
    esac
    if grep -qi microsoft /proc/version 2>/dev/null; then
        info "zram: skipped (WSL2 manages its own memory)"; return 0
    fi
    # Already have zram swap active? Leave it.
    if swapon --show=NAME --noheadings 2>/dev/null | grep -q zram; then
        info "zram: already active"; return 0
    fi
    if ! command -v zramctl >/dev/null 2>&1; then
        warn "zram: zramctl not found; skipping (install util-linux/zram-tools to enable)"; return 0
    fi

    detect_build_resources
    local size="${REDAMON_ZRAM_SIZE:-}"
    if [[ -z "$size" ]]; then
        if [[ "${BUILD_MEM_MB:-0}" -le 0 ]]; then
            warn "zram: cannot size (RAM undetectable); set REDAMON_ZRAM_SIZE to enable"; return 0
        fi
        # Default: half of detected RAM, clamped to [512M, 8G].
        local half=$(( BUILD_MEM_MB / 2 ))
        [[ "$half" -gt 8192 ]] && half=8192
        [[ "$half" -lt 512 ]] && half=512
        size="${half}M"
    fi

    # Requires root; use sudo non-interactively so we never hang on a password.
    local SUDO=""
    if [[ "$(id -u)" != "0" ]]; then
        if sudo -n true 2>/dev/null; then SUDO="sudo -n"; else
            warn "zram: needs root and passwordless sudo is unavailable; skipping"; return 0
        fi
    fi

    local dev
    if dev="$($SUDO zramctl --find --size "$size" --algorithm zstd 2>/dev/null)" && [[ -n "$dev" ]]; then
        if $SUDO mkswap "$dev" >/dev/null 2>&1 && $SUDO swapon --priority 100 "$dev" 2>/dev/null; then
            success "zram: enabled ${size} compressed swap on ${dev}"
        else
            warn "zram: failed to enable swap on ${dev}; cleaning up"
            $SUDO zramctl --reset "$dev" 2>/dev/null || true
        fi
    else
        warn "zram: could not allocate a zram device; skipping"
    fi
    return 0
}

# Reclaim the BuildKit cache a rebuild just orphaned. Docker never collects this
# on its own: a rebuild writes NEW layers and leaves the previous version's
# behind unreferenced, so the cache grows by a few GB on every update and ends up
# the single biggest reclaimable item on a long-lived install (measured: ~23GB of
# orphaned cache on a box that had never pruned).
#
# `prune -f`, NEVER `prune -af`. The plain form drops only cache records that no
# existing image still references, so the cache backing the images we just built
# stays warm and the NEXT update is still incremental. `-af` would additionally
# wipe that warm cache while recovering no extra disk -- those bytes are SHARED
# with the images and stay on disk regardless -- turning every future rebuild
# into a cold one for nothing.
#
# Opt out with REDAMON_NO_AUTO_PRUNE=1. The builder cache is per-DAEMON, not
# per-project: there is no filter that scopes a prune to one compose project, so
# on a shared workstation this also evicts other projects' orphaned cache.
# Harmless on a dedicated deployment host, rude on a dev box.
prune_stale_build_cache() {
    [[ "${REDAMON_NO_AUTO_PRUNE:-}" == "1" ]] && return 0

    local out reclaimed=""
    # A prune failure (old daemon, wedged builder) must never turn a SUCCESSFUL
    # build into a failed command. This is opportunistic housekeeping, not part
    # of the build contract, so swallow everything and return 0.
    out="$(docker builder prune -f 2>/dev/null)" || return 0

    # `docker builder prune` ends with a "Total:  <size>" line. Report only when
    # something was actually freed, so the common no-op case stays silent.
    reclaimed="$(printf '%s\n' "$out" | awk '/^Total:/ {print $NF}' | tail -1)"
    if [[ -n "$reclaimed" && "$reclaimed" != "0B" ]]; then
        info "Reclaimed ${reclaimed} of stale build cache (disable: REDAMON_NO_AUTO_PRUNE=1)"
    fi
    return 0
}

# The images RedAmon runs but never builds (versions/pins.json, kind "image": the
# recon tools, Postgres, Neo4j, Ollama, the alpine helper) are pulled by digest,
# so they carry no tag. Docker's classic image store (overlay2) counts an untagged
# image as dangling, and `docker image prune` deletes it whenever no container uses
# it: between scans that is every recon tool, so each build's cleanup deleted them
# and the next scan downloaded them again. The containerd store keeps them, and also
# keeps every version a pin bump supersedes, since its old digest still names it.
# Hence a local tag on each pinned image before any prune, and the superseded
# digest-only versions removed by name.
PINNED_IMAGE_TAG="redamon-pinned"

# One line per pinned runtime image: <repo> TAB <digest> TAB <floating ref> TAB <group>.
# The floating ref is the upstream tag the pin tracks, which is what install pulled
# before the images were pinned. Fails, printing nothing, without python3 or the pins.
_pinned_runtime_images() {
    local pins="$SCRIPT_DIR/versions/pins.json"
    [[ -f "$pins" ]] && command -v python3 >/dev/null 2>&1 || return 1
    python3 - "$pins" <<'PY'
import json, re, sys
try:
    with open(sys.argv[1]) as f:
        pins = json.load(f)["pins"]
except Exception:
    sys.exit(1)
rows = 0
for pin in pins.values():
    track = str(pin.get("track", ""))
    if pin.get("kind") != "image" or not track.startswith("docker-tag "):
        continue
    floating = track[len("docker-tag "):].strip()
    repo, sep, tag = floating.rpartition(":")
    digest = str(pin.get("values", {}).get("digest", ""))
    if not sep or "/" in tag or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        continue
    print(f"{repo}\t{digest}\t{floating}\t{pin.get('group', '')}")
    rows += 1
sys.exit(0 if rows else 1)
PY
}

# Tag each pinned image this host has as <repo>:redamon-pinned. When a release bumps
# a pin the tag moves to the new digest once that is pulled, which leaves the old
# version to the prune (classic store) or to _remove_superseded_pinned_images.
_protect_pinned_images() {
    local pins repo digest _rest
    pins="$(_pinned_runtime_images)" || return 1
    while IFS=$'\t' read -r repo digest _rest; do
        docker image inspect "$repo@$digest" >/dev/null 2>&1 || continue
        docker tag "$repo@$digest" "$repo:$PINNED_IMAGE_TAG" >/dev/null 2>&1 || true
    done <<< "$pins"
    return 0
}

# Older versions of a pinned image that only a digest names: what a pin bump leaves on
# the containerd store. The classic store lists none of them here; its prune removes
# them. Library images (alpine, postgres, neo4j) are skipped because other projects on
# the host pull them too, and `docker rmi` refuses an image a container uses.
_remove_superseded_pinned_images() {
    local pins listing repo digest old _rest
    pins="$(_pinned_runtime_images)" || return 0
    listing="$(docker images --digests --format '{{.Repository}} {{.Tag}} {{.Digest}}' 2>/dev/null)" || return 0
    while IFS=$'\t' read -r repo digest _rest; do
        [[ "$repo" == */* ]] || continue
        while IFS= read -r old; do
            [[ -n "$old" ]] || continue
            docker rmi "$repo@$old" >/dev/null 2>&1 || true
        done < <(awk -v r="$repo" -v keep="$digest" \
                     '$1 == r && $2 == "<none>" && $3 ~ /^sha256:/ && $3 != keep {print $3}' <<< "$listing")
    done <<< "$pins"
    _remove_dropped_pin_copies "$pins" "$listing"
    return 0
}

# An image whose pin was dropped keeps the redamon-pinned tag an earlier release gave
# it, and that tag would hold its old copy on disk for good: the GVM images, pinned by
# digest in 8.0.5 and 8.0.6 and pulled by tag again since Greenbone's registry deletes
# old digests (#271). The tag goes, and so do the repo's digest-only copies, except a
# digest a current tag also names. `docker rmi` refuses a copy a container still uses.
#   $1: _pinned_runtime_images' rows   $2: `docker images --digests` as "repo tag digest"
_remove_dropped_pin_copies() {
    local pins="$1" listing="$2" repo old dropped
    dropped="$(awk -v t="$PINNED_IMAGE_TAG" '$2 == t {print $1}' <<< "$listing" | sort -u \
               | grep -vxF -f <(cut -f1 <<< "$pins") || true)"
    while IFS= read -r repo; do
        [[ -n "$repo" ]] || continue
        docker rmi "$repo:$PINNED_IMAGE_TAG" >/dev/null 2>&1 || true
        [[ "$repo" == */* ]] || continue
        while IFS= read -r old; do
            [[ -n "$old" ]] || continue
            docker rmi "$repo@$old" >/dev/null 2>&1 || true
        done < <(awk -v r="$repo" -v t="$PINNED_IMAGE_TAG" '
                     $1 != r || $3 !~ /^sha256:/ {next}
                     $2 == "<none>" || $2 == t {old[$3] = 1; next}
                     {current[$3] = 1}
                     END {for (d in old) if (!(d in current)) print d}' <<< "$listing" | sort)
    done <<< "$dropped"
}

# Dangling images, after a build. Without the pin list it cannot tell a pinned image
# from a leftover, so it removes nothing.
prune_dangling_images() {
    if ! _protect_pinned_images; then
        info "Old image versions kept: reading versions/pins.json needs python3."
        return 0
    fi
    _remove_superseded_pinned_images
    docker image prune -f >/dev/null 2>&1 || true
}

# Before the images were pinned, install pulled the recon tools by a floating tag
# (projectdiscovery/nuclei:latest). They run by digest now, so those copies are never
# used again, and a tagged image is never dangling. The GVM images run by tag again,
# so their tagged copies are the live ones and are not listed here. Library images
# are left alone as above. Returns 1 while a container still uses one of them.
UNPINNED_IMAGES_MARKER="$SCRIPT_DIR/.unpinned-images-removed"
_remove_unpinned_images() {
    local pins repo digest floating group left=0 removed=0
    pins="$(_pinned_runtime_images)" || return 1
    # A floating copy that IS the pinned digest then only loses its old tag.
    _protect_pinned_images || return 1
    while IFS=$'\t' read -r repo digest floating group; do
        [[ "$group" == recon-tools ]] || continue
        [[ "$repo" == */* ]] || continue
        docker image inspect "$floating" >/dev/null 2>&1 || continue
        if docker rmi "$floating" >/dev/null 2>&1; then
            removed=$((removed + 1))
        else
            left=$((left + 1))
        fi
    done <<< "$pins"
    if [[ "$removed" -gt 0 ]]; then
        info "Removed ${removed} tool image(s) pulled by tag before versions were pinned."
    fi
    [[ "$left" -eq 0 ]]
}

# Once per checkout, after install or update has recreated the containers on the
# pinned images. The marker waits until no container uses an old copy any more.
_remove_unpinned_images_once() {
    [[ -f "$UNPINNED_IMAGES_MARKER" || "${REDAMON_NO_AUTO_PRUNE:-}" == "1" ]] && return 0
    command -v docker >/dev/null 2>&1 || return 0
    if _remove_unpinned_images; then
        touch "$UNPINNED_IMAGES_MARKER" 2>/dev/null || true
    fi
    return 0
}

# Echo the buildable compose targets for a `compose_build`-style arg list, one per
# line. `build --print` emits bake's own target group, so this is exactly the set
# of services that have a build section under the active profiles: a service that
# only pulls an image (neo4j, postgres, the gvm-* data containers) is never handed
# to `build`. Sorted so batch membership is reproducible run to run. Empty output
# (no bake support on an older Compose, or a wedged daemon) makes the caller fall
# back to one unbatched build -- which is also where COMPOSE_PARALLEL_LIMIT still
# works, so the degradation lands on the path that does not need batching.
_compose_build_targets() {
    docker compose "$@" --print 2>/dev/null | awk '
        /"targets"[[:space:]]*:[[:space:]]*\[/ { inside = 1; next }
        inside && /\]/                         { exit }
        inside {
            gsub(/[",]/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, "")
            if ($0 != "") print
        }' | sort
}

# Memory-safe replacement for `docker compose ... build ...`. Pass exactly the
# args that would follow `docker compose`, e.g.:
#   compose_build --profile tools build
#   compose_build --profile tools build recon vuln-scanner
#   compose_build build recon-orchestrator agent webapp docker-broker
compose_build() {
    _export_core_record
    detect_build_resources
    local parallel; parallel="$(pick_parallelism)"

    # Split the arg list into the part before `build` (global flags such as
    # --profile tools), the build flags, and the service names. Batching has to
    # rebuild the command line, so the three groups are kept apart rather than
    # just counted.
    local -a pre=() flags=() svcs=()
    local seen_build=false has_webapp=false
    while [[ $# -gt 0 ]]; do
        if [[ "$seen_build" == false ]]; then
            pre+=("$1")
            if [[ "$1" == "build" ]]; then seen_build=true; fi
            shift; continue
        fi
        case "$1" in
            # Flags that consume the next token; without this their value would
            # be mistaken for a service name.
            --build-arg|--builder|-m|--memory|--provenance|--sbom|--ssh)
                flags+=("$1"); [[ $# -ge 2 ]] && { flags+=("$2"); shift; }
                shift; continue ;;
            -*) flags+=("$1"); shift; continue ;;
            *)  svcs+=("$1"); [[ "$1" == "webapp" ]] && has_webapp=true
                shift; continue ;;
        esac
    done
    local svc_count="${#svcs[@]}"

    # A build with no explicit service list builds everything -> webapp included.
    local isolate_webapp=false
    if [[ "$has_webapp" == true || "$svc_count" -eq 0 ]]; then
        isolate_webapp=true
    fi

    # Disk gate. Every build path in this script funnels through compose_build,
    # so gating here covers install, update, and the lazy ensure_tool_images
    # build with one check. Scale the requirement to the scope: an empty service
    # list means "build everything" (the ~48GB set), a named list is targeted.
    local need_gb="$DISK_PARTIAL_BUILD_GB" what="rebuild"
    if [[ "$svc_count" -eq 0 ]]; then
        need_gb="$DISK_FULL_BUILD_GB"; what="full image build"
    fi
    # Reuse the path detect_build_resources() just resolved: no extra `docker
    # info` round-trip, and the gate stays measurable even when a caller stubs
    # resource detection.
    if ! preflight_disk_gate "$need_gb" "$what" "${BUILD_DISK_PATH:-$SCRIPT_DIR}"; then
        return 1
    fi

    info "Docker build resources: ~$(( BUILD_MEM_MB / 1024 ))GB RAM / ${BUILD_NCPU} CPU (${BUILD_RES_SOURCE}); parallelism=${parallel}"
    maybe_warn_low_memory

    # Layer 1: build the RAM-heavy webapp on its own first.
    if [[ "$isolate_webapp" == true ]]; then
        info "Building webapp in isolation first (prevents out-of-memory during parallel build)..."
        docker compose build webapp
    fi

    # Layer 2: build the (remaining) images, at most $parallel at a time. If
    # webapp was in the set it is now cached, so re-passing it is a no-op.
    #
    # Capture the status instead of letting it propagate directly: Layer 3 has to
    # run in between, and it must not overwrite the build's exit code. `return
    # "$build_rc"` at the end restores the original contract, so a caller that
    # invokes compose_build bare still aborts under `set -e`, and one that wraps
    # it in `if ! compose_build ...` (cmd_update's tool build) still sees failure.
    local build_rc=0
    # `${arr[@]+"${arr[@]}"}` throughout: an empty array under `set -u` is an
    # unbound variable on bash 3.2 (stock macOS), which this script still runs on.
    local -a base=(${pre[@]+"${pre[@]}"} ${flags[@]+"${flags[@]}"})
    local -a batch_svcs=(${svcs[@]+"${svcs[@]}"})

    # "Build everything" arrives with no names to page through, so resolve the set
    # before batching it.
    if [[ "$svc_count" -eq 0 && "$parallel" -ge 1 ]]; then
        local target
        batch_svcs=()
        while IFS= read -r target; do
            [[ -n "$target" ]] && batch_svcs+=("$target")
        done < <(_compose_build_targets "${base[@]}")
    fi

    if [[ "$parallel" -ge 1 && "${#batch_svcs[@]}" -gt "$parallel" ]]; then
        local total="${#batch_svcs[@]}" i=0 n=0 batches
        batches=$(( (total + parallel - 1) / parallel ))
        while [[ "$i" -lt "$total" ]]; do
            n=$(( n + 1 ))
            local -a batch=("${batch_svcs[@]:i:parallel}")
            info "Build batch ${n}/${batches}: ${batch[*]}"
            COMPOSE_PARALLEL_LIMIT="$parallel" docker compose "${base[@]}" "${batch[@]}" \
                || { build_rc=$?; break; }
            i=$(( i + parallel ))
        done
    elif [[ "$parallel" -ge 1 ]]; then
        COMPOSE_PARALLEL_LIMIT="$parallel" docker compose "${base[@]}" ${svcs[@]+"${svcs[@]}"} \
            || build_rc=$?
    else
        # REDAMON_BUILD_PARALLEL=0 -> unbounded, one call, no pacing at all.
        docker compose "${base[@]}" ${svcs[@]+"${svcs[@]}"} || build_rc=$?
    fi

    # Layer 3: drop the cache the rebuild just orphaned. ONLY on success -- after
    # a failed build the "orphaned" cache is the partial work the retry wants to
    # resume from, and pruning it would force the retry to start cold.
    if [[ "$build_rc" -eq 0 ]]; then
        prune_stale_build_cache
    fi

    return "$build_rc"
}

# Best-effort POST to the orchestrator capture-proxy/start (idempotent reconcile:
# removes any stale instance, (re)spawns proxy + ingest on the current image using
# the orchestrator's .env-derived runtime knobs). Returns non-zero if there is no
# ORCHESTRATOR_API_KEY or the orchestrator is unreachable.
_capture_start_post() {
    local env_file="$SCRIPT_DIR/.env" okey="" port=""
    okey="$(_env_get ORCHESTRATOR_API_KEY "$env_file")"
    port="$(_env_get RECON_ORCH_PORT "$env_file")"
    port="${port:-8010}"
    [ -z "$okey" ] && return 1
    curl -fsS -X POST "http://127.0.0.1:${port}/capture-proxy/start" \
        -H "X-Orchestrator-Key: ${okey}" -H 'Content-Type: application/json' \
        -o /dev/null 2>/dev/null
}

# True (0) if the HTTP Traffic Capture master switch is on for any user, or in the
# instance settings row, where it lives with RBAC_IDENTITY_ENABLED on (step 2.4). The
# proxy is a global singleton, so one enabled operator means it should run. Before the
# webapp's first boot on this version the table does not exist: psql fails, nothing is
# printed, and the user rows decide alone. stdin stays with the caller.
_capture_master_switch_on() {
    local v
    v="$(docker compose exec -T postgres psql -U redamon -d redamon -tAc \
        "SELECT bool_or(capture_proxy_enabled) FROM user_settings;" </dev/null 2>/dev/null | tr -d '[:space:]')"
    [ "$v" = "t" ] && return 0
    v="$(docker compose exec -T postgres psql -U redamon -d redamon -tAc \
        "SELECT capture_proxy_enabled FROM instance_settings WHERE id = 'instance';" </dev/null 2>/dev/null | tr -d '[:space:]')"
    [ "$v" = "t" ]
}

# If the capture proxy is currently running, ask the orchestrator to recreate it so
# a freshly-rebuilt redamon-capture-proxy:latest actually goes live — a running
# container otherwise keeps the OLD image (security fixes to the addon / egress /
# ingest / redaction would NOT apply until the next Settings toggle). Best-effort.
# A UI-customised port/scope reverts to the .env defaults until the next Settings save.
_reconcile_capture_if_running() {
    docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^redamon-capture-proxy$' || return 0
    info "Refreshing the running capture proxy onto the rebuilt image..."
    if _capture_start_post; then
        success "Capture proxy refreshed onto the new image."
    else
        warn "Could not refresh the running capture proxy (no ORCHESTRATOR_API_KEY or orchestrator unreachable); toggle HTTP Traffic Capture off/on in Settings to apply the update."
    fi
}

# The capture proxy + ingest are orchestrator-spawned (NOT compose-managed), so a
# stack restart / `up` leaves them down and nothing restarts them — recon then runs
# DIRECT ("capture degraded") and silently captures nothing. If the master switch is
# on, reconcile them here so capture survives a restart. Idempotent + best-effort;
# retries briefly while the just-started orchestrator becomes reachable.
ensure_capture_proxy_running() {
    _capture_master_switch_on || return 0
    docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^redamon-capture-proxy$' && return 0
    info "HTTP Traffic Capture is enabled — starting the capture proxy..."
    local i
    for i in 1 2 3 4 5 6 7 8; do
        if _capture_start_post; then success "Capture proxy started."; return 0; fi
        sleep 3
    done
    warn "HTTP Traffic Capture is on but the capture proxy could not be started (orchestrator not ready or ORCHESTRATOR_API_KEY missing). Re-run ./redamon.sh up, or toggle it in Settings."
}

get_version() {
    if [[ -f "$VERSION_FILE" ]]; then
        cat "$VERSION_FILE" | tr -d '[:space:]'
    else
        echo "unknown"
    fi
}

is_gvm_enabled() {
    [[ -f "$GVM_FLAG_FILE" ]]
}

is_kbase_enabled() {
    [[ -f "$KBASE_FLAG_FILE" ]]
}

# ---------------------------------------------------------------------------
# One-time layout migration (pre-6.9 flat root -> grouped root)
# ---------------------------------------------------------------------------
# The 6.9 reorganization moved whole directories under scanners/ services/
# tooling/ testing/ docs/ _local/. `git pull` moves only TRACKED files, so every
# git-IGNORED artefact the user owns stays behind at its old path while the new
# code reads the new one. Without this migration an upgrade silently loses:
#   - services/knowledge_base/data  : the FAISS index (KB reports empty and
#     _migrate_legacy_kbase_flag below then marks the KB disabled)
#   - scanners/*/output             : every past scan result shown in the UI
#   - tooling/deploy/single-host    : the operator's .env and TLS cert material,
#     without which deploy.sh cannot run
# Idempotent: a no-op once the old directories are gone. Never clobbers a file
# that already exists at the destination.
_reorg_move_leftovers() {                       # $1 = old dir, $2 = new dir
    local old="$SCRIPT_DIR/$1" new="$SCRIPT_DIR/$2" rel dest src
    [[ -d "$old" ]] || return 0
    # Fast path: destination absent -> one atomic rename (preserves ownership of
    # root-owned trees such as knowledge_base/data written by a container).
    if [[ ! -e "$new" ]]; then
        mkdir -p "$(dirname "$new")" 2>/dev/null || true
        if mv "$old" "$new" 2>/dev/null; then
            _REORG_MOVED=$((_REORG_MOVED + 1)); return 0
        fi
    fi
    while IFS= read -r -d '' src; do
        rel="${src#"$old"/}"
        dest="$new/$rel"
        [[ -e "$dest" ]] && continue
        mkdir -p "$(dirname "$dest")" 2>/dev/null || { _REORG_FAILED+=("$1/$rel"); continue; }
        if mv "$src" "$dest" 2>/dev/null; then
            _REORG_MOVED=$((_REORG_MOVED + 1))
        else
            _REORG_FAILED+=("$1/$rel")
        fi
    done < <(find "$old" -mindepth 1 \( -type f -o -type l \) -print0 2>/dev/null)
    find "$old" -mindepth 1 -type d -empty -delete 2>/dev/null || true
    rmdir "$old" 2>/dev/null || true
}

_migrate_reorg_layout() {
    # Cheap guard: nothing to do unless a pre-reorg directory is still present.
    local probe found=0
    for probe in knowledge_base gvm_scan github_secret_hunt trufflehog_scan \
                 supply_chain_scan supply_chain_common supply_chain_analyzer \
                 ai_attack_surface_scan capture_proxy baddns_scan codefix_sandbox \
                 wcvs docker_broker postgres_db deploy scripts hooks e2e \
                 guinea_pigs readmes assets internal validation-benchmarks; do
        [[ -d "$SCRIPT_DIR/$probe" ]] && { found=1; break; }
    done
    [[ "$found" -eq 1 ]] || return 0

    _REORG_MOVED=0
    _REORG_FAILED=()
    info "Migrating pre-6.9 directory layout (moving your data to the new paths)..."

    local pair
    for pair in \
        "knowledge_base:services/knowledge_base" \
        "docker_broker:services/docker_broker" \
        "postgres_db:services/postgres_db" \
        "ai_attack_surface_scan:scanners/ai_attack_surface_scan" \
        "baddns_scan:scanners/baddns_scan" \
        "capture_proxy:scanners/capture_proxy" \
        "codefix_sandbox:scanners/codefix_sandbox" \
        "github_secret_hunt:scanners/github_secret_hunt" \
        "gvm_scan:scanners/gvm_scan" \
        "trufflehog_scan:scanners/trufflehog_scan" \
        "wcvs:scanners/wcvs" \
        "supply_chain_analyzer:scanners/supply_chain_analyzer" \
        "supply_chain_common:scanners/supply_chain_common" \
        "supply_chain_scan:scanners/supply_chain_scan" \
        "e2e:testing/e2e" \
        "guinea_pigs:testing/guinea_pigs" \
        "scripts:tooling/scripts" \
        "hooks:tooling/hooks" \
        "deploy:tooling/deploy" \
        "readmes:docs/readmes" \
        "assets:docs/assets" \
        "internal:_local/internal" \
        "validation-benchmarks:_local/validation-benchmarks" \
    ; do
        _reorg_move_leftovers "${pair%%:*}" "${pair##*:}"
    done

    if [[ "${#_REORG_FAILED[@]}" -gt 0 ]]; then
        warn "Could not move ${#_REORG_FAILED[@]} file(s) (permission denied):"
        printf '    %s\n' "${_REORG_FAILED[@]:0:5}"
        [[ "${#_REORG_FAILED[@]}" -gt 5 ]] && echo "    ... and $(( ${#_REORG_FAILED[@]} - 5 )) more"
        echo ""
        echo "  They are container-written (root-owned). Finish the move with:"
        echo "    sudo ./redamon.sh migrate-layout"
        echo ""
    elif [[ "$_REORG_MOVED" -gt 0 ]]; then
        success "Layout migration complete ($_REORG_MOVED item(s) moved to the new paths)."
    fi
}

# One-time migration from the legacy `.skipkbase` flag (RedAmon <=4.9.3) to the
# new explicit flag pair (`.kbase-enabled` / `.kbase-disabled`). cmd_install
# always writes one of the two markers so the user's explicit choice is sticky
# across `clean` (which keeps KB data on disk). Behavior per case:
#   - .kbase-enabled or .kbase-disabled exists → already migrated → no-op
#   - .skipkbase exists                        → legacy default install (KB off) → convert to .kbase-disabled
#   - no markers, FAISS index on disk          → legacy --kbase install (KB on)  → create .kbase-enabled
#   - no markers, no data                      → fresh clone → create .kbase-disabled (README default)
# Called from every command except cmd_install (which sets the markers explicitly).
_migrate_legacy_kbase_flag() {
    if [[ -f "$KBASE_FLAG_FILE" || -f "$KBASE_DISABLED_FLAG_FILE" ]]; then
        rm -f "$LEGACY_SKIPKBASE_FLAG_FILE"
        return
    fi
    if [[ -f "$LEGACY_SKIPKBASE_FLAG_FILE" ]]; then
        rm -f "$LEGACY_SKIPKBASE_FLAG_FILE"
        touch "$KBASE_DISABLED_FLAG_FILE"
        return
    fi
    if [[ -s "$SCRIPT_DIR/services/knowledge_base/data/index.faiss" ]]; then
        touch "$KBASE_FLAG_FILE"
    else
        touch "$KBASE_DISABLED_FLAG_FILE"
    fi
}

check_prerequisites() {
    local missing=0

    if ! command -v docker &>/dev/null; then
        error "Docker is not installed. See: https://docs.docker.com/get-docker/"
        missing=1
    fi

    if ! docker compose version &>/dev/null; then
        error "Docker Compose v2 is not installed. See: https://docs.docker.com/compose/install/"
        missing=1
    fi

    if ! command -v git &>/dev/null; then
        error "Git is not installed."
        missing=1
    fi

    if [[ $missing -eq 1 ]]; then
        exit 1
    fi
}

export_version() {
    export REDAMON_VERSION
    REDAMON_VERSION="$(get_version)"
}

# Restore any RUNTIME_TRACKED_PATHS the running stack has rewritten, so the
# `git pull --ff-only` in `update` is not blocked by a file the user never
# touched. Skips paths that are no longer tracked (the marker files are being
# untracked release by release), so this is also the migration path for users
# on an older version where they still are.
_restore_runtime_tracked_files() {
    local p unrestorable=()
    for p in $RUNTIME_TRACKED_PATHS; do
        git -C "$SCRIPT_DIR" ls-files --error-unmatch -- "$p" &>/dev/null || continue
        git -C "$SCRIPT_DIR" diff --quiet -- "$p" 2>/dev/null && continue
        info "Restoring runtime-written file so the update can pull: $p"
        git -C "$SCRIPT_DIR" checkout -- "$p" 2>/dev/null && continue
        unrestorable+=("$p")
    done
    [[ ${#unrestorable[@]} -eq 0 ]] && return 0

    # Swallowing this (the old `|| true`) sent the user straight back to the pull
    # error with nothing they could act on: a scan container creates these paths
    # as root inside a user-owned checkout, so neither git nor the user can
    # replace the file, and `git checkout --` fails silently.
    error "Could not restore runtime-written path(s) - not writable by $(id -un):"
    printf '    %s\n' "${unrestorable[@]}"
    echo ""
    echo "  A scan container created them as root inside your checkout. git cannot"
    echo "  replace them either, so the pull would fail next. Fix:"
    echo "    sudo chown -R \"\$(id -un):\$(id -gn)\" \"$SCRIPT_DIR\""
    exit 1
}

# Tracked files under RUNTIME_TRACKED_PATHS that this user cannot write. They are
# clean today only because the container happened to rewrite identical bytes; the
# first release that changes one makes `git pull` fail with "unable to unlink".
# Warn rather than abort - nothing is broken yet, and an update that would
# otherwise succeed must not be blocked by a latent problem.
_warn_root_owned_runtime_files() {
    local p f offenders=()
    for p in $RUNTIME_TRACKED_PATHS; do
        while IFS= read -r f; do
            [[ -n "$f" && -e "$SCRIPT_DIR/$f" && ! -w "$SCRIPT_DIR/$f" ]] && offenders+=("$f")
        done < <(git -C "$SCRIPT_DIR" ls-files -- "$p" 2>/dev/null)
    done
    [[ ${#offenders[@]} -eq 0 ]] && return 0
    warn "Runtime data file(s) in this checkout are owned by root, not $(id -un):"
    printf '    %s\n' "${offenders[@]}"
    warn "  A future release that changes one of them will fail to pull. Fix now with:"
    warn "    sudo chown -R \"\$(id -un):\$(id -gn)\" \"$SCRIPT_DIR\""
}

# The ref `update` pulls from: the branch's own upstream when it has one, else
# origin/master (what a plain `git clone` of RedAmon leaves you on). Empty output
# + rc 1 when neither exists, which is a legitimate state for an archive install.
_upstream_ref() {
    local u
    u="$(git -C "$SCRIPT_DIR" rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null)" || u=""
    if [[ -n "$u" ]]; then echo "$u"; return 0; fi
    if git -C "$SCRIPT_DIR" rev-parse --verify --quiet origin/master >/dev/null 2>&1; then
        echo "origin/master"; return 0
    fi
    return 1
}

# Tracked files modified in the working tree (never untracked ones - a user's
# stray notes.txt must not read as "you have edits blocking the update").
# The wiki submodule is left out: ensure_wiki_checkout moves it, and a checkout at
# another commit than the one recorded is never the user's edit to protect.
_dirty_tracked_files() {
    git -C "$SCRIPT_DIR" status --porcelain --untracked-files=no --ignore-submodules=all 2>/dev/null
}

# AI Navigator's docs route reads ./redamon.wiki, a submodule mounted read-only into
# the agent. A clone without --recurse-submodules leaves it empty and `update` never
# moved it, so install and update fetch it here (the wiki is public: no credentials).
# A wiki someone works in is never moved: only an uninitialised submodule, or one on a
# detached HEAD with a clean tree, is updated. A failed fetch warns and goes on; the
# docs answers degrade and nothing else needs the wiki.
ensure_wiki_checkout() {
    local dir="$SCRIPT_DIR/redamon.wiki"
    [[ -f "$SCRIPT_DIR/.gitmodules" ]] && grep -q 'redamon.wiki' "$SCRIPT_DIR/.gitmodules" || return 0
    git -C "$SCRIPT_DIR" rev-parse --git-dir >/dev/null 2>&1 || return 0
    if [[ -e "$dir/.git" ]]; then
        if git -C "$dir" symbolic-ref -q HEAD >/dev/null 2>&1 \
            || [[ -n "$(git -C "$dir" status --porcelain 2>/dev/null)" ]]; then
            info "redamon.wiki has local work; left as it is"
            return 0
        fi
    fi
    git -C "$SCRIPT_DIR" submodule sync --quiet redamon.wiki >/dev/null 2>&1 || true
    if git -C "$SCRIPT_DIR" submodule update --init --depth 1 redamon.wiki >/dev/null 2>&1; then
        success "AI Navigator documentation in place (redamon.wiki)"
    else
        warn "Could not fetch the documentation (redamon.wiki); AI Navigator answers without it."
        warn "  Fetch it later with: git submodule update --init redamon.wiki"
    fi
    return 0
}

# True when this checkout has commits the upstream does not, which is the ONE
# state `pull --ff-only` can never recover from on its own.
_has_local_only_commits() {
    local upstream="$1" n
    n="$(git -C "$SCRIPT_DIR" rev-list --count "$upstream..HEAD" 2>/dev/null)" || return 1
    [[ "${n:-0}" -gt 0 ]]
}

# Does one repo-relative path belong to a RUNTIME_TRACKED_PATH? This single
# decision is what ultimately authorises `reset --hard`, so it lives on its own
# and is asserted directly - a test that reimplements it proves nothing.
#
# The traversal rejection is unreachable through `git diff` output (git refuses
# "." and ".." as tree entries) and is kept anyway: a destructive gate must not
# depend on an invariant enforced somewhere else.
_is_runtime_tracked_path() {
    local f="$1" p
    case "/$f/" in */../*|*/./*) return 1 ;; esac
    for p in $RUNTIME_TRACKED_PATHS; do
        [[ "$f" == "$p" || "$f" == "$p"/* ]] && return 0
    done
    return 1
}

# True when every file those local-only commits touch is a RUNTIME_TRACKED_PATH.
#
# Such commits are RedAmon's own runtime scribbles, committed because a previous
# release's error message literally told users to `git commit -am 'local changes'`
# (issue #185) - advice that converted a self-healing dirty tree into a permanent
# fast-forward dead end. Discarding them loses nothing the next scan will not
# rewrite. Anything else is a real edit and is NEVER reset automatically.
_diverged_by_runtime_scribbles_only() {
    local upstream="$1" files f
    files="$(git -C "$SCRIPT_DIR" diff --name-only "${upstream}...HEAD" 2>/dev/null)" || return 1
    [[ -n "$files" ]] || return 1
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        _is_runtime_tracked_path "$f" || return 1
    done <<< "$files"
    return 0
}

# Refuse to run a half-privileged update. `sudo ./redamon.sh install` (or the
# `sudo git commit` the old error message provoked) leaves root-owned files in a
# user-owned checkout; the next non-root run then fails PIECEMEAL - git cannot
# rewrite .git/index, _gpu_export_env cannot write .torch-variant - and the user
# is left on a partially applied update with three unrelated-looking errors.
# .env is the file a `sudo` install, up or update leaves root-owned (persist_memory_env
# replaces it); unwritable, it stopped the update after its pull, on a bare `touch` in
# ensure_auth_secrets, before any image was built.
_assert_checkout_writable() {
    local unwritable=() p
    for p in "$SCRIPT_DIR" "$SCRIPT_DIR/.git" "$SCRIPT_DIR/.git/index" "$TORCH_VARIANT_MARKER" \
             "$SCRIPT_DIR/.env" "$UPDATE_PENDING_FILE"; do
        [[ -e "$p" ]] || continue
        [[ -w "$p" ]] || unwritable+=("$p")
    done
    [[ ${#unwritable[@]} -eq 0 ]] && return 0
    error "This checkout has files the current user ($(id -un)) cannot write:"
    printf '    %s\n' "${unwritable[@]}"
    echo ""
    echo "  They were almost certainly created by an earlier 'sudo ./redamon.sh ...'"
    echo "  or 'sudo git ...'. RedAmon does not need root for its own files. Fix:"
    echo "    sudo chown -R \"\$(id -un):\$(id -gn)\" \"$SCRIPT_DIR\""
    echo "  then re-run WITHOUT sudo:  ./redamon.sh update"
    exit 1
}

# Say so when `git status` itself failed. This matters twice over: it is why the
# auto-heal refused, AND it means any `reset --hard` we suggest could destroy
# uncommitted work sitting in a tree neither we nor the user can currently see.
_warn_unreadable_tree() {
    [[ "$1" == true ]] && return 0
    echo ""
    echo "  NOTE: 'git status' failed here, so your working tree could not be read."
    echo "  A stale .git/index.lock from an interrupted git command is the usual cause;"
    echo "  remove it only if no other git process is running. Until status works,"
    echo "  do NOT run 'reset --hard' - it would discard uncommitted work you cannot see."
    return 0
}

# The commit `update` is about to merge, fetched and not merged.
_update_fetch() {
    if git -C "$SCRIPT_DIR" rev-parse --verify --quiet '@{u}' >/dev/null 2>&1 \
        && git -C "$SCRIPT_DIR" fetch >/dev/null 2>&1; then
        git -C "$SCRIPT_DIR" rev-parse '@{u}'
        return
    fi
    git -C "$SCRIPT_DIR" fetch origin master >/dev/null 2>&1 && git -C "$SCRIPT_DIR" rev-parse FETCH_HEAD
}

# Asks the webapp, which alone can read the access keys, for a version of each of these Core plugins that
# works with the new RedAmon. Arguments: its version, its core_hooks' version, the plugins. One line a
# plugin: `<id> covered <version>`, or `<id>` and why not. When all are covered, all are staged; otherwise
# none is.
_core_update_covering() {
    docker compose exec -T webapp node scripts/core-plugin-update-check.mjs "$@" </dev/null 2>/dev/null
}

# The version in a core_hooks/version.py given on stdin.
_core_hooks_version() { sed -n 's/^CORE_HOOKS_VERSION = "\([0-9.]*\)"$/\1/p'; }

# Whether each installed Core plugin can follow the update, asked before anything is merged: after
# the merge the code is the new one, and a refusal would leave a half-updated checkout. Asked too when
# there is nothing to merge, because an update that stopped may still have a plugin to replace.
# Arguments: the commit, then the ids of the plugins that are to be removed first.
_update_core_plugins_follow() {
    local commit="$1" redamon hooks outside answers id version answer staged why rc=0 stays=() ask=()
    shift
    redamon="$(git -C "$SCRIPT_DIR" show "$commit:VERSION" 2>/dev/null | tr -d '[:space:]')" || redamon=""
    hooks="$(git -C "$SCRIPT_DIR" show "$commit:core_hooks/version.py" 2>/dev/null | _core_hooks_version)" || hooks=""
    if [[ -z "$redamon" || -z "$hooks" ]]; then
        error "The new version does not say which Core plugins it works with. Nothing was changed."
        return 1
    fi
    _core_updater_ready || rc=1
    [[ $rc -ne 0 ]] || outside="$(_core_updater_run core-updater check-range "$redamon" "$hooks")" || rc=$?
    if [[ $rc -ne 0 && $rc -ne 4 ]]; then
        error "RedAmon could not check whether the installed Core plugins work with v$redamon (see above). Nothing was changed."
        return 1
    fi
    [[ $rc -eq 4 ]] || return 0
    # Not those that go first: one without a version of its own would hold back the others'.
    while read -r id version; do
        [[ -z "$id" || " $* " == *" $id "* ]] || ask+=("$id")
    done <<<"$outside"
    [[ ${#ask[@]} -gt 0 ]] || return 0
    answers="$(_core_update_covering "$redamon" "$hooks" "${ask[@]}")" || answers=""
    while read -r id version; do
        [[ -n "$id" && " $* " != *" $id "* ]] || continue
        read -r answer staged <<<"$(awk -v id="$id" '$1 == id { print $2, $3; exit }' <<<"$answers")" || true
        # Without its version, nothing says that something was staged.
        [[ "$answer" != covered || -n "$staged" ]] || answer=""
        case "$answer" in
            covered)
                info "$id $staged, which works with v$redamon, is installed with this update."
                continue ;;
            access_ended) why="its access key no longer opens its repository. Paste a new one on the Plugins page, then update again" ;;
            unreachable) why="GitHub did not answer when RedAmon looked for a version that does. Try again later" ;;
            none) why="no version of it that does is out yet" ;;
            refused) why="the one that does was refused. The reason: docker compose logs webapp | grep core-plugins" ;;
            busy) why="another operation on a Core plugin is under way. Wait until it ends, then update again" ;;
            *) why="RedAmon could not look for a version that does. It must be running (./redamon.sh up) to do that" ;;
        esac
        stays+=("$id")
        error "$id $version does not work with RedAmon v$redamon: $why."
    done <<<"$outside"
    [[ ${#stays[@]} -gt 0 ]] || return 0
    error "Nothing was changed. To update without it, keeping its data for when it comes back:"
    error "    ./redamon.sh update$(printf ' --without-core-plugin %s' "$@" "${stays[@]}")"
    return 1
}

# Whether the merge would go through. It changes nothing.
_update_can_merge() {
    git -C "$SCRIPT_DIR" update-index -q --refresh >/dev/null 2>&1 || true
    git -C "$SCRIPT_DIR" merge-base --is-ancestor HEAD "$1" 2>/dev/null \
        && git -C "$SCRIPT_DIR" read-tree -n -m -u HEAD "$1" >/dev/null 2>&1
}

# Whether _update_pull would recover from commits that hold nothing but files RedAmon writes itself.
_update_can_reset() {
    local dirty
    [[ -z "${REDAMON_NO_AUTO_RESET:-}" ]] && dirty="$(_dirty_tracked_files)" && [[ -z "$dirty" ]] \
        && _has_local_only_commits "$1" && _diverged_by_runtime_scribbles_only "$1"
}

# With no Core plugin installed it does nothing, and the update is what it always was. Otherwise it
# fetches, asks, and removes the plugins named in its arguments, before anything is merged.
_update_core_plugins_first() {
    local commit id
    if [[ -z "$(_core_plugin_ids)" ]]; then
        for id in "$@"; do info "$id is not installed: nothing to remove."; done
        return 0
    fi
    if ! commit="$(_update_fetch)"; then
        error "Could not fetch the new version, so whether the installed Core plugins work with it is unknown."
        error "  Nothing was changed. This says why: git -C \"$SCRIPT_DIR\" fetch"
        return 1
    fi
    UPDATE_CHECKED_COMMIT="$commit"
    # No plugin is replaced or removed for an update that then stops at a local change: this says why it does.
    if ! _update_can_merge "$commit" && ! _update_can_reset "$commit"; then
        _update_pull
    fi
    _update_core_plugins_follow "$commit" "$@" || return 1
    local gone=()
    for id in "$@"; do
        if _core_plugin_ids | grep -qxF -- "$id"; then
            gone+=("$id")
        else
            info "$id is not installed: nothing to remove."
        fi
    done
    [[ ${#gone[@]} -gt 0 ]] || return 0
    info "Removing ${gone[*]} before the update. Its data stays. This restarts RedAmon."
    # All in one: after an update that stopped, each can be what the other's removal fails on.
    if ! { _core_updater_ready && _core_updater_run core-updater remove "${gone[@]}"; }; then
        error "${gone[*]} was not removed (see above), so RedAmon was not updated."
        return 1
    fi
    _core_plugins_changed
}

# After core-plugins/ changed during a command: what was read from it is read again. Compose refuses
# every command while its list names a file that is gone.
_core_plugins_changed() {
    local file files=() kept=""
    unset REDAMON_CORE_RECORD
    IFS=: read -ra files <<<"$COMPOSE_FILE"
    for file in "${files[@]}"; do
        [[ "$file" == "$SCRIPT_DIR/core-plugins/.compose/"* ]] || kept="${kept:+$kept:}$file"
    done
    COMPOSE_FILE="$kept"
    _core_compose_overlay
}

# Bring the checkout onto the newest upstream commit, or explain precisely why it
# cannot be done - the two are not the same failure and the old handler conflated
# them. `pull --ff-only` refuses for three unrelated reasons and every one of them
# was reported as "the working tree has local changes", including the diverged
# case where `git status` is provably empty and that sentence is simply false.
#
# Returns 0 with the checkout fast-forwarded. Exits 1 when only the user can
# resolve it (never returns in that case).
_update_pull() {
    local out upstream dirty

    if [[ -n "$UPDATE_CHECKED_COMMIT" ]]; then
        # Never a pull: a commit that came out since the check would come with it.
        if out="$(git -C "$SCRIPT_DIR" merge --ff-only "$UPDATE_CHECKED_COMMIT" 2>&1)"; then return 0; fi
    else
        if out="$(git -C "$SCRIPT_DIR" pull --ff-only 2>&1)"; then return 0; fi
        if out="$(git -C "$SCRIPT_DIR" pull --ff-only origin master 2>&1)"; then return 0; fi
    fi

    # Both attempts also FETCHED, so the remote-tracking ref is current here even
    # though the merge was refused - the state checks below see the real gap.
    if ! upstream="$(_upstream_ref)"; then
        error "Could not pull updates: this checkout has no upstream to pull from."
        echo ""
        echo "  git said:"
        printf '%s\n' "$out" | sed 's/^/    /'
        echo ""
        echo "  A RedAmon installed by downloading a zip has no git remote. Re-install"
        echo "  from a clone instead:  git clone https://github.com/samugit83/redamon.git"
        exit 1
    fi
    [[ -z "$UPDATE_CHECKED_COMMIT" ]] || upstream="$UPDATE_CHECKED_COMMIT"

    # A bare `dirty="$(_dirty_tracked_files)"` aborts this whole function under
    # redamon.sh's own `set -euo pipefail` the moment git status fails - exit 128,
    # no output at all, update dead before it says anything. And git status really
    # does fail while refs still resolve: a corrupt index, or another git process
    # holding .git/index.lock while status refreshes it. Capture the status
    # separately, because "cannot tell" is NOT "clean" and must never authorise
    # the destructive reset below.
    local dirty_known=true
    if ! dirty="$(_dirty_tracked_files)"; then
        dirty=""
        dirty_known=false
    fi

    if _has_local_only_commits "$upstream"; then
        # Self-heal the case a previous release actively caused: commits that
        # contain nothing but runtime-written files.
        if [[ -n "${REDAMON_NO_AUTO_RESET:-}" ]] && _diverged_by_runtime_scribbles_only "$upstream"; then
            warn "Diverged by runtime files only, but REDAMON_NO_AUTO_RESET is set."
            warn "  Not touching your history. Recover by hand when you are ready:"
            warn "    git -C \"$SCRIPT_DIR\" reset --hard $upstream"
            exit 1
        fi
        if [[ "$dirty_known" == true && -z "$dirty" ]] && _diverged_by_runtime_scribbles_only "$upstream"; then
            # cmd_update maps changed files -> services by diffing old_head..HEAD.
            # old_head is about to become unreachable AND it contains the scribble,
            # so that diff would list the reverted runtime paths, rebuild images the
            # release never touched, and arm the 40 GB disk gate. Hand back the real
            # pre-divergence base instead.
            UPDATE_BASE_HEAD="$(git -C "$SCRIPT_DIR" merge-base HEAD "$upstream" 2>/dev/null || true)"
            warn "This checkout has local commit(s) containing ONLY files RedAmon writes"
            warn "  at runtime (the MITRE database refreshed by scans). An older version's"
            warn "  error message told you to commit those; that is what blocked the update."
            info "Discarding them and resetting to $upstream (no user edits are affected)."
            if ! git -C "$SCRIPT_DIR" reset --hard "$upstream" >/dev/null 2>&1; then
                error "Could not reset to $upstream. Run it yourself:"
                echo "    git -C \"$SCRIPT_DIR\" reset --hard $upstream"
                exit 1
            fi
            success "Recovered: the checkout is back on $upstream."
            return 0
        fi

        error "Could not pull updates: this checkout has commits that $upstream does not."
        echo ""
        echo "  Local-only commits:"
        git -C "$SCRIPT_DIR" log --oneline "$upstream..HEAD" 2>/dev/null | head -20 \
            | while IFS= read -r line; do echo "    $line"; done
        echo ""
        echo "  A fast-forward can never resolve this. Choose one:"
        echo ""
        echo "  If those commits are NOT yours (RedAmon runtime files you were once"
        echo "  told to commit), discard them:"
        echo "    git -C \"$SCRIPT_DIR\" reset --hard $upstream   # destructive"
        echo ""
        echo "  If they ARE your work, keep it on a branch, then update:"
        echo "    git -C \"$SCRIPT_DIR\" branch my-changes"
        echo "    git -C \"$SCRIPT_DIR\" reset --hard $upstream"
        echo "    ./redamon.sh update"
        _warn_unreadable_tree "$dirty_known"
        exit 1
    fi

    if [[ "$dirty_known" == true && -n "$dirty" ]]; then
        error "Could not pull updates: the working tree has local changes."
        echo ""
        echo "  Modified files:"
        printf '%s\n' "$dirty" | head -20 | while IFS= read -r line; do echo "    $line"; done
        echo ""
        echo "  If those are NOT your edits, discard them and re-run:"
        echo "    git -C \"$SCRIPT_DIR\" checkout -- <file>     # one file"
        echo "    git -C \"$SCRIPT_DIR\" checkout -- .          # all of them (destructive)"
        echo ""
        echo "  If they ARE your edits, set them aside first:"
        echo "    git -C \"$SCRIPT_DIR\" stash && ./redamon.sh update && git -C \"$SCRIPT_DIR\" stash pop"
        echo ""
        echo "  Do NOT 'git commit' them: that diverges your copy from the project and"
        echo "  no future update can fast-forward past it."
        exit 1
    fi

    # Clean tree, no local commits, still refused: network, auth or a detached
    # HEAD. Nothing to guess at - show what git actually said.
    error "Could not pull updates."
    _warn_unreadable_tree "$dirty_known"
    echo ""
    echo "  git said:"
    printf '%s\n' "$out" | sed 's/^/    /'
    exit 1
}

# Repair data-volume ownership for the non-root webapp (uid 1001 nextjs).
#
# A named volume only inherits ownership from the image when Docker CREATES it
# empty AND the image pre-created the mountpoint. /data/supply-chain-uploads was
# missing from webapp/Dockerfile, so Docker made it root:root and every L1
# SBOM upload failed with:
#   EACCES: permission denied, mkdir '/data/supply-chain-uploads/<project>'
# which the UI showed only as "Failed to upload file".
#
# The Dockerfile now pre-creates it, but that ONLY helps a volume that does not
# exist yet - an existing install keeps the root-owned volume forever. So repair
# it here, idempotently, on every install/update/up.
# Every ecosystem the offline OSV DB can hold. MUST stay in step with
# scanners/supply_chain_common/osv_db_sync.py SEED_MANIFESTS and the orchestrator's
# _OSV_SYNC_ECOSYSTEMS.
OSV_ALL_ECOSYSTEMS="npm PyPI Go Maven crates.io Packagist RubyGems NuGet"

# Populate the offline OSV database so supply-chain scans actually have data.
#
# This used to be entirely manual. A scan against an un-synced ecosystem could
# not verdict anything and reported "offline OSV database has no 'PyPI'
# ecosystem(s)" - correct, but it meant every operator had to discover the
# supply-chain-sync subcommand before the feature did anything useful.
#
# Cheap to call repeatedly: the sync is TTL-marked per ecosystem and skips any
# that are already fresh, so this is a no-op after the first run.
#
# Best-effort by design: it downloads ~279 MB on a cold install and MUST NOT
# fail install/update if the network is unavailable. The scan-time guard still
# reports an actionable error if an ecosystem is missing.
ensure_sca_intel() {
    # Supply-chain incident catalog (~5 MB). Best-effort, exactly like the OSV
    # database above.
    #
    # Why this runs here at all, given the orchestrator refreshes the catalog on
    # the scan-spawn path: that refresh only fires when a SCAN starts. Captured
    # traffic (A1) does not need a scan - an operator using only the AI agent
    # with HTTP Traffic Capture on would never trigger one, so the catalog would
    # stay empty and every captured request would silently read as "no match".
    # Seeding it here closes that hole and costs one 5 MB fetch.
    local auto_refresh=true
    [[ "$(_env_get SCA_INTEL_AUTO_REFRESH "$SCRIPT_DIR/.env")" == "false" ]] && auto_refresh=false
    if ! docker image inspect redamon-supply-chain-analyzer:latest &>/dev/null; then
        warn "Analyzer image not built yet; skipping incident catalog (run './redamon.sh sca-intel-sync' after the build)"
        return 0
    fi
    if [[ "$auto_refresh" == "false" ]]; then
        # Air-gapped: never fetch, but an empty catalog still gets the bundled
        # offline copy from disk. A catalog already present is left alone.
        info "SCA_INTEL_AUTO_REFRESH=false; not contacting the incident feed (air-gapped)"
        ( cmd_sca_intel_sync --seed-only ) || warn "Could not install the bundled incident catalog (reason above). RedAmon runs normally without it."
        return 0
    fi
    info "Ensuring supply-chain incident catalog"
    # SUBSHELL for the same reason as ensure_osv_db: cmd_sca_intel_sync exits 1
    # on failure, and a bare `|| warn` cannot catch an exit - it would abort the
    # whole install/update. A missing catalog must degrade to "did not run",
    # never stop the stack coming up.
    ( cmd_sca_intel_sync ) || warn "Incident catalog not refreshed (the reason is printed above). This is not a problem: install/update continues and RedAmon runs normally; the refresh is retried automatically."
}

ensure_osv_db() {
    local ecos="${OSV_DB_ECOSYSTEMS:-$(_env_get OSV_DB_ECOSYSTEMS "$SCRIPT_DIR/.env")}"
    ecos="${ecos:-$OSV_ALL_ECOSYSTEMS}"
    ecos="${ecos//,/ }"
    if ! docker image inspect redamon-supply-chain-analyzer:latest &>/dev/null; then
        # cmd_supply_chain_sync builds it on demand, so this is only reachable
        # when the caller runs before any image exists. Say so rather than
        # skipping in silence - an empty OSV DB makes every supply-chain scan
        # report a missing ecosystem.
        warn "Analyzer image not built yet; skipping OSV database sync (run './redamon.sh supply-chain-sync' after the build)"
        return 0
    fi
    info "Ensuring offline OSV database (${ecos})"
    # SUBSHELL on purpose: cmd_supply_chain_sync calls `exit 1` when the
    # analyzer build or the download fails, and a bare `|| warn` does NOT catch
    # an exit - it would abort the entire install/update. Containing it in a
    # subshell keeps this step genuinely best-effort, which is the whole point:
    # a missing OSV database degrades supply-chain scanning to an actionable
    # error, it must never stop the stack from coming up.
    # shellcheck disable=SC2086
    ( cmd_supply_chain_sync $ecos ) || warn "OSV database sync incomplete; supply-chain scans will report which ecosystems are missing"
}

ensure_volume_ownership() {
    local vol="redamon_supply_chain_uploads"
    docker volume inspect "$vol" >/dev/null 2>&1 || return 0
    # Cheap no-op when already correct; only chown when it is not.
    if docker run --rm -u root -v "$vol":/d alpine \
         sh -c '[ "$(stat -c %u /d)" = "1001" ]' >/dev/null 2>&1; then
        return 0
    fi
    info "Repairing ownership of $vol (webapp runs as uid 1001)"
    docker run --rm -u root -v "$vol":/d alpine chown -R 1001:1001 /d >/dev/null 2>&1 \
        || warn "Could not repair $vol ownership; SBOM uploads may fail"
}

# The logs root the orchestrator and the agent mount at /redamon-logs, and the MCP
# preset data the agent mounts at /app/logs (agentic/mcp-data). Made here, as the user
# running this script and before any `docker compose up`: Docker would create a missing
# bind source as root, and the writers give their files to the folder's owner.
ensure_logs_dir() {
    local logs="$SCRIPT_DIR/logs"
    mkdir -p "$logs/projects" "$logs/system" "$logs/unassigned" 2>/dev/null \
        || warn "Could not create $logs (owned by another user?); the orchestrator repairs its owner when it starts"
    _ensure_mcp_data_dir
}

# What the MCP presets save under /app/logs (the memory server's file, the filesystem
# and SQLite servers' sandbox/) lived in agentic/logs beside the agent's old flat logs.
# Moved once into agentic/mcp-data with mv, never over a name already there; anything
# else agentic/logs holds is old logs, named and left for the person to delete.
_MCP_PRESET_DATA=(mcp_memory.json sandbox)

# Docker made agentic/logs as root when it first mounted it, so the operator's mv is
# refused there (and moving sandbox/ to another parent needs write on sandbox/ itself).
# The same rename as root in a throwaway container, alpine as ensure_volume_ownership
# uses. Its exit status is not trusted: the move counts only once the files have moved.
_mcp_data_move_as_root() {
    local name="$1" old="$SCRIPT_DIR/agentic/logs/$1" new="$SCRIPT_DIR/agentic/mcp-data/$1"
    docker run --rm -u root --network none -v "$SCRIPT_DIR/agentic:/a" alpine \
        sh -c '[ ! -e "$2" ] && [ ! -L "$2" ] && mv -- "$1" "$2"' sh "/a/logs/$name" "/a/mcp-data/$name" \
        >/dev/null 2>&1 || return 1
    [[ ! -e "$old" && ! -L "$old" ]] && [[ -e "$new" || -L "$new" ]]
}
_ensure_mcp_data_dir() {
    local data="$SCRIPT_DIR/agentic/mcp-data" old="$SCRIPT_DIR/agentic/logs"
    local name moved=() not_preset=()
    if ! mkdir -p "$data" 2>/dev/null; then
        warn "Could not create $data (owned by another user?); the MCP presets' memory and sandbox need it"
        return 0
    fi
    [[ -d "$old" ]] || return 0
    for name in "${_MCP_PRESET_DATA[@]}"; do
        not_preset+=(! -name "$name")
        [[ -e "$old/$name" || -L "$old/$name" ]] || continue
        if [[ -e "$data/$name" || -L "$data/$name" ]]; then
            warn "agentic/logs/$name was not moved: agentic/mcp-data/$name already exists and is the one the agent uses"
        elif mv -- "$old/$name" "$data/$name" 2>/dev/null || _mcp_data_move_as_root "$name"; then
            moved+=("$name")
        else
            warn "Could not move agentic/logs/$name to agentic/mcp-data/ (owned by root?); move it yourself: sudo mv \"$old/$name\" \"$data/\""
        fi
    done
    if [[ ${#moved[@]} -gt 0 ]]; then
        info "Moved the MCP preset data (${moved[*]}) from agentic/logs to agentic/mcp-data"
    fi
    if [[ -n "$(find -H "$old" -mindepth 1 -maxdepth 1 "${not_preset[@]}" -print -quit 2>/dev/null)" ]]; then
        info "agentic/logs holds old agent logs RedAmon no longer reads (logs are in ./logs now); you can delete it"
    fi
    return 0
}

ensure_auth_secrets() {
    local env_file="$SCRIPT_DIR/.env"
    touch "$env_file"
    # An operator's last line without a trailing newline would have the first key
    # appended below glued onto it (`MCP_SERVER_ENABLED=truePLUGIN_RUNNER_KEY=...`),
    # silently breaking both. `$(tail -c1)` is empty exactly when the file ends in one.
    if [[ -s "$env_file" && -n "$(tail -c1 "$env_file")" ]]; then
        printf '\n' >> "$env_file"
    fi
    if ! grep -q '^AUTH_SECRET=' "$env_file" 2>/dev/null; then
        echo "AUTH_SECRET=$(openssl rand -hex 32)" >> "$env_file"
        info "Generated AUTH_SECRET"
    fi
    if ! grep -q '^INTERNAL_API_KEY=' "$env_file" 2>/dev/null; then
        echo "INTERNAL_API_KEY=$(openssl rand -hex 32)" >> "$env_file"
        info "Generated INTERNAL_API_KEY"
    fi
    # S3/E6: least-privilege token injected into scan containers INSTEAD of the
    # master INTERNAL_API_KEY. Scoped (webapp) to settings/projects GET + agent
    # /llm/*; cannot mint admins or harvest LLM-provider keys.
    if ! grep -q '^SCANNER_API_KEY=' "$env_file" 2>/dev/null; then
        echo "SCANNER_API_KEY=$(openssl rand -hex 32)" >> "$env_file"
        info "Generated SCANNER_API_KEY"
    fi
    if ! grep -q '^ORCHESTRATOR_API_KEY=' "$env_file" 2>/dev/null; then
        echo "ORCHESTRATOR_API_KEY=$(openssl rand -hex 32)" >> "$env_file"
        info "Generated ORCHESTRATOR_API_KEY"
    fi
    # No service uses it: each person's Kali sandbox gets its own random MCP and
    # tunnel tokens from the orchestrator, and docker-compose.yml blanks both in the
    # agent's environment (its env_file is this .env). Still written (with
    # TUNNEL_AUTH_TOKEN below) because the single-host deploy's secrets gate refuses
    # a .env without them, and that module ships from the operator's own checkout,
    # which can be older than the server's. Stateless, so append-if-absent is safe.
    if ! grep -q '^MCP_AUTH_TOKEN=' "$env_file" 2>/dev/null; then
        echo "MCP_AUTH_TOKEN=$(openssl rand -hex 32)" >> "$env_file"
        info "Generated MCP_AUTH_TOKEN"
    fi
    # Dedicated secret the webapp uses to sign short-lived agent-WebSocket tickets
    # and the agent verifies on the /ws/agent init frame (STRIDE S6). Kept SEPARATE
    # from AUTH_SECRET so an agent compromise cannot forge login cookies. Stateless.
    if ! grep -q '^AGENT_WS_TICKET_SECRET=' "$env_file" 2>/dev/null; then
        echo "AGENT_WS_TICKET_SECRET=$(openssl rand -hex 32)" >> "$env_file"
        info "Generated AGENT_WS_TICKET_SECRET"
    fi
    # Unused too, kept for the deploy's secrets gate (see above).
    if ! grep -q '^TUNNEL_AUTH_TOKEN=' "$env_file" 2>/dev/null; then
        echo "TUNNEL_AUTH_TOKEN=$(openssl rand -hex 32)" >> "$env_file"
        info "Generated TUNNEL_AUTH_TOKEN"
    fi
    # The key the recon container HMACs a secret seen in a URL with (urlscan's
    # Secret.value_hmac), so the same secret is recognised across scans without
    # storing anything reversible. Kept outside the data and never rotated: a
    # new key turns every such Secret into a new node at the next scan. Only
    # created when missing, on install and on every update.
    if ! grep -q '^REDAMON_SECRET_HMAC_KEY=' "$env_file" 2>/dev/null; then
        echo "REDAMON_SECRET_HMAC_KEY=$(openssl rand -hex 32)" >> "$env_file"
        info "Generated REDAMON_SECRET_HMAC_KEY"
    fi
    # Scoped INSERT-only DSN for the HTTP-traffic-capture ingest worker. This is the
    # SINGLE SOURCE OF TRUTH for the traffic_ingest password: the webapp entrypoint
    # (scripts/apply-ingest-role.mjs) provisions the matching Postgres role from it
    # on every boot, and the orchestrator hands it to the spawned ingest container.
    # Without it the ingest gets an EMPTY DSN and every captured request is silently
    # dropped. Append-if-absent + hex password (URL/SQL-safe, no encoding needed).
    if ! grep -q '^TRAFFIC_INGEST_DATABASE_URL=' "$env_file" 2>/dev/null; then
        local _ti_db
        _ti_db="$(_env_get POSTGRES_DB "$env_file")"
        _ti_db="${_ti_db:-redamon}"
        echo "TRAFFIC_INGEST_DATABASE_URL=postgresql://traffic_ingest:$(openssl rand -hex 32)@postgres:5432/${_ti_db}" >> "$env_file"
        info "Generated TRAFFIC_INGEST_DATABASE_URL (capture ingest role)"
    fi
    # Inbound MCP server and Agent in the Loop: ON by default, and written
    # EXPLICITLY so the operator can see each switch and where to flip it. Neither
    # does anything until a person mints a token. The webapp has NO env_file, so
    # both are also listed in its compose `environment` block (the loop switch in
    # the agent's too) - a value set only here would otherwise be silently inert.
    #
    # Earlier releases wrote MCP_SERVER_ENABLED=false, so an existing .env is
    # switched on ONCE and the marker key below records it: a false written after
    # it is the operator's own choice and is kept. A KEY=value line, not a comment:
    # every line this function writes is one (redamon_plugins_lifecycle_test.sh).
    #
    # A single-host deploy faces the internet and sets MCP_SERVER_ENABLED itself,
    # default off and refused over plain http: its MCP switch is never turned on
    # here, even by a hand-run update, and the operator is told why.
    local switched_on_once='MCP_AND_LOOP_DEFAULT_ON_APPLIED=1'
    # REDAMON_SINGLE_HOST_DEPLOY is deploy.sh's own mark; MCP_ALLOWED_ORIGIN (seeded
    # since 2026-09) and the prod overlay deploy.sh keeps in ~/.redamon-deploy
    # (since 2026-08) also cover servers deployed before the mark existed.
    local deployed="" switch value default
    [[ "$(_env_get REDAMON_SINGLE_HOST_DEPLOY "$env_file")" == "true" \
       || -n "$(_env_get MCP_ALLOWED_ORIGIN "$env_file")" \
       || -f "${HOME:-/nonexistent}/.redamon-deploy/docker-compose.prod.yml" ]] && deployed=1
    for switch in MCP_SERVER_ENABLED AGENT_IN_THE_LOOP_ENABLED; do
        default=true
        [[ -n "$deployed" && "$switch" == MCP_SERVER_ENABLED ]] && default=false
        value="$(_env_get "$switch" "$env_file")"
        if ! grep -q "^${switch}=" "$env_file" 2>/dev/null; then
            echo "${switch}=${default}" >> "$env_file"
            info "Initialized ${switch}=${default}"
        elif [[ "$default" == "true" && "$value" == "false" ]] && ! grep -qxF "$switched_on_once" "$env_file" 2>/dev/null; then
            _env_strip_var "$env_file" "$switch"
            echo "${switch}=true" >> "$env_file"
            info "Turned ${switch} on (now on by default; set it to false in .env to keep it off)"
        elif [[ -n "$deployed" && "$switch" == "MCP_SERVER_ENABLED" && "$value" == "false" ]] \
             && ! grep -qxF "$switched_on_once" "$env_file" 2>/dev/null; then
            info "MCP_SERVER_ENABLED stays false: this is a single-host deploy (REDAMON_SINGLE_HOST_DEPLOY or MCP_ALLOWED_ORIGIN in .env, or ~/.redamon-deploy). On a local install, set MCP_SERVER_ENABLED=true yourself."
        fi
    done
    grep -qxF "$switched_on_once" "$env_file" 2>/dev/null || echo "$switched_on_once" >> "$env_file"
    # The five RBAC switches are ON by default, written EXPLICITLY so the operator
    # sees them in .env and turns one off by changing one word. A switch with no
    # line, or only a blank value (the bare `KEY=` placeholder older .env.example
    # files carried), is written true; any other value is the operator's and is
    # never changed, so a `false` set by hand survives every update. Read from
    # .env alone (the subshell's `unset`): a value exported in this shell is gone
    # at the next update. Listed in requirement order (flags.ts REQUIRES), so a
    # fresh .env reads top-down the way the chain does.
    #
    # On an existing install this runs before the update restarts the webapp, and
    # `update` then confirms Root (_confirm_root); turning permissions on lapses
    # the legacy grants nobody decided (CHANGELOG 7.8.0, Upgrade). The sharing
    # switches share nothing by themselves: Root's sharing policy
    # (instance_settings.sharing_policy) stays off until Root turns it on.
    for switch in RBAC_IDENTITY_ENABLED RBAC_PERMISSIONS_ENABLED \
                  RBAC_SHARING_ENABLED RBAC_SHARING_WRITE_ENABLED RBAC_GOVERNANCE_ENABLED; do
        value="$(unset "$switch"; _env_compose_value "$switch" "$env_file")"
        [[ -n "${value//[[:space:]]/}" ]] && continue
        _env_set_in_place "$env_file" "$switch" true
        info "Set ${switch}=true in .env (on by default; set it to false to turn it off)"
    done
    # The plugin platform always runs, so a PLUGINS_ENABLED line left by an older
    # release only misleads whoever reads .env. Nothing reads it.
    if grep -qE '^[[:space:]]*(export[[:space:]]+)?PLUGINS_ENABLED=' "$env_file" 2>/dev/null; then
        _env_strip_var "$env_file" '(export[[:space:]]+)?PLUGINS_ENABLED'
        info "Removed PLUGINS_ENABLED from .env (the plugin platform is always on)"
    fi
    # Plugin platform secrets. The runner key authenticates the webapp and the plugin
    # runner to each other; the token secret signs plugin call tokens and never reaches
    # the runner (a compromised runner must not mint tokens). Both stateless. An empty
    # value (a .env copied from an older .env.example) counts as missing; compose
    # reads the last assignment, so that is the one checked.
    local key
    for key in PLUGIN_RUNNER_KEY PLUGIN_CALL_TOKEN_SECRET; do
        if [[ -z "$(grep -E "^${key}=" "$env_file" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '[:space:]')" ]]; then
            _env_strip_var "$env_file" "$key"
            echo "${key}=$(openssl rand -hex 32)" >> "$env_file"
            info "Generated ${key}"
        fi
    done
    ensure_vault_key
}

# The vault's master key (session 64): 32 random bytes as hex in secrets/vault/redamon_vault.key.
# docker-compose.yml binds secrets/vault/ read-only into the webapp alone. Git creates that folder
# (its .gitkeep), so without the key the webapp still starts and only the vault refuses. Never in
# .env, which the agent loads whole. Created once and never rewritten here, not even when it looks
# wrong: every stored key is wrapped by it, so a new one leaves every stored access key unreadable
# (no rotation, §4.8 item 10).
# A bind keeps the host's owner and mode, so the webapp's user (nextjs, uid 1001 in
# webapp/Dockerfile) gets search on the folder and read on the file through ACLs, never a wider
# mode. secrets/ stays 0700: on rootful Docker the ACL names host uid 1001 too, and that mode alone
# keeps a host account with that uid from the key. A chmod rewrites an ACL's mask, so the grant
# always follows it.
_VAULT_WEBAPP_UID=1001
_vault_key_grant_webapp() {
    command -v setfacl >/dev/null 2>&1 \
        && setfacl -m "u:${_VAULT_WEBAPP_UID}:x" "$1" 2>/dev/null \
        && setfacl -m "u:${_VAULT_WEBAPP_UID}:r" "$2" 2>/dev/null
}
# A folder an earlier `sudo ./redamon.sh` left as root's reads as "no key" to this user: name its
# owner, so nobody deletes it to make room for a new key. A folder of this user's own is repaired.
_vault_folder_mine() {
    local d="$1" name="${1#"$SCRIPT_DIR"/}/" uid owner
    [[ -e "$d" || -L "$d" ]] || return 0
    if [[ ! -d "$d" ]]; then
        warn "${name} is not a folder; it is left as it is. access keys cannot be stored or read until it is one."
        return 1
    fi
    uid="$(stat -c %u -- "$d" 2>/dev/null || stat -f %u -- "$d" 2>/dev/null)" || uid=""
    [[ -n "$uid" && "$uid" == "$(id -u)" ]] && return 0
    owner="$(stat -c %U -- "$d" 2>/dev/null || stat -f %Su -- "$d" 2>/dev/null)" || owner=""
    warn "${name} belongs to ${owner:-another user}, not $(id -un), so the vault's key in it is neither checked nor granted to the webapp. Run ./redamon.sh as ${owner:-its owner}; if an earlier sudo run left it root's, give it back: sudo chown -R \"\$(id -un):\$(id -gn)\" secrets. Never delete it: it holds the vault's key, and a new key cannot read the stored access keys."
    return 1
}
ensure_vault_key() {
    local top="$SCRIPT_DIR/secrets" dir="$SCRIPT_DIR/secrets/vault" key="$SCRIPT_DIR/secrets/vault/redamon_vault.key" tmp="" d
    for d in "$top" "$dir"; do
        _vault_folder_mine "$d" || return 0
        if [[ ! -d "$d" ]] && ! (umask 077; mkdir "$d") 2>/dev/null; then
            warn "Could not create ${d#"$SCRIPT_DIR"/}/: access keys cannot be stored or read until it holds the vault's key"
            return 0
        fi
        chmod 700 "$d" 2>/dev/null || true
    done
    if [[ -L "$key" || ( -e "$key" && ! -f "$key" ) ]]; then
        warn "secrets/vault/redamon_vault.key is not a regular file; it is left as it is. access keys cannot be stored or read until it is the key file itself."
        return 0
    fi
    if [[ ! -e "$key" ]]; then
        tmp="$(umask 077; mktemp "$dir/.redamon_vault.key.XXXXXX" 2>/dev/null)" || tmp=""
        if [[ -z "$tmp" ]] || ! openssl rand -hex 32 > "$tmp" 2>/dev/null || ! mv -n -- "$tmp" "$key" 2>/dev/null; then
            [[ -n "$tmp" ]] && rm -f -- "$tmp"
            warn "Could not write secrets/vault/redamon_vault.key: access keys cannot be stored or read until it exists"
            return 0
        fi
        # mv -n keeps a key another run wrote first; the temp file it left is removed.
        [[ -e "$tmp" ]] && rm -f -- "$tmp"
        info "Generated secrets/vault/redamon_vault.key, the vault's master key. Never commit it. Back it up whenever you back up Postgres, and keep that copy apart from the database dumps: the two together open every stored access key. Restoring a database onto a new install? Put the old key file back before the first start: a missing one is replaced by a new key, which cannot read the old access keys."
    elif ! [[ "$(cat -- "$key" 2>/dev/null)" =~ ^[0-9a-fA-F]{64}[[:space:]]*$ ]]; then
        warn "secrets/vault/redamon_vault.key is not 64 hex characters, so the webapp refuses it and cannot read the stored access keys. It is left as it is: restore it from your backup, and delete it only if no access key was ever stored (a new key cannot read the old ones)."
    fi
    chmod 600 "$key" 2>/dev/null || true
    _vault_key_grant_webapp "$dir" "$key" \
        || warn "Could not grant the webapp (uid ${_VAULT_WEBAPP_UID}) access to secrets/vault/redamon_vault.key; until it has it, access keys cannot be stored or read. Run: setfacl -m u:${_VAULT_WEBAPP_UID}:x secrets/vault && setfacl -m u:${_VAULT_WEBAPP_UID}:r secrets/vault/redamon_vault.key (setfacl is in the acl package)"
    return 0
}

# Refuse to run the inbound MCP server while the agent's auth is fail-open.
#
# `_key_ok` in agentic/llm_guard.py accepts ANY key when neither INTERNAL_API_KEY
# nor SCANNER_API_KEY is set, and the base compose publishes the agent on
# 0.0.0.0:8090. Enabling an internet-reachable inbound surface on top of that
# would mean the whole graph-isolation story rests on a check that is not
# running. Called from install/update/up, after ensure_auth_secrets.
mcp_server_preflight() {
    local env_file="$SCRIPT_DIR/.env"
    local enabled internal
    enabled="$(_env_get MCP_SERVER_ENABLED "$env_file")"
    [[ "$enabled" == "true" || "$enabled" == "1" ]] || return 0

    internal="$(_env_get INTERNAL_API_KEY "$env_file")"
    if [[ -z "$internal" || "$internal" == "changeme" ]]; then
        error "MCP_SERVER_ENABLED=true but INTERNAL_API_KEY is unset or 'changeme' (delete the line; the next ./redamon.sh up generates it)."
        error "The agent's auth fails OPEN in that state, and its port is published"
        error "on 0.0.0.0 in docker-compose.yml. Refusing to enable the inbound MCP"
        error "server. Or set MCP_SERVER_ENABLED=false in .env."
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Plugin platform (README.PLUGINS.md, master plan TD-02, TD-05)
# ---------------------------------------------------------------------------
# The platform always runs. install, update and up stop, naming the cause, on a host
# that cannot run it (old Docker Engine, weak internal key, missing secret, a runner image
# that does not build, too little memory) rather than start a RedAmon whose Plugins page
# has nothing behind it (owner decision 2026-10-12).
PLUGINS_RUNNER_IMAGE="redamon-plugin-runner:latest"
PLUGINS_OVERLAY="docker-compose.plugins.yml"
# Both plugin networks use `gateway_mode_ipv4: isolated` (experiment E1: without it a
# worker reaches the host itself), which Docker Engine accepts from 28.0.0 on.
PLUGINS_MIN_ENGINE="28.0.0"
PLUGINS_READY=false         # true once _plugins_prepare has passed in this run
PLUGINS_FAIL_REASON=""
PLUGINS_COMPOSE_ARGS=""     # -f overlay, for call sites with explicit -f (up dev)
PLUGINS_IMAGE_REBUILT=false
# The Core plugin contract, held equal to core_hooks/version.py by version.parity.test.ts.
CORE_HOOKS_VERSION="1.0.0"

# The value compose gives a variable: the shell's when set, else the LAST assignment in
# .env, read with compose's .env syntax (an `export ` prefix, single or double quotes, an
# inline comment after whitespace). Reading .env any other way lets this script and the
# containers disagree on a secret.
_env_compose_value() {
    local key="$1" file="${2:-$SCRIPT_DIR/.env}"
    if [[ -n "${!key+x}" ]]; then
        printf '%s' "${!key}"
        return 0
    fi
    [[ -f "$file" ]] || return 0
    awk -v k="$key" '
        { line = $0; sub(/^[ \t]+/, "", line); sub(/^export[ \t]+/, "", line) }
        index(line, k "=") == 1 { v = substr(line, length(k) + 2); found = 1 }
        END {
            if (!found) exit
            sub(/^[ \t]+/, "", v)
            q = substr(v, 1, 1)
            if (q == "\"" || q == "\047") {
                rest = substr(v, 2); e = index(rest, q)
                v = e ? substr(rest, 1, e - 1) : rest
            } else {
                if (match(v, /[ \t]#/)) v = substr(v, 1, RSTART - 1)
                sub(/[ \t\r]+$/, "", v)
            }
            printf "%s", v
        }' "$file"
}

# True when the daemon's Engine version is at least $1. Unreadable counts as too old.
_docker_engine_at_least() {
    local have want="$1" a b c x y z
    have="$(docker version --format '{{.Server.Version}}' 2>/dev/null)" || have=""
    [[ "$have" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]] || return 1
    a=$((10#${BASH_REMATCH[1]})); b=$((10#${BASH_REMATCH[2]})); c=$((10#${BASH_REMATCH[3]}))
    [[ "$want" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 1
    x=$((10#${BASH_REMATCH[1]})); y=$((10#${BASH_REMATCH[2]})); z=$((10#${BASH_REMATCH[3]}))
    (( a > x || (a == x && (b > y || (b == y && c >= z))) ))
}

# Every update past the pull is the re-exec'd copy (REDAMON_UPDATE_FROM is set), and it
# records its pre-pull commit in UPDATE_PENDING_FILE before anything can stop it.
_update_resume_hint() {
    [[ -n "${REDAMON_UPDATE_FROM:-}" ]] || return 0
    error "  The code is already updated but not rebuilt. Once fixed, run ./redamon.sh update"
    error "  again: it finishes this update."
    UPDATE_FINISH_TOLD=true
}

# The release the re-exec'd update updates from: VERSION at the pre-pull commit, since
# the checkout's own file already holds the new one.
_update_from_version() {
    local v
    v="$(git -C "$SCRIPT_DIR" show "${REDAMON_UPDATE_FROM:-}:VERSION" 2>/dev/null | tr -d '[:space:]')" || v=""
    printf '%s' "${v:-unknown}"
}

# EXIT trap of the re-exec'd update. Any stop past the pull leaves the code on the new
# release and the services on the old one, and a stop that is none of the update's own
# checks (a failed image build, a write `set -e` ends on) printed only someone else's
# error: the update looked finished, and `status` already showed the new VERSION.
# Silent when the update said how to finish it (UPDATE_FINISH_TOLD) or did finish.
_update_unfinished_notice() {
    local rc=$? to from
    [[ $rc -ne 0 && -f "$UPDATE_PENDING_FILE" && "${UPDATE_FINISH_TOLD:-false}" != true ]] || return 0
    to="$(get_version)"
    echo ""
    if _update_core_current; then
        error "The update to v${to} did NOT finish: the core services run it, but a tool image or the plugin services may not."
    else
        from="$(_update_from_version)"
        [[ "$from" == unknown ]] && from="the previous release" || from="v${from}"
        error "The update to v${to} did NOT finish: the code is v${to}, but the services still run ${from}."
    fi
    error "  Fix the error above, then run ./redamon.sh update again: it finishes this update."
}

# The pre-pull commit of an unfinished update, when it is still an ancestor of $1 (the
# commit about to be applied). A marker that no longer is (a reset, a re-clone) is
# dropped, since diffing from it would map changes the checkout never had. Called in a
# command substitution, so anything but the commit goes to stderr.
_update_pending_base() {
    local head="$1" base
    [[ -f "$UPDATE_PENDING_FILE" ]] || return 0
    base="$(head -n1 "$UPDATE_PENDING_FILE" | tr -d '[:space:]')"
    if [[ -n "$base" ]] && git -C "$SCRIPT_DIR" merge-base --is-ancestor "$base" "$head" 2>/dev/null; then
        printf '%s' "$base"
        return 0
    fi
    warn "Ignoring a stale unfinished-update marker (${base:-empty}); it is not in this checkout's history." >&2
    rm -f "$UPDATE_PENDING_FILE"
}

# The marker's second line, written once the core services run the new images: what
# the update still owes (the Kali image, the plugin services) does not make `up`
# unsafe. The re-exec'd copy rewrites the marker without it, so a resumed update is
# unfinished again until it restarts them.
_update_mark_core_current() {
    [[ -f "$UPDATE_PENDING_FILE" ]] || return 0
    printf '%s\ncore-current\n' "$(head -n1 "$UPDATE_PENDING_FILE" | tr -d '[:space:]')" > "$UPDATE_PENDING_FILE"
}

_update_core_current() {
    [[ "$(sed -n 2p "$UPDATE_PENDING_FILE" 2>/dev/null)" == core-current ]]
}

_warn_update_pending() {
    [[ -f "$UPDATE_PENDING_FILE" ]] || return 0
    if _update_core_current; then
        warn "An update did not finish: the core services run it, a tool image or the plugin services may not."
    else
        warn "An update stopped before it finished, so some images may be older than the code."
    fi
    warn "  Run ./redamon.sh update to finish it."
}

# The release the webapp image was built for (its org.redamon.version label), or
# nothing when that is unknown: no image, one built before the label existed, or one
# from a bare `docker compose build` (REDAMON_VERSION unset bakes 0.0.0). Only a
# version-shaped value counts, so nothing else is ever compared with VERSION.
_webapp_image_version() {
    local v
    v="$(docker image inspect -f '{{index .Config.Labels "org.redamon.version"}}' \
        "$(compose_project_name)-webapp" 2>/dev/null)" || return 0
    v="$(printf '%s' "$v" | tr -d '[:space:]')"
    [[ "$v" =~ ^[0-9]+(\.[0-9]+)+([.-][0-9A-Za-z.-]+)?$ && "$v" != 0.0.0 ]] || return 0
    printf '%s' "$v"
}

# `up` over images older than the code starts this checkout's orchestrator (its code
# is mounted, not baked) beside an older webapp and agent, and the pair disagree: a
# webapp from before 7.8 sends no job credential, so every scan start is refused. Two
# signs: an update that stopped before restarting the services left its marker, or
# the webapp image names another release (a manual `git pull` leaves no marker).
# `up dev` only warns: its webapp runs from the source tree.
_refuse_stale_images() {
    if [[ "$(_env_knob REDAMON_SKIP_IMAGE_CHECK)" == "1" ]]; then
        _warn_update_pending
        return 0
    fi
    local want have
    want="$(get_version)"
    if [[ -f "$UPDATE_PENDING_FILE" ]] && ! _update_core_current; then
        error "An update to v${want} stopped before it restarted the services: some images are older than the code."
        error "  Starting them would run this checkout's orchestrator beside the older webapp and agent."
        error "  Finish the update: ./redamon.sh update   (REDAMON_SKIP_IMAGE_CHECK=1 starts them anyway)"
        return 1
    fi
    _warn_update_pending
    have="$(_webapp_image_version)"
    if [[ -n "$have" && "$have" != "$want" ]]; then
        error "The webapp image was built for v${have}, but this checkout is v${want}: the code changed without a rebuild."
        error "  Starting it would run this checkout's orchestrator beside the older webapp and agent."
        error "  Rebuild and start: ./redamon.sh update   (REDAMON_SKIP_IMAGE_CHECK=1 starts it anyway)"
        return 1
    fi
    return 0
}

# _stale_webapp_base <old head> <new head>. The webapp image was built for a release
# older than the one the update starts from: a manual `git pull`, which leaves no
# marker, before this update or instead of one. Sets STALE_WEBAPP_BASE to the commit
# that first wrote that release into VERSION, so the update rebuilds everything
# changed since (a build from a later commit of that release only makes the diff a
# superset). Diffing from the old head alone left the images the manual pull changed
# on the release before it. Empty when the image's release is unknown, current, or
# the one the update starts from. With nothing to pull, a release not in this
# checkout's history returns 1, naming the rebuild; with something pulled it only
# warns, since the pull's own diff is still rebuilt.
_stale_webapp_base() {
    STALE_WEBAPP_BASE=""
    local have want from="" commit="" tip=HEAD
    have="$(_webapp_image_version)"
    want="$(get_version)"
    [[ -n "$have" && "$have" != "$want" ]] || return 0
    if [[ "$1" != "$2" ]]; then
        tip="$1"
        from="$(git -C "$SCRIPT_DIR" show "$1:VERSION" 2>/dev/null | tr -d '[:space:]')" || from=""
        [[ -n "$from" && "$have" != "$from" ]] || return 0
    fi
    # Not `| head -n1`: under pipefail git's SIGPIPE would fail the whole lookup.
    # --full-history: a merge that took VERSION from one side hides the releases of the other.
    commit="$(git -C "$SCRIPT_DIR" log --full-history --reverse --format=%H -G"^${have//./\\.}\$" -- VERSION 2>/dev/null)" || commit=""
    commit="${commit%%$'\n'*}"
    if [[ -n "$commit" ]] \
        && [[ "$(git -C "$SCRIPT_DIR" show "${commit}:VERSION" 2>/dev/null | tr -d '[:space:]')" == "$have" ]] \
        && git -C "$SCRIPT_DIR" merge-base --is-ancestor "$commit" "$tip" 2>/dev/null; then
        if [[ -n "$from" ]]; then
            info "The webapp image was built for v${have}, before v${from} this update starts from: rebuilding what changed since v${have}."
        else
            info "Nothing to pull, but the webapp image was built for v${have}: rebuilding what changed since then."
        fi
        STALE_WEBAPP_BASE="$commit"
        return 0
    fi
    if [[ -n "$from" ]]; then
        warn "The webapp image was built for v${have}, which is not an earlier release of this checkout:"
        warn "  this update rebuilds only what changed since v${from}."
        return 0
    fi
    error "Nothing to pull, but the webapp image was built for v${have} and this checkout is v${want},"
    error "  which is not a later release of it. Rebuild the core images from this checkout, then start the stack:"
    error "    REDAMON_VERSION=${want} docker compose build docker-broker recon-orchestrator agent webapp"
    error "    ./redamon.sh up"
    return 1
}

# _baked_files_differ <image|container> <ref> <scratch dir> (<path inside> <path in checkout>)...
# True only when a file it could read differs from the checkout's: a missing image or
# container, or one built before the file was baked into it, is not called stale.
_baked_files_differ() {
    local kind="$1" ref="$2" tmp="$3" from="" differs=1
    shift 3
    if [[ "$kind" == container ]]; then
        from="$ref"
    else
        # --pull never: these images are built here, and a missing one must not be
        # looked up on a registry under the same name.
        from="$(docker create --pull never "$ref" 2>/dev/null)" || from=""
    fi
    [[ -n "$from" ]] || return 1
    while [[ $# -ge 2 ]]; do
        rm -f "$tmp/baked" "$tmp/baked.tar"
        # As a tar on stdout, which the shell writes: a snap-confined docker client
        # cannot write a path outside the home directory itself.
        if [[ -f "$SCRIPT_DIR/$2" ]] && docker cp "$from:$1" - > "$tmp/baked.tar" 2>/dev/null \
            && tar -xOf "$tmp/baked.tar" > "$tmp/baked" 2>/dev/null \
            && ! cmp -s "$tmp/baked" "$SCRIPT_DIR/$2"; then
            differs=0
            break
        fi
        shift 2
    done
    [[ "$kind" == container ]] || docker rm -v "$from" >/dev/null 2>&1 || true
    return "$differs"
}

# Whether an image has other Core plugins than this checkout. One without a plugin has no record.
_baked_plugins_differ() {
    local ref="$1" tmp="$2" from baked="" here=""
    from="$(docker create --pull never "$ref" 2>/dev/null)" || from=""
    [[ -n "$from" ]] || return 1
    rm -f "$tmp/baked.tar"
    if docker cp "$from:/opt/redamon/core-plugins/installed.json" - > "$tmp/baked.tar" 2>/dev/null; then
        baked="$(tar -xOf "$tmp/baked.tar" 2>/dev/null)" || baked=""
    fi
    docker rm -v "$from" >/dev/null 2>&1 || true
    [[ ! -f "$SCRIPT_DIR/core-plugins/installed.json" ]] || here="$(< "$SCRIPT_DIR/core-plugins/installed.json")"
    [[ "$baked" != "$here" ]]
}

# The services whose image bakes a file this checkout has changed since it was built.
# A scan runs the checkout's recon code on the recon image's entrypoint and Python
# packages, and the broker decides which tool images that code may run, so either one
# built from other code fails scans (a refused tool image, a pull of a retired tag).
# Read from the files, not a version label: a release that leaves them alone keeps an
# older image current, and the diff `update` maps misses a manual pull or a build that
# failed. The broker is read from its container first: a rebuilt image changes
# nothing until the container is recreated. Prints the compose services.
_stale_baked_services() {
    local tmp stale=""
    tmp="$(mktemp -d 2>/dev/null)" || return 0
    if _baked_files_differ image redamon-recon:latest "$tmp" \
            /app/entrypoint.sh recon/entrypoint.sh \
            /app/.image-inputs/requirements.lock recon/requirements.lock; then
        stale="recon"
    fi
    # An update that put another Core plugin in place, or took the last one away, and stopped:
    # nothing in its diff says so.
    if [[ -n "$stale" ]] || _baked_plugins_differ redamon-recon:latest "$tmp"; then stale="recon"; fi
    ! _baked_plugins_differ redamon-agent:latest "$tmp" || stale="${stale:+$stale }agent"
    if _baked_files_differ container redamon-docker-broker "$tmp" /app/broker.py services/docker_broker/broker.py \
        || _baked_files_differ image redamon-docker-broker:latest "$tmp" /app/broker.py services/docker_broker/broker.py; then
        stale="${stale:+$stale }docker-broker"
    fi
    rm -rf "$tmp"
    printf '%s' "$stale"
}

# Stops install, update and up on an engine the plugin networks cannot run on, before
# anything is built: an old engine then costs seconds, not a build.
require_plugin_engine() {
    _docker_engine_at_least "$PLUGINS_MIN_ENGINE" && return 0
    local have
    have="$(docker version --format '{{.Server.Version}}' 2>/dev/null)" || have=""
    if [[ -z "$have" ]]; then
        error "Could not read the Docker Engine version. Is the Docker daemon running? Check: docker version"
    else
        error "RedAmon needs Docker Engine $PLUGINS_MIN_ENGINE or newer; this host runs $have."
        error "  The plugin platform's isolated networks need it. Upgrade: https://docs.docker.com/engine/install/"
    fi
    _update_resume_hint
    return 1
}

# Builds the runner image. The caller decides whether a failure stops the command.
_plugins_build_runner() {
    info "Building the plugin runner image ($PLUGINS_RUNNER_IMAGE)..."
    if compose_build build plugin-runner; then
        PLUGINS_IMAGE_REBUILT=true
        return 0
    fi
    error "The plugin runner image did not build. See: docker compose build plugin-runner"
    return 1
}

# Can this host run the platform now? Sets PLUGINS_FAIL_REASON on failure. With
# --no-build a missing image is a reason (status); without, it is built once now.
plugins_preflight() {
    local build=true env_file="$SCRIPT_DIR/.env" internal
    [[ "${1:-}" == "--no-build" ]] && build=false
    PLUGINS_FAIL_REASON=""
    internal="$(_env_compose_value INTERNAL_API_KEY "$env_file")"
    if [[ -z "$internal" || "$internal" == "changeme" ]]; then
        PLUGINS_FAIL_REASON="INTERNAL_API_KEY is unset or 'changeme' (delete the line; the next ./redamon.sh up generates it)"
        return 1
    fi
    # What the webapp refuses at runtime (run-list/route.ts, callToken.ts), refused here
    # instead, with the cause named, rather than failing every plugin call.
    local k v secret
    for k in PLUGIN_RUNNER_KEY PLUGIN_CALL_TOKEN_SECRET; do
        v="$(_env_compose_value "$k" "$env_file" | tr -d '[:space:]')"
        if [[ -z "$v" || "$v" == "changeme" ]]; then
            PLUGINS_FAIL_REASON="$k is empty or 'changeme' (delete the line; the next ./redamon.sh up generates it)"
            return 1
        fi
    done
    secret="$(_env_compose_value PLUGIN_CALL_TOKEN_SECRET "$env_file" | tr -d '[:space:]')"
    if [[ "${#secret}" -lt 32 ]]; then
        PLUGINS_FAIL_REASON="PLUGIN_CALL_TOKEN_SECRET has fewer than 32 characters (delete the line; the next ./redamon.sh up generates it)"
        return 1
    fi
    # The runner holds PLUGIN_RUNNER_KEY: a runner escape must not yield the token key.
    for k in AUTH_SECRET PLUGIN_RUNNER_KEY INTERNAL_API_KEY AGENT_WS_TICKET_SECRET; do
        if [[ "$secret" == "$(_env_compose_value "$k" "$env_file" | tr -d '[:space:]')" ]]; then
            PLUGINS_FAIL_REASON="PLUGIN_CALL_TOKEN_SECRET equals $k (delete its line; the next ./redamon.sh up generates another)"
            return 1
        fi
    done
    if ! _docker_engine_at_least "$PLUGINS_MIN_ENGINE"; then
        local have
        have="$(docker version --format '{{.Server.Version}}' 2>/dev/null)" || have=""
        PLUGINS_FAIL_REASON="Docker Engine ${have:-of unknown version} is older than $PLUGINS_MIN_ENGINE, which the plugin networks need (upgrade Docker)"
        return 1
    fi
    if ! docker image inspect "$PLUGINS_RUNNER_IMAGE" >/dev/null 2>&1; then
        if [[ "$build" == false ]]; then
            PLUGINS_FAIL_REASON="the runner image is not built yet (./redamon.sh up builds it)"
            return 1
        fi
        info "Building the plugin runner image (first time only)..."
        if ! _plugins_build_runner; then
            PLUGINS_FAIL_REASON="the plugin runner image could not be built (docker compose build plugin-runner shows why)"
            return 1
        fi
    fi
    return 0
}

# Appends the overlay to COMPOSE_FILE (every plain `docker compose` call site) and to
# PLUGINS_COMPOSE_ARGS (call sites with their own -f, which ignore COMPOSE_FILE), the way
# _gpu_compose_overlay does. Keeps an exported COMPOSE_FILE (the deploy's prod overlay).
_plugins_compose_overlay() {
    if [[ "${COMPOSE_FILE:-}" != *"$PLUGINS_OVERLAY"* ]]; then
        local base="$SCRIPT_DIR/docker-compose.yml"
        # Compose stops loading docker-compose.override.yml (dev mode) by itself once
        # COMPOSE_FILE is set, so it is listed explicitly.
        [[ -f "$SCRIPT_DIR/docker-compose.override.yml" ]] && base="$base:$SCRIPT_DIR/docker-compose.override.yml"
        export COMPOSE_FILE="${COMPOSE_FILE:-$base}:$SCRIPT_DIR/$PLUGINS_OVERLAY"
    fi
    # Relative like DEV_COMPOSE (commands run from $SCRIPT_DIR): these args are expanded
    # unquoted, and an absolute path with a space in it would split.
    PLUGINS_COMPOSE_ARGS="-f $PLUGINS_OVERLAY"
}

# Creates the plugin networks, the volume and the two containers (not started) before
# the core `up` would create them through the overlay: a daemon that refuses them (an
# exhausted address pool) then stops the command with that cause, before any core
# service is recreated, instead of failing halfway through the core `up`.
_plugins_create() {
    # shellcheck disable=SC2068
    if docker compose $@ --profile plugins up --no-start --no-deps plugin-runner plugin-gateway >/dev/null 2>&1; then
        return 0
    fi
    PLUGINS_FAIL_REASON="Docker could not create the plugin networks, volume or containers (docker compose --profile plugins up --no-start plugin-runner plugin-gateway shows why)"
    return 1
}

# Readies the platform for this run: the preflight, the plugin networks, then the overlay.
# Runs once per command, after the secrets exist and before the first `docker compose up`.
# Leading args are compose file selectors (up dev). Fails when the host cannot run it.
_plugins_prepare() {
    if [[ "$PLUGINS_READY" != true ]]; then
        if ! plugins_preflight || ! _plugins_create "$@"; then
            error "The plugin platform cannot run on this host: $PLUGINS_FAIL_REASON."
            _update_resume_hint
            return 1
        fi
        PLUGINS_READY=true
    fi
    _plugins_compose_overlay
}

# Starts the two plugin services, recreating them when the runner image was rebuilt.
# The only place that names them in an `up`, so the recreate decision lives in one
# place. Leading args are compose file selectors (up dev).
plugins_converge() {
    local recreate=()
    [[ "$PLUGINS_IMAGE_REBUILT" == true ]] && recreate=(--force-recreate)
    # shellcheck disable=SC2068
    if docker compose $@ --profile plugins up -d ${recreate[@]+"${recreate[@]}"} plugin-runner plugin-gateway; then
        return 0
    fi
    error "The plugin services did not start. See: docker compose --profile plugins logs plugin-runner"
    return 1
}

# One status line: the services' state or, when the host cannot run the platform, why.
# Read-only: builds nothing, changes nothing.
_status_plugins_report() {
    if ! plugins_preflight --no-build; then
        echo -e "  ${CYAN}PLUGINS:${NC}       ${RED}cannot run (${PLUGINS_FAIL_REASON})${NC}"
        return 0
    fi
    local runner gateway
    runner="$(docker compose --profile plugins ps -a --format '{{.Status}}' plugin-runner 2>/dev/null | head -1)"
    gateway="$(docker compose --profile plugins ps -a --format '{{.Status}}' plugin-gateway 2>/dev/null | head -1)"
    echo -e "  ${CYAN}PLUGINS:${NC}       runner: ${runner:-not running}; gateway: ${gateway:-not running}"
}

# ---------------------------------------------------------------------------
# Core plugins (README.PLUGINS.md): the updater, its overlay, ./redamon.sh core-plugin
# ---------------------------------------------------------------------------
# Unlike the plugin platform above, RedAmon runs without the updater: what fails here is a
# warning, and only Core plugins wait for it.
CORE_UPDATER_IMAGE="redamon-core-updater:latest"
CORE_UPDATER_CONTAINER="redamon-core-updater"
CORE_OVERLAY="docker-compose.core-updater.yml"
CORE_COMPOSE_ARGS=""        # its -f list, for call sites with explicit -f (up dev)
CORE_UPDATER_REBUILT=false

# The plugins the build record names. The updater writes it, one key a line.
_core_plugin_ids() {
    [[ -f "$SCRIPT_DIR/core-plugins/installed.json" ]] || return 0
    sed -n 's/^ *"id": "\([a-z][a-z0-9-]*\)",\{0,1\}$/\1/p' "$SCRIPT_DIR/core-plugins/installed.json"
}

# Appends the updater's overlay, and that of each installed plugin that has services, to
# COMPOSE_FILE and CORE_COMPOSE_ARGS, as _plugins_compose_overlay does. Called once, before any
# command that may touch Docker: a compose call without them would recreate the webapp without
# its two volumes, and take a plugin's services for orphans.
_core_compose_overlay() {
    local base="$SCRIPT_DIR/docker-compose.yml" files=("$CORE_OVERLAY") id file
    # On a server, where tooling/deploy/single-host keeps its overlay.
    local deploy="${HOME:-/nonexistent}/.redamon-deploy/docker-compose.prod.yml"
    for id in $(_core_plugin_ids); do
        [[ ! -f "$SCRIPT_DIR/core-plugins/.compose/$id.json" ]] || files+=("core-plugins/.compose/$id.json")
    done
    # A command run by hand there takes the files deploy.sh passes. Without its overlay the webapp and
    # the agent are published on every address, past the firewall, and the updater refuses to work
    # beside a file it cannot read.
    if [[ -f "$deploy" ]]; then
        base="$base:$deploy"
    elif [[ -f "$SCRIPT_DIR/docker-compose.override.yml" ]]; then
        base="$base:$SCRIPT_DIR/docker-compose.override.yml"
    fi
    export COMPOSE_FILE="${COMPOSE_FILE:-$base}"
    CORE_COMPOSE_ARGS=""
    for file in "${files[@]}"; do
        [[ ":$COMPOSE_FILE:" == *":$SCRIPT_DIR/$file:"* ]] || COMPOSE_FILE="$COMPOSE_FILE:$SCRIPT_DIR/$file"
        CORE_COMPOSE_ARGS="$CORE_COMPOSE_ARGS -f $file"
    done
}

# deploy.sh writes the agent's public address to .env. A webapp built on a server without it sends
# the browser to a port that only nginx reaches, and the chat never connects.
_deploy_env_warning() {
    [[ "$COMPOSE_FILE" == *"/.redamon-deploy/"* && -z "$(_env_knob NEXT_PUBLIC_AGENT_WS_URL)" ]] || return 0
    warn "NEXT_PUBLIC_AGENT_WS_URL is not in .env: with a webapp built now, the chat cannot connect."
    warn "  Run ./deploy.sh update on your computer, from an up-to-date checkout: it sets the address and builds again."
}

# The recon image is labelled with the build record it was built with (recon/Dockerfile).
_export_core_record() {
    [[ -z "${REDAMON_CORE_RECORD+x}" ]] || return 0
    local record="$SCRIPT_DIR/core-plugins/installed.json" sum=""
    if [[ -f "$record" ]]; then
        # macOS has shasum, not sha256sum.
        sum="$({ sha256sum "$record" 2>/dev/null || shasum -a 256 "$record" 2>/dev/null; } | cut -d' ' -f1)" || sum=""
    fi
    export REDAMON_CORE_RECORD="$sum"
}

_core_updater_build() {
    info "Building the Core plugin updater image ($CORE_UPDATER_IMAGE)..."
    if compose_build build core-updater; then
        CORE_UPDATER_REBUILT=true
        return 0
    fi
    warn "The Core plugin updater image did not build (its output above says why)."
    warn "  RedAmon runs without it, but no Core plugin can be installed or updated until it does."
    return 1
}

# What the overlay needs to know about this host.
_core_updater_env() {
    local user gid file files=() outside=()
    user="$(ls -nd "$SCRIPT_DIR" | awk '{print $3 ":" $4}')"
    # Measured in a container: on Docker Desktop the socket a container sees is not the host's.
    gid="$(docker run --rm --network none -v /var/run/docker.sock:/var/run/docker.sock --entrypoint stat \
        "$CORE_UPDATER_IMAGE" -c %g /var/run/docker.sock 2>/dev/null)" || gid=""
    if [[ ! "$gid" =~ ^[0-9]+$ ]]; then
        warn "Could not read the group of the Docker socket; the Core plugin updater was not started."
        return 1
    fi
    export REDAMON_REPO="$SCRIPT_DIR" REDAMON_COMPOSE_FILES="${COMPOSE_FILE:-}"
    export CORE_UPDATER_USER="$user" CORE_UPDATER_DOCKER_GID="$gid"
    # A deployment keeps its own compose file outside the checkout (tooling/deploy/single-host).
    # The updater must read it, or a service it recreates would lose what that file says.
    IFS=: read -ra files <<<"${COMPOSE_FILE:-}"
    for file in ${files[@]+"${files[@]}"}; do
        [[ "$file" != /* || "$file" == "$SCRIPT_DIR"/* ]] || outside+=("$file")
    done
    [[ ${#outside[@]} -eq 0 ]] || export CORE_UPDATER_OUTSIDE_FILE="${outside[0]}"
    [[ ${#outside[@]} -lt 2 ]] \
        || warn "Only one compose file outside $SCRIPT_DIR is supported: with ${#outside[@]}, no Core plugin can be installed."
    [[ ! -d "$SCRIPT_DIR/secrets" ]] || export CORE_UPDATER_MASK_SECRETS="$SCRIPT_DIR/secrets"
    [[ ! -d "$SCRIPT_DIR/redamon-private-plugins" ]] || export CORE_UPDATER_MASK_PRIVATE="$SCRIPT_DIR/redamon-private-plugins"
    [[ ! -f "$SCRIPT_DIR/.env.local" ]] || export CORE_UPDATER_MASK_ENV_LOCAL="$SCRIPT_DIR/.env.local"
}

# One run of the updater's image: the options of `docker compose run`, then `core-updater` and
# its command. The command holds the same lock as the running updater.
_core_updater_run() {
    docker compose --progress quiet run --rm --no-deps -T "$@" </dev/null
}

# What any run of the updater needs.
_core_updater_ready() {
    if [[ -L "$SCRIPT_DIR/core-plugins" ]]; then
        warn "core-plugins is a link, which the Core plugin updater refuses: put the folder itself there."
        return 1
    fi
    docker image inspect "$CORE_UPDATER_IMAGE" >/dev/null 2>&1 || _core_updater_build || return 1
    _core_updater_env
}

# Before the first `up`: also what the updater's volumes and the installed plugins need.
# A new volume takes its owner from the image of the first container that mounts it, and only the
# updater's image has these folders, so that container must not be the webapp's.
_core_updater_prepare() {
    _core_updater_ready || return 1
    _core_updater_run core-updater images && return 0
    warn "The Core plugins' own images are not all here (the message above says why)."
    return 1
}

# Before RedAmon's images are built outside an update: the generated files to which the installed
# plugins add must be made from the files these images get. An image refuses others.
_core_updater_edition() {
    [[ -n "$(_core_plugin_ids)" ]] || return 0
    _core_updater_build || true
    if _core_updater_ready && _core_updater_run core-updater edition; then
        unset REDAMON_CORE_RECORD
        _export_core_record
        return 0
    fi
    warn "The installed Core plugins' settings and schema could not be generated again (see above)."
    warn "  If an image does not build because of them: ./redamon.sh core-plugin remove <plugin id>"
}

_core_updater_off() {
    [[ "$(_env_knob REDAMON_CORE_UPDATER | tr '[:upper:]' '[:lower:]')" == "off" ]]
}

# Starts the updater, then the services of the installed Core plugins. The only place that names
# either in an `up`.
_core_updater_converge() {
    local recreate=() id services=() listed container service
    if _core_updater_off; then
        docker rm -f "$CORE_UPDATER_CONTAINER" >/dev/null 2>&1 || true
    elif [[ -n "${CORE_UPDATER_DOCKER_GID:-}" ]]; then
        [[ "$CORE_UPDATER_REBUILT" != true ]] || recreate=(--force-recreate)
        docker compose --profile core-updater up -d --no-deps ${recreate[@]+"${recreate[@]}"} core-updater \
            || warn "The Core plugin updater did not start. See: docker logs $CORE_UPDATER_CONTAINER"
    fi
    for id in $(_core_plugin_ids); do
        [[ -f "$SCRIPT_DIR/core-plugins/.compose/$id.json" ]] || continue
        if ! listed="$(docker compose -f "$SCRIPT_DIR/core-plugins/.compose/$id.json" \
            --project-directory "$SCRIPT_DIR" config --services 2>/dev/null)"; then
            warn "The services of $id could not be read from core-plugins/.compose/$id.json, so none was started."
            return 0
        fi
        # shellcheck disable=SC2206
        services+=($listed)
    done
    [[ ${#services[@]} -eq 0 ]] || docker compose up -d --no-deps "${services[@]}" \
        || warn "A service of a Core plugin did not start. See: docker compose ps -a ${services[*]}"
    # One that a plugin no longer has: compose leaves it running.
    while read -r container service; do
        [[ -z "$service" || " ${services[*]-} " == *" $service "* ]] || docker rm -f -v "$container" >/dev/null 2>&1 || true
    done < <(docker ps -a --filter label=org.redamon.core-plugin \
        --format '{{.ID}} {{.Label "com.docker.compose.service"}}' 2>/dev/null)
}

# install, update and up rebuild and recreate the services an installation does. The updater is
# stopped until they are done: asked only once, it could begin an installation a minute later.
_core_updater_hold() {
    local id rc=0
    # Set by the copy of `update` that pulled this one.
    [[ -z "${CORE_UPDATER_HELD:-}" ]] || trap _core_updater_release EXIT
    id="$(docker ps -q --filter "label=com.docker.compose.project=$(compose_project_name)" \
        --filter label=com.docker.compose.service=core-updater 2>/dev/null | head -1)" || id=""
    [[ -n "$id" ]] || return 0
    docker exec "$id" python -m core_updater busy >/dev/null 2>&1 || rc=$?
    if [[ "$rc" -eq 3 ]]; then
        error "A Core plugin is being installed or updated. Wait until it has ended, then try again."
        error "  Follow it with: docker logs -f $CORE_UPDATER_CONTAINER"
        return 1
    fi
    export CORE_UPDATER_HELD="$id"
    trap _core_updater_release EXIT
    # One that begins in this very moment is finished, or cleared away, when it starts again.
    docker stop "$id" >/dev/null 2>&1 || true
}

# At the end of the command, however it ends. _core_updater_converge has usually started it
# already, or replaced it, and then this does nothing.
_core_updater_release() {
    [[ -n "${CORE_UPDATER_HELD:-}" ]] || return 0
    # A second Ctrl-C, or the hang-up of a closed terminal, would end the start below.
    trap '' HUP INT TERM
    docker start "$CORE_UPDATER_HELD" >/dev/null 2>&1 || true
    CORE_UPDATER_HELD=""
}

_core_dev_keys_warning() {
    [[ -n "$(_env_compose_value REDAMON_CORE_DEV_KEYS | tr -d '[:space:]')" ]] || return 0
    warn "REDAMON_CORE_DEV_KEYS is set in .env: whoever holds that development key can take over this server."
    warn "  Remove the line when you are not testing a Core plugin."
}

# Read-only, as _status_plugins_report.
_status_core_plugins_report() {
    local ids state
    ids="$(_core_plugin_ids | tr '\n' ' ')"
    if _core_updater_off; then
        state="off (REDAMON_CORE_UPDATER)"
    else
        state="$(docker inspect -f '{{.State.Status}}' "$CORE_UPDATER_CONTAINER" 2>/dev/null)" || state="not running"
    fi
    echo -e "  ${CYAN}CORE PLUGINS:${NC}  ${ids:-none }updater: ${state}"
    _core_dev_keys_warning
}

_core_plugin_usage() {
    echo "Usage: ./redamon.sh core-plugin <command>"
    echo "  status                      What is installed, and which keys this server trusts"
    echo "  verify                      Check the installed plugins' files against the build record"
    echo "  apply [--allow-downgrade]   Carry out what was chosen on the Plugins page (for a server"
    echo "                              with REDAMON_CORE_UPDATER=off, or to finish one that stopped)"
    echo "  remove <plugin id>...       Remove a plugin and keep its data and its access key: installed again,"
    echo "                              it finds them (--delete-data: delete them too, after you confirm)"
    echo "  reset-clock [<plugin id>]   Forget the latest time GitHub gave, after this machine's clock"
    echo "                              was corrected backwards"
    echo "  dev-install <folder>        Install a package signed with a development key"
    echo "  dev-link <plugin folder>    Keep a copy of a plugin's webapp part in webapp/src/core-plugins/,"
    echo "                              for type checks and tests (--once: copy and stop)"
}

# A plugin developer's copy, never a link: the containers mount only webapp/, where a link to a
# folder outside it leads nowhere. Git ignores the copy, and no image build reads it.
_core_plugin_dev_link() {
    local folder="${1:-}" once="${2:-}" named id part to
    if [[ ! -f "$folder/core-plugin.json" || ( -n "$once" && "$once" != --once ) ]]; then
        error "Usage: ./redamon.sh core-plugin dev-link <the folder that holds core-plugin.json> [--once]"
        return 1
    fi
    if ! command -v rsync >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
        error "dev-link needs rsync and python3"
        return 1
    fi
    named="$(python3 -c 'import json, sys; m = json.load(open(sys.argv[1])); print(m["id"], m["webapp"])' \
        "$folder/core-plugin.json" 2>/dev/null)" || named=""
    id="${named%% *}"; part="${named#* }"
    if [[ ! "$id" =~ ^[a-z][a-z0-9-]{1,39}$ || ! -d "$folder/$part" ]]; then
        error "$folder/core-plugin.json names no webapp folder"
        return 1
    fi
    to="$SCRIPT_DIR/webapp/src/core-plugins/$id"
    mkdir -p "$to"
    rsync -a --delete "$folder/$part/" "$to/" || return 1
    success "Copied $folder/$part to webapp/src/core-plugins/$id"
    [[ "$once" != --once ]] || return 0
    info "Keeping it in step. Ctrl-C to stop."
    while sleep 1; do rsync -a --delete "$folder/$part/" "$to/" || return 1; done
}

# Asks for the confirmation of remove --delete-data, after saying what goes.
_core_plugin_confirm_deletion() {
    local id="$1" typed=""
    docker compose exec -T webapp node scripts/core-plugin-delete-data.mjs "$id" </dev/null || return 1
    warn "Nothing of this can be brought back. Export the projects you want to keep first:"
    warn "  on the Projects page, open each one and press Export."
    read -erp "Type $id to delete it: " typed || typed=""
    [[ "$typed" != "$id" ]] || return 0
    error "That is not $id. Nothing was deleted."
    return 1
}

# The webapp deletes the data, because only it reaches the database, the graph, the workspaces and
# the logs, and stages the removal. It is carried out here, with the updater stopped so that both
# do not begin it.
_core_plugin_remove_with_data() {
    local id="$1"
    _core_updater_hold || return 1
    docker compose exec -T webapp node scripts/core-plugin-delete-data.mjs "$id" "$id" </dev/null || return 1
    _core_updater_run core-updater apply && return 0
    error "$id is not completely removed (the message above says why). Its rows, graph nodes and files are"
    error "  deleted; its volumes and its access key can still be here. To finish, run"
    error "    ./redamon.sh core-plugin apply"
    error "  and if that finds nothing to do:"
    error "    ./redamon.sh core-plugin remove $id --delete-data"
    return 1
}

cmd_core_plugin() {
    local command="${1:-}"
    [[ $# -eq 0 ]] || shift
    case "$command" in
        status|verify)
            [[ $# -eq 0 ]] || { _core_plugin_usage; return 1; } ;;
        apply)
            [[ $# -eq 0 || ( $# -eq 1 && "$1" == --allow-downgrade ) ]] || { _core_plugin_usage; return 1; } ;;
        dev-install)
            if [[ $# -ne 1 || ! -f "${1:-}/catalog.json" ]]; then
                error "Usage: ./redamon.sh core-plugin dev-install <the folder that holds catalog.json>"
                return 1
            fi ;;
        remove)
            local id wrong=false
            [[ $# -gt 0 ]] || wrong=true
            for id in "$@"; do
                [[ "$id" =~ ^[a-z][a-z0-9-]{1,39}$ || ( "$id" == --delete-data && $# -eq 2 && "$1" != "$id" ) ]] || wrong=true
            done
            if [[ "$wrong" == true ]]; then
                error "Usage: ./redamon.sh core-plugin remove <plugin id>..."
                error "       ./redamon.sh core-plugin remove <plugin id> --delete-data"
                return 1
            fi
            [[ "${2:-}" != --delete-data ]] || _core_plugin_confirm_deletion "$1" || return 1 ;;
        reset-clock)
            [[ $# -le 1 ]] || { _core_plugin_usage; return 1; }
            docker compose exec -T webapp node scripts/core-plugin-reset-clock.mjs "$@" </dev/null
            return $? ;;
        dev-link)
            _core_plugin_dev_link "$@"
            return $? ;;
        ""|help|--help|-h)
            _core_plugin_usage
            return 0 ;;
        *)
            error "Unknown core-plugin command: $command"
            _core_plugin_usage
            return 1 ;;
    esac
    # A service it recreates must get the values `up` gives it.
    _kb_export_env
    _gpu_compose_overlay
    # Not _core_updater_prepare: it refuses what these commands are there to show or repair.
    _core_updater_ready || return 1
    # It has no network to ask the agent, and sees only the containers of scans.
    [[ "$command" != apply && "$command" != dev-install && "$command" != remove ]] \
        || info "This restarts RedAmon. A chat, triage or CodeFix run that is under way stops."
    local rc=0
    if [[ "$command" == dev-install ]]; then
        _core_updater_run -v "$(cd "$1" && pwd):/package:ro" core-updater dev-install /package || rc=$?
    elif [[ "$command" == remove && "${2:-}" == --delete-data ]]; then
        _core_plugin_remove_with_data "$1" || rc=$?
    else
        _core_updater_run core-updater "$command" "$@" || rc=$?
    fi
    # The webapp records it by itself too, but minutes later: the next command could undo it before that.
    [[ "$command" == status || "$command" == verify ]] \
        || docker compose exec -T webapp node scripts/core-plugin-settle.mjs </dev/null >/dev/null 2>&1 || true
    return "$rc"
}

# Compose project name (used to resolve the data-volume names). Must match
# docker compose's own derivation or ensure_db_secrets would mis-detect a fresh
# vs existing install and could regenerate a password against a live DB.
# Precedence mirrors compose: exported COMPOSE_PROJECT_NAME, then the same var in
# .env, then the sanitised working-directory basename.
compose_project_name() {
    if [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
        echo "$COMPOSE_PROJECT_NAME"
        return
    fi
    local env_file="$SCRIPT_DIR/.env"
    if [ -f "$env_file" ]; then
        local from_env
        from_env="$(_env_get COMPOSE_PROJECT_NAME "$env_file")"
        if [ -n "$from_env" ]; then
            echo "$from_env"
            return
        fi
    fi
    basename "$SCRIPT_DIR" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-'
}

# True (0) if the named docker volume for THIS project already exists.
_data_volume_exists() {
    local suffix="$1"   # e.g. postgres_data
    local project; project="$(compose_project_name)"
    docker volume inspect "${project}_${suffix}" >/dev/null 2>&1
}

# Rotate the LIVE Postgres password from <old> to <new> using the old creds.
# Returns 0 on success, non-zero on failure (wrong old password / DB down), so
# the caller can decide NOT to write .env (avoiding a split-brain). Isolated in
# its own function so the shell test harness can stub docker() around it.
_rotate_postgres_password() {
    local old="$1" new="$2"
    local user db
    user="$(_env_get POSTGRES_USER)"
    db="$(_env_get POSTGRES_DB)"
    user="${user:-redamon}"
    db="${db:-redamon}"
    docker exec -e "PGPASSWORD=${old}" redamon-postgres \
        psql -U "$user" -d "$db" -v ON_ERROR_STOP=1 \
        -c "ALTER USER \"${user}\" WITH PASSWORD '${new}';" >/dev/null 2>&1
}

# Rotate the LIVE Neo4j password from <old> to <new>. neo4j:5.26-community only
# supports the SELF-SERVICE form (ALTER CURRENT USER ... FROM ... TO ...); the
# admin form (ALTER USER neo4j SET PASSWORD) is Enterprise-only and is rejected
# on Community. On an already-initialised volume Neo4j ignores NEO4J_AUTH, so
# this cypher-shell rotation is the only effective path. Returns 0 on success.
_rotate_neo4j_password() {
    local old="$1" new="$2"
    docker exec redamon-neo4j \
        cypher-shell -u neo4j -p "$old" \
        "ALTER CURRENT USER SET PASSWORD FROM '${old}' TO '${new}';" >/dev/null 2>&1
}

# Set the GVM/OpenVAS gvmd 'admin' user's password to <new>. Unlike Postgres and
# Neo4j, gvmd's admin form needs NO old password: `gvmd --user=admin
# --new-password` resets it unconditionally, so this is naturally idempotent and
# works whether the gvmd_data volume is still on the community image's admin/admin
# default or on a value a prior run already set. Must run inside the gvmd
# container as the gvmd user. Returns 0 on success. (See ensure_gvm_secret /
# reconcile_gvm_admin_password for the two-phase generate-then-apply flow.)
_rotate_gvm_admin_password() {
    local new="$1"
    docker exec -u gvmd redamon-gvm-gvmd \
        gvmd --user=admin --new-password="$new" >/dev/null 2>&1
}

# True iff `password` authenticates against the running Neo4j.
_neo4j_auth_ok() {
    docker exec redamon-neo4j cypher-shell -u neo4j -p "$1" 'RETURN 1;' >/dev/null 2>&1
}

# S13 / #160: the password Neo4j baked into its volume at first init is the ONLY
# one that works; NEO4J_AUTH is ignored once the volume exists. A .env value that
# was hand-set (the #155 work-around) or left over from a stale volume can disagree
# with it, and ensure_db_secrets trusts a pinned .env without checking -- so the
# mismatch only surfaces LATER as a cryptic `AuthenticationRateLimit` in the recon
# pipeline. Here we VERIFY the pinned password and auto-reconcile: clear any auth
# rate-limit (repeated wrong-password attempts lock out even the correct one), then
# rotate the volume TO the .env value using a known old password. If we cannot, we
# stop with rotate-or-wipe steps instead of handing over a silently-broken stack.
# Best-effort + fail-safe: if Neo4j will not come up we return 0 (never block a start
# on this check). Returns 1 only on a confirmed, un-reconcilable mismatch.
_reconcile_neo4j_password() {
    local envpw="$1"
    [[ -z "$envpw" ]] && return 0

    # Need Neo4j running to probe. .env already carries the password so the
    # fail-closed compose `:?` resolves; start it idempotently if it is down.
    if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^redamon-neo4j$'; then
        docker compose up -d neo4j >/dev/null 2>&1 || return 0
    fi
    _kb_wait_neo4j >/dev/null 2>&1 || return 0   # cannot verify -> do not block

    _neo4j_auth_ok "$envpw" && return 0

    warn "Neo4j did not accept NEO4J_PASSWORD from .env; clearing any auth rate-limit..."
    docker restart redamon-neo4j >/dev/null 2>&1
    _kb_wait_neo4j >/dev/null 2>&1 || true
    if _neo4j_auth_ok "$envpw"; then
        success "Neo4j auth OK after clearing the rate-limit."
        return 0
    fi

    # Genuine mismatch: try known old passwords, rotate the volume to the .env value.
    local cand
    for cand in "$(_env_get NEO4J_PASSWORD_OLD)" changeme123; do
        [[ -z "$cand" ]] && continue
        if _neo4j_auth_ok "$cand"; then
            info "Neo4j volume password differs from .env; rotating it to match .env..."
            if _rotate_neo4j_password "$cand" "$envpw" && _neo4j_auth_ok "$envpw"; then
                success "Reconciled: Neo4j now uses NEO4J_PASSWORD from .env."
                return 0
            fi
        fi
    done
    return 1
}

# Harden the datastore passwords (STRIDE S13/S1). The passwords are baked into
# the postgres/neo4j data volumes at FIRST init, so on a FRESH install (volume
# absent) we auto-generate before the volume is created. On an EXISTING install
# still on the compose default we now ROTATE in place: ALTER the live DB with the
# old (default) creds FIRST, and only on success write the new value to .env, so
# .env and the volume never disagree. If the ALTER fails we fall back to the old
# warn-only behaviour (fail-safe: never a locked-out DB).
# Uses url/shell-safe hex so DATABASE_URL and NEO4J_AUTH need no escaping.
# S13: rotation ALTERs the LIVE DB, so the DB container must be RUNNING. On a
# STOPPED default-cred stack (the reboot -> `up` path, or `down && update`) the DB
# is down AND the fail-closed compose `${VAR:?}` refuses to start it because .env
# has no password yet -- a chicken-and-egg that would abort `up`/`update`/`dev`
# with a cryptic "required variable ... is missing a value". This brings the
# needed DB(s) up with their OLD default creds (exported ONLY for this one call so
# the `:?` interpolation resolves; an already-initialised volume ignores the
# value), so the subsequent ALTER can run and ensure_db_secrets can pin the new
# value. Best-effort: on any failure ensure_db_secrets falls back to warn-only.
_start_dbs_for_rotation_if_needed() {
    local env_file="$SCRIPT_DIR/.env"
    local svcs=() need=false
    if ! grep -q '^POSTGRES_PASSWORD=' "$env_file" 2>/dev/null \
         && _data_volume_exists postgres_data \
         && ! docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^redamon-postgres$'; then
        svcs+=(postgres); need=true
    fi
    if ! grep -q '^NEO4J_PASSWORD=' "$env_file" 2>/dev/null \
         && _data_volume_exists neo4j_data \
         && ! docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^redamon-neo4j$'; then
        svcs+=(neo4j); need=true
    fi
    [[ "$need" == false ]] && return 0

    info "Starting ${svcs[*]} on current default creds so S13 can rotate the password..."
    # compose interpolates the WHOLE file, so BOTH `:?` vars must resolve even to
    # start one service; supply both defaults for this single command only. These
    # match the compose defaults and the `specs` below; an init'd volume ignores
    # them, so the container comes up on the volume's real (default) password.
    if ! POSTGRES_PASSWORD=redamon_secret NEO4J_PASSWORD=changeme123 \
            docker compose up -d "${svcs[@]}" >/dev/null 2>&1; then
        warn "Could not start ${svcs[*]} for rotation; falling back to warn-only fail-safe."
        return 0
    fi
    local c waited
    for c in "${svcs[@]}"; do
        waited=0
        while [[ $waited -lt 60 ]]; do
            [[ "$(docker inspect --format='{{.State.Health.Status}}' "redamon-$c" 2>/dev/null || echo x)" == "healthy" ]] && break
            sleep 2; waited=$((waited + 2))
        done
    done
}

ensure_db_secrets() {
    local env_file="$SCRIPT_DIR/.env"
    touch "$env_file"

    # If a default-cred volume needs rotating but its DB is down, bring it up
    # first (see helper) so the live ALTER below can run. No-op on fresh installs
    # (no volume) and on already-pinned / already-running stacks.
    _start_dbs_for_rotation_if_needed

    # (var, volume suffix, compose default, rotate-fn) tuples.
    local specs=(
        "POSTGRES_PASSWORD:postgres_data:redamon_secret:_rotate_postgres_password"
        "NEO4J_PASSWORD:neo4j_data:changeme123:_rotate_neo4j_password"
    )

    local project; project="$(compose_project_name)"
    local spec var suffix default rotate_fn old new
    # Vars we could NOT establish because a data volume exists but rotation off
    # the default failed. Collected here so we can STOP with one actionable
    # message instead of silently leaving .env without a password (#155).
    local -a unresolved=()
    for spec in "${specs[@]}"; do
        var="$(echo "$spec" | cut -d: -f1)"
        suffix="$(echo "$spec" | cut -d: -f2)"
        default="$(echo "$spec" | cut -d: -f3)"
        rotate_fn="$(echo "$spec" | cut -d: -f4)"

        # Operator/prior-run already pinned it in .env. Respect the value, but for
        # Neo4j VERIFY it actually matches the volume and reconcile if not (#160): a
        # hand-set password that disagrees with the baked-in volume password
        # otherwise fails later with a cryptic AuthenticationRateLimit. On a
        # confirmed, un-reconcilable mismatch, fall through to the actionable stop.
        if grep -q "^${var}=" "$env_file" 2>/dev/null; then
            if [[ "$var" == "NEO4J_PASSWORD" ]] && _data_volume_exists "$suffix" \
               && ! _reconcile_neo4j_password "$(_env_get NEO4J_PASSWORD)"; then
                unresolved+=("${var}=${project}_${suffix}")
            fi
            continue
        fi

        if _data_volume_exists "$suffix"; then
            # Existing DB, initialised with the weak compose default. Rotate the
            # LIVE password using the old default, THEN write the new .env value.
            old="$default"
            new="$(openssl rand -hex 24)"
            info "Rotating ${var} on the existing ${suffix} volume (off the default '${default}')..."
            if "$rotate_fn" "$old" "$new"; then
                echo "${var}=${new}" >> "$env_file"
                info "Rotated ${var} on the live database and pinned it in .env."
            else
                # Rotation failed: DO NOT write .env (a mismatch would lock out
                # consumers / split-brain). But we also must NOT leave .env
                # without the value and press on — the fail-closed compose
                # `${VAR:?}` guard would then abort a later `up`/`update` with a
                # cryptic interpolation error (issue #155). Record it and stop
                # loudly below with remediation steps. The volume is untouched.
                warn "${var} rotation FAILED (wrong old password, or the database is not up)."
                unresolved+=("${var}=${project}_${suffix}")
            fi
        else
            # Fresh install — generate before the DB volume is created so it
            # initialises with the strong value across all consumers.
            echo "${var}=$(openssl rand -hex 24)" >> "$env_file"
            info "Generated strong ${var} (fresh install)"
        fi
    done

    # #155: at least one required DB password could not be set because a stale
    # data volume exists that we could not rotate off the compose default. This
    # is common on re-clone / re-install over Docker volumes that survive repo
    # deletion (e.g. WSL2 + Docker Desktop). Stop here with concrete remediation
    # rather than hand the operator an unstartable stack + a cryptic compose
    # error. Nothing has been destroyed; the volumes are left exactly as they are.
    if (( ${#unresolved[@]} > 0 )); then
        local u vols=() var_names=()
        for u in "${unresolved[@]}"; do
            var_names+=("${u%%=*}")
            vols+=("${u#*=}")
        done
        error "Cannot configure the database password(s): ${var_names[*]}"
        error "A data volume already exists for each, but it was not initialised"
        error "with RedAmon's default credentials, so the password could not be set"
        error "automatically. RedAmon will not start without these (STRIDE S13)."
        echo "" >&2
        echo "  Leftover volume(s): ${vols[*]}" >&2
        echo "" >&2
        echo "  Choose ONE fix, then re-run the same command:" >&2
        echo "" >&2
        echo "  A) The data is disposable (fresh setup / leftover from a prior run)." >&2
        echo "     Remove the stale volume(s) so RedAmon can re-initialise cleanly:" >&2
        echo "         docker volume rm ${vols[*]}" >&2
        echo "" >&2
        echo "  B) You need the data in those volumes: pin each volume's CURRENT" >&2
        echo "     password explicitly in .env (RedAmon then respects it as-is):" >&2
        local vn
        for vn in "${var_names[@]}"; do
            echo "         echo '${vn}=<the volume's existing password>' >> .env" >&2
        done
        echo "" >&2
        exit 1
    fi
}

# GVM/OpenVAS admin credential (STRIDE S13, parity with ensure_db_secrets). The
# community gvmd image auto-creates the 'admin' user with the weak admin/admin
# default on first boot and exposes NO env var to preset it — so, exactly like an
# already-initialised Neo4j volume, the ONLY effective path is to let it boot on
# the default and then rotate. This half runs PRE-`up`: it generates a strong
# GVM_PASSWORD and pins it in .env so the recon-orchestrator (which reads
# GVM_PASSWORD to spawn GVM scan containers, docker-compose.yml) gets the strong
# value the moment it starts; reconcile_gvm_admin_password() applies the same
# value to the live gvmd 'admin' user once gvmd is healthy (POST-`up`). Only acts
# when GVM is enabled; an operator-pinned GVM_PASSWORD is respected. Best-effort:
# a GVM hiccup must never block a core install, so this only ever appends a line.
ensure_gvm_secret() {
    is_gvm_enabled || return 0
    local env_file="$SCRIPT_DIR/.env"
    touch "$env_file"
    if ! grep -q '^GVM_PASSWORD=' "$env_file" 2>/dev/null; then
        echo "GVM_PASSWORD=$(openssl rand -hex 24)" >> "$env_file"
        info "Generated strong GVM_PASSWORD (GVM/OpenVAS admin)"
    fi
}

# POST-`up`: bring the live gvmd 'admin' user in line with GVM_PASSWORD from .env.
# gvmd creates 'admin' only after it boots (and only on a FRESH gvmd_data volume
# is it the admin/admin default), so unlike the DB rotations this cannot run
# pre-`up`; it waits for gvmd's healthcheck, then unconditionally sets the
# password (see _rotate_gvm_admin_password — idempotent, needs no old password).
# Was the deploy-only, print-but-don't-persist gap that left the orchestrator on
# admin/admin while gvmd's password had moved, so every GVM scan failed to
# authenticate. Best-effort + fail-safe: warns and returns 0 (never aborts the
# install) if gvmd never turns healthy or the reset keeps failing, so the core
# stack is never held hostage to GVM. Only acts when GVM is enabled and .env pins
# a GVM_PASSWORD (ensure_gvm_secret guarantees the latter on a --gvm run).
reconcile_gvm_admin_password() {
    is_gvm_enabled || return 0
    local pw; pw="$(_env_get GVM_PASSWORD)"
    [[ -z "$pw" ]] && return 0

    # admin is created early in boot (long before the ~30 min feed sync), so a
    # healthy gvmd is enough — no need to wait out the feeds.
    local waited=0 max=180
    while [[ $waited -lt $max ]]; do
        [[ "$(docker inspect --format='{{.State.Health.Status}}' redamon-gvm-gvmd 2>/dev/null || echo x)" == "healthy" ]] && break
        sleep 2; waited=$((waited + 2))
    done
    if [[ "$(docker inspect --format='{{.State.Health.Status}}' redamon-gvm-gvmd 2>/dev/null || echo x)" != "healthy" ]]; then
        warn "gvmd not healthy yet; GVM admin password not applied from .env."
        warn "Apply later: docker compose exec -u gvmd gvmd gvmd --user=admin --new-password=\"\$(grep '^GVM_PASSWORD=' .env | cut -d= -f2-)\""
        return 0
    fi

    # Even a 'healthy' gvmd can reject the first manage call while its Postgres
    # connection warms up; a short retry covers that window.
    local attempt
    for attempt in 1 2 3 4 5; do
        if _rotate_gvm_admin_password "$pw"; then
            success "GVM admin password set from .env (gvmd 'admin' no longer admin/admin)."
            return 0
        fi
        sleep 3
    done
    warn "Could not set the GVM admin password automatically (gvmd busy)."
    warn "Apply later: docker compose exec -u gvmd gvmd gvmd --user=admin --new-password=\"\$(grep '^GVM_PASSWORD=' .env | cut -d= -f2-)\""
    return 0
}

# S11: minimum admin-password length enforced at creation and reset, plus bcrypt's
# byte bound: create-admin.mjs and reset-password.mjs refuse a longer password, and
# checking it here asks again instead of ending the install at ensure_admin.
MIN_ADMIN_PASSWORD_LEN=12
MAX_ADMIN_PASSWORD_BYTES=72
_password_strong_enough() {
    local pw="$1"
    [[ ${#pw} -ge $MIN_ADMIN_PASSWORD_LEN ]]
}
_password_fits_bcrypt() {
    [[ $(printf '%s' "$1" | LC_ALL=C wc -c) -le $MAX_ADMIN_PASSWORD_BYTES ]]
}

# Poll the webapp health endpoint until it answers. Returns 0 once healthy, 1 if
# it never came up within the budget. Default ~3 min (90 * 2s): a heavy first
# boot (--gvm starts the OpenVAS/gvmd feed-sync alongside the webapp and can
# saturate a small VM's CPU/IO for a while) legitimately needs longer than the
# old 60s, which was silently skipping admin creation (issue #156).
_wait_for_webapp() {
    local retries=0 max="${1:-90}"
    while ! docker compose exec -T webapp wget -q --spider http://127.0.0.1:3000/api/health 2>/dev/null; do
        retries=$((retries + 1))
        [[ $retries -ge $max ]] && return 1
        sleep 2
    done
    return 0
}

# True (0) if at least one admin (role=admin with a password) exists.
_admin_exists() {
    local has_admin
    has_admin=$(docker compose exec -T webapp node scripts/check-admin.mjs 2>/dev/null | tr -d '[:space:]')
    [[ -n "$has_admin" && "$has_admin" != "0" ]]
}

# Collect the admin details and upsert via create-admin.mjs. Non-interactive when
# ADMIN_NAME/ADMIN_EMAIL/ADMIN_PASSWORD are all present in the environment (mirrors
# the single-host deploy path); otherwise prompts on the controlling terminal.
# create-admin.mjs: a new email adds an admin; an existing admin's email resets
# its password and revokes its MCP tokens (the unchanged password changes
# nothing), so re-running is safe; a member's email is refused (exit 3) unless
# FORCE_PROMOTE=1 is set, which is passed through to promote it on purpose.
_prompt_and_create_admin() {
    local a_name="${ADMIN_NAME:-}" a_email="${ADMIN_EMAIL:-}" a_pass="${ADMIN_PASSWORD:-}" a_pass2=""
    if [[ -n "$a_name" && -n "$a_email" && -n "$a_pass" ]]; then
        info "Using ADMIN_NAME / ADMIN_EMAIL / ADMIN_PASSWORD from the environment (non-interactive)."
        # S11: enforce the minimum password length here too.
        if ! _password_strong_enough "$a_pass"; then
            error "ADMIN_PASSWORD too short (minimum ${MIN_ADMIN_PASSWORD_LEN} characters)."
            exit 1
        fi
        if ! _password_fits_bcrypt "$a_pass"; then
            error "ADMIN_PASSWORD too long (maximum ${MAX_ADMIN_PASSWORD_BYTES} bytes)."
            exit 1
        fi
    else
        # -e on every prompt (issue #210): readline turns an arrow key, pressed
        # early or to fix a typo, into line editing. Without it the raw escape
        # bytes land in the value, and an email or a password holding them
        # never matches at the browser login.
        read -erp "  Admin name: " a_name </dev/tty
        read -erp "  Admin email: " a_email </dev/tty
        while true; do
            read -esrp "  Admin password: " a_pass </dev/tty
            echo ""
            read -esrp "  Confirm password: " a_pass2 </dev/tty
            echo ""
            if [[ "$a_pass" != "$a_pass2" ]]; then
                warn "Passwords do not match. Try again."
                continue
            fi
            # S11: reject a weak admin password (min length) instead of warning.
            if ! _password_strong_enough "$a_pass"; then
                warn "Password too short (minimum ${MIN_ADMIN_PASSWORD_LEN} characters). Try again."
                continue
            fi
            if ! _password_fits_bcrypt "$a_pass"; then
                warn "Password too long (maximum ${MAX_ADMIN_PASSWORD_BYTES} bytes). Try again."
                continue
            fi
            break
        done
    fi
    local -a exec_env=(-e "ADMIN_NAME=$a_name" -e "ADMIN_EMAIL=$a_email" -e "ADMIN_PASSWORD=$a_pass")
    if [[ -n "${FORCE_PROMOTE:-}" ]]; then
        exec_env+=(-e "FORCE_PROMOTE=$FORCE_PROMOTE")
    fi
    # Captured, not left to `set -e`: ensure_admin runs this inside install/update/up,
    # and a refused promotion must not end them.
    local rc=0
    docker compose exec -T "${exec_env[@]}" webapp node scripts/create-admin.mjs || rc=$?
    if [[ $rc -eq 3 ]]; then
        warn "No admin was created: ${a_email} belongs to an existing member account."
        warn "To make that member an admin, re-run: FORCE_PROMOTE=1 ./redamon.sh create-admin"
        echo ""
        return 0
    elif [[ $rc -ne 0 ]]; then
        error "create-admin.mjs failed (exit $rc)."
        exit "$rc"
    fi
    success "Admin user ready."
    echo ""
}

ensure_admin() {
    if ! _wait_for_webapp; then
        # Do NOT dead-end: point the operator at the standalone recovery command
        # so a slow first boot never leaves them unable to log in (issue #156).
        warn "Webapp is not responding yet -- skipping the automatic admin setup."
        warn "Once it is up (check './redamon.sh status'), create the admin with:"
        warn "    ./redamon.sh create-admin"
        return
    fi

    if ! _admin_exists; then
        echo ""
        warn "No admin user found. Let's create one."
        echo ""
        _prompt_and_create_admin
    fi
}

# The identity switch read as the webapp reads it (webapp/src/lib/authz/flags.ts):
# true, 1 or yes, in any case, is on; anything else is off. From the app .env, where
# the operator sets it (deploy.sh forwards no RBAC_* key). Read as compose reads it,
# not with _env_get: the LAST line wins and an inline " # comment" is dropped. Since
# ensure_auth_secrets writes the key as false, an operator who appends a =true line
# below it runs the webapp with identity on, and the Root check must agree.
_rbac_identity_on() {
    local v="" env_file="$SCRIPT_DIR/.env"
    [[ -f "$env_file" ]] && v="$(grep -E '^RBAC_IDENTITY_ENABLED=' "$env_file" 2>/dev/null | tail -1 | cut -d= -f2-)"
    v="$(printf '%s' "$v" | sed -E 's/[[:space:]]+#.*$//' | tr -d "[:space:]\"'" | tr '[:upper:]' '[:lower:]')"
    [[ "$v" == true || "$v" == 1 || "$v" == yes ]]
}

# set-root.mjs confirms the account when it is already Root, else moves Root to it.
# Never fatal: the update is done by the time this runs.
_set_root_from_update() {
    local rc=0
    docker compose exec -T -e "ROOT_EMAIL=$1" webapp node scripts/set-root.mjs </dev/null || rc=$?
    if [[ $rc -ne 0 ]]; then
        warn "Root was not changed (set-root.mjs exit $rc). Retry with: ./redamon.sh set-root $1"
    fi
}

# After ensure_admin in `update`: confirm the Root the webapp chose at boot (the
# oldest admin with a password), which has Root's protections but none of its powers
# until the host confirms it. The only admin with a password is confirmed; with
# several, a terminal lists them to confirm or choose; a deploy or CI run uses
# ADMIN_EMAIL (the environment first, as _prompt_and_create_admin reads it: deploy.sh
# exports deploy.env and never writes it to the app .env; then .env) when it names one
# of them, else keeps the choice and says how to change it. With no Root chosen yet
# nothing is assigned without an explicit choice. Never fatal, never reads stdin
# outside a terminal (the single-host deploy pipes its remote script into the shell).
_confirm_root() {
    if ! _rbac_identity_on; then
        info "Root: not checked by this update (RBAC_IDENTITY_ENABLED is off in .env)."
        return 0
    fi
    local out rc=0
    out="$(docker compose exec -T webapp node scripts/check-root.mjs --lines </dev/null 2>/dev/null)" || rc=$?
    if [[ $rc -ne 0 ]]; then
        warn "Root check did not run (exit $rc); the update itself does not depend on it."
        return 0
    fi
    local kind a b root="" state="" proposal="" pick="" cand
    local -a cands=()
    while IFS=$'\t' read -r kind a b _; do
        case "$kind" in
            root) root="$a"; state="$b" ;;
            candidate) cands+=("$a") ;;
        esac
    done <<<"$out"

    if [[ -n "$root" && "$state" == confirmed ]]; then
        info "Root: $root (confirmed)."
        return 0
    fi
    if [[ ${#cands[@]} -eq 0 ]]; then
        warn "This instance has no Root: no admin has a password. Create one with: ./redamon.sh create-admin"
        return 0
    fi
    for cand in "${cands[@]}"; do
        [[ "$cand" == "$root" ]] && proposal="$root"
    done
    if [[ -n "$proposal" && ${#cands[@]} -eq 1 ]]; then
        info "Root: $proposal, the only admin with a password; confirming it."
        _set_root_from_update "$proposal"
        return 0
    fi

    if [[ -n "$proposal" ]]; then
        info "Root: $proposal was chosen automatically and is not confirmed yet."
    elif [[ -n "$root" ]]; then
        warn "Root: $root is not an admin with a password any more."
    else
        info "No Root is chosen yet."
    fi
    if [[ -t 0 && -t 1 ]]; then
        local i answer ask
        echo "  Admins who can be Root (oldest first):"
        for i in "${!cands[@]}"; do
            if [[ "${cands[$i]}" == "$proposal" ]]; then
                echo "    $((i + 1))) ${cands[$i]}  (chosen automatically, not confirmed)"
            else
                echo "    $((i + 1))) ${cands[$i]}"
            fi
        done
        info "Choosing another admin signs it and the current Root out and revokes its MCP tokens."
        if [[ -n "$proposal" ]]; then
            ask="  Enter = confirm $proposal, a number = choose that admin, n = decide later: "
        else
            ask="  A number = choose that admin, n = decide later: "
        fi
        while true; do
            read -erp "$ask" answer || answer=n
            if [[ -z "$answer" && -n "$proposal" ]]; then
                pick="$proposal"; break
            elif [[ "$answer" =~ ^[Nn] ]]; then
                break
            elif [[ "$answer" =~ ^[0-9]+$ ]] && (( 10#$answer >= 1 && 10#$answer <= ${#cands[@]} )); then
                pick="${cands[$((10#$answer - 1))]}"; break
            fi
            warn "Type a number from 1 to ${#cands[@]}${proposal:+, Enter to confirm} or n."
        done
    else
        local want want_lc
        want="${ADMIN_EMAIL:-$(_env_get ADMIN_EMAIL)}"
        want_lc="$(printf '%s' "$want" | tr '[:upper:]' '[:lower:]')"
        for cand in "${cands[@]}"; do
            if [[ -n "$want" && "$(printf '%s' "$cand" | tr '[:upper:]' '[:lower:]')" == "$want_lc" ]]; then
                pick="$cand"
            fi
        done
        if [[ -n "$pick" ]]; then
            info "Root: ADMIN_EMAIL names $pick."
        elif [[ -n "$want" ]]; then
            warn "ADMIN_EMAIL ($want) is not an admin with a password; Root is left as it is."
        fi
    fi
    if [[ -z "$pick" ]]; then
        info "To confirm or choose Root: ./redamon.sh set-root <email> (a non-interactive update uses ADMIN_EMAIL when it names an admin)."
        return 0
    fi
    _set_root_from_update "$pick"
}

# Standalone admin (re)creation — the reliable path when the automatic prompt was
# skipped (slow first boot) or the admin password was lost. Safe to re-run: an
# admin's email resets its password, a new email adds an admin, and a member's
# email is refused unless FORCE_PROMOTE=1.
cmd_create_admin() {
    print_banner
    check_prerequisites
    if ! _wait_for_webapp 150; then   # ~5 min: this is an explicit, user-driven call
        error "Webapp is not responding at $(_webapp_url)/api/health."
        error "Start the stack first ('./redamon.sh up'), then re-run './redamon.sh create-admin'."
        exit 1
    fi
    if _admin_exists; then
        warn "An admin user already exists."
        warn "Continuing will ADD a new admin, or RESET the password (and revoke the MCP tokens) if you reuse an existing admin's email."
    else
        info "No admin user found yet — let's create one."
    fi
    info "A member's email is refused; to promote that member on purpose, run: FORCE_PROMOTE=1 ./redamon.sh create-admin"
    echo ""
    _prompt_and_create_admin
}

# Break-glass: make an account the instance's confirmed Root (set-root.mjs). Works
# with the identity switch off too, so the choice is ready when it is turned on.
cmd_set_root() {
    local email="${1:-}"
    if [[ -z "$email" ]]; then
        error "Usage: ./redamon.sh set-root <email>"
        exit 1
    fi
    print_banner
    check_prerequisites
    if ! _wait_for_webapp 150; then
        error "Webapp is not responding at $(_webapp_url)/api/health."
        error "Start the stack first ('./redamon.sh up'), then re-run './redamon.sh set-root $email'."
        exit 1
    fi
    if ! _rbac_identity_on; then
        info "RBAC_IDENTITY_ENABLED is off in .env: Root is recorded now and takes effect once it is on."
    fi
    info "Moving Root to $email signs it and the previous Root out and revokes its MCP tokens; confirming the current Root changes nothing else."
    local rc=0
    docker compose exec -T -e "ROOT_EMAIL=$email" webapp node scripts/set-root.mjs </dev/null || rc=$?
    [[ $rc -eq 0 ]] || exit "$rc"
}

cmd_reset_password() {
    echo ""
    read -erp "  User email: " EMAIL </dev/tty
    read -esrp "  New password: " NEW_PASS </dev/tty
    echo ""
    read -esrp "  Confirm password: " CONFIRM </dev/tty
    echo ""

    if [[ "$NEW_PASS" != "$CONFIRM" ]]; then
        error "Passwords do not match."
        exit 1
    fi

    # S11: enforce a minimum password strength on reset too.
    if ! _password_strong_enough "$NEW_PASS"; then
        error "Password too short (minimum ${MIN_ADMIN_PASSWORD_LEN} characters)."
        exit 1
    fi
    if ! _password_fits_bcrypt "$NEW_PASS"; then
        error "Password too long (maximum ${MAX_ADMIN_PASSWORD_BYTES} bytes)."
        exit 1
    fi

    docker compose exec -T \
        -e "RESET_EMAIL=$EMAIL" \
        -e "RESET_PASSWORD=$NEW_PASS" \
        webapp node scripts/reset-password.mjs
    success "Password updated."
    echo ""
}

# Wipe the orchestrator-spawned, non-compose-managed containers (AI Attack Surface
# scan containers + the on-demand local LLM). Safe to call anytime — a no-op when
# none are present. Must run BEFORE `compose down --volumes` so the local-llm
# container releases the models volume and it can actually be removed.
# With --stop-sandboxes (down, clean) the per-user Kali sandboxes are stopped, not
# removed: the orchestrator's next start adopts nothing that exited and removes it,
# holding its reverse-shell pool port for its person (KALI_SANDBOX_PORT_HOLD_HOURS),
# so a late callback never reaches whoever starts next. purge removes them.
remove_spawned_containers() {
    local ids sandboxes keep_sandboxes=0
    [[ "${1:-}" == "--stop-sandboxes" ]] && keep_sandboxes=1
    ids=$(docker ps -aq "${SPAWNED_CONTAINER_NAME_FILTERS[@]}" 2>/dev/null || true)
    # A separate call: docker ps ANDs a label filter with the name filters.
    sandboxes=$(docker ps -aq "${_SANDBOX_LABEL_FILTERS[@]}" --filter "$(_sandbox_owner_filter)" 2>/dev/null || true)
    if [[ -n "$ids" ]]; then
        info "Removing orchestrator-spawned AI containers (scan + local LLM)..."
        # shellcheck disable=SC2086
        docker rm -f $ids >/dev/null 2>&1 || true
    fi
    if [[ -n "$sandboxes" && $keep_sandboxes -eq 1 ]]; then
        info "Stopping per-user Kali sandboxes..."
        # shellcheck disable=SC2086
        docker stop -t 10 $sandboxes >/dev/null 2>&1 || true
    elif [[ -n "$sandboxes" ]]; then
        info "Removing per-user Kali sandboxes..."
        # shellcheck disable=SC2086
        docker rm -f $sandboxes >/dev/null 2>&1 || true
    fi
}

# Asks the running orchestrator to stop every sandbox (reason "operator"): it holds
# each one's pool port for its person and removes the sandbox networks. Best effort,
# bounded; what it leaves (no key, the orchestrator down or slow) is stopped by
# remove_spawned_containers --stop-sandboxes and held at the next adoption.
_sandbox_stop_all_post() {
    local env_file="$SCRIPT_DIR/.env" okey="" port=""
    okey="$(_env_get ORCHESTRATOR_API_KEY "$env_file")"
    port="$(_env_get RECON_ORCH_PORT "$env_file")"
    port="${port:-8010}"
    [ -z "$okey" ] && return 1
    docker ps -q "${_SANDBOX_LABEL_FILTERS[@]}" --filter "$(_sandbox_owner_filter)" 2>/dev/null | grep -q . || return 0
    info "Stopping per-user Kali sandboxes through the orchestrator..."
    curl -fsS --max-time 60 -X POST "http://127.0.0.1:${port}/sandboxes/stop-all" \
        -H "X-Orchestrator-Key: ${okey}" -H 'Content-Type: application/json' \
        -d '{"reason":"operator"}' -o /dev/null 2>/dev/null
}

# Per-user Kali sandboxes and their networks carry the label redamon.sandbox=1
# and the owner label redamon.sandbox.owner=<compose project> the orchestrator
# writes (recon_orchestrator/sandbox_manager.py, LABEL_OWNER): another RedAmon
# stack on the same daemon (a test stack) keeps its own.
_SANDBOX_LABEL_FILTERS=(--filter label=redamon.sandbox=1)
_sandbox_owner_filter() {
    printf 'label=redamon.sandbox.owner=%s' "$(compose_project_name)"
}

# Per-user Kali sandbox networks (one per person and view) and the nuclei
# templates volume they mount, all made at runtime by the orchestrator, so
# `compose down` never removes them; the volume's name has no <project>_ prefix,
# so purge's volume sweep misses it. Run after the sandboxes are gone; an
# endpoint still attached (a lab an operator connected) is disconnected first.
_purge_kali_sandbox_resources() {
    local net ep
    for net in $(docker network ls -q "${_SANDBOX_LABEL_FILTERS[@]}" --filter "$(_sandbox_owner_filter)" 2>/dev/null || true); do
        for ep in $(docker network inspect -f '{{range $id, $c := .Containers}}{{$id}} {{end}}' "$net" 2>/dev/null || true); do
            docker network disconnect -f "$net" "$ep" >/dev/null 2>&1 || true
        done
        docker network rm "$net" >/dev/null 2>&1 || true
    done
    docker volume rm redamon-kali-nuclei-templates >/dev/null 2>&1 || true
}

# What the sandboxes left in mcp/output: every person's output folder (their Kali
# tools' output, possibly target data), the per-view custom templates copies and the
# reverse-shell port holds, which would keep pool ports from new people for a day
# after a reinstall. The orchestrator made them as root, so a plain rm may fail.
_purge_kali_sandbox_output() {
    local out="$SCRIPT_DIR/mcp/output"
    local paths=("$out/users" "$out/templates" "$out/.sandbox-port-holds.json" "$out/.sandbox-port-holds.json.prev")
    if ! rm -rf -- "${paths[@]}" 2>/dev/null; then
        warn "Root-owned Kali sandbox output detected, elevating with sudo..."
        sudo rm -rf -- "${paths[@]}" \
            || warn "Could not remove the Kali sandbox output; remove it manually: sudo rm -rf ${paths[*]}"
    fi
}

# The logs root: every project's saved scan, agent, Triage and CodeFix logs (target
# data among them). The writers give their files to the folder's owner, but a refused
# chown (rootless Docker, Docker Desktop) leaves them root-owned, so a plain rm may fail.
_purge_logs() {
    local logs="$SCRIPT_DIR/logs"
    [[ -e "$logs" ]] || return 0
    if ! rm -rf -- "$logs" 2>/dev/null; then
        warn "Root-owned logs detected, elevating with sudo..."
        sudo rm -rf -- "$logs" \
            || warn "Could not remove the logs; remove them manually: sudo rm -rf $logs"
    fi
}

# The third-party tool images recon/entrypoint.sh pre-pulls (its IMAGES array),
# one per line, read from that file so the list removed here is the list pulled.
_recon_tool_images() {
    local img
    while IFS= read -r img; do
        if [[ -n "$img" && "$img" != redamon-* ]]; then printf '%s\n' "$img"; fi
    done < <(sed -n '/^IMAGES=(/,/^)/s/^[[:space:]]*"\([^"]*\)".*/\1/p' "$SCRIPT_DIR/recon/entrypoint.sh")
}

# Every local reference to an image whose repository matches the regex $1:
# repo:tag, or repo@digest for an image pulled by digest only, which Docker lists
# with the tag <none> (compose pulls every pinned `name:tag@sha256:` that way).
_image_refs_matching() {
    docker images --digests --format '{{.Repository}} {{.Tag}} {{.Digest}}' \
        | awk -v re="$1" '$1 ~ re {
              if ($2 != "<none>") print $1 ":" $2
              else if ($3 != "<none>") print $1 "@" $3
          }' \
        | sort -u
}

# The tags _protect_pinned_images added, on whatever repository.
_pinned_tag_refs() {
    docker images --format '{{.Repository}} {{.Tag}}' 2>/dev/null \
        | awk -v t="$PINNED_IMAGE_TAG" '$2 == t {print $1 ":" $2}' \
        | sort -u
}

# The locally built images, the Greenbone images, the recon tool images
# recon/entrypoint.sh pulls, the on-demand Ollama image the orchestrator
# pulls for the AI Attack Surface judge, and every redamon-pinned tag: on the
# classic store `docker rmi repo@digest` only untags while that tag names the
# image. `docker rmi` runs here, not under xargs, so a test's `docker` stub is
# the one called.
remove_redamon_images() {
    local img
    while IFS= read -r img; do
        docker rmi "$img" 2>/dev/null || true
    done < <(_image_refs_matching '^redamon-'
             _image_refs_matching '^registry\.community\.greenbone\.net/'
             _recon_tool_images
             printf '%s\n' "$LOCAL_LLM_IMAGE"
             _pinned_tag_refs)
}

# A pull error the same pull will hit again: the registry no longer serves the image,
# or refuses it. Retrying one only adds minutes before the same failure (#271).
_pull_error_is_permanent() {
    grep -qiE 'not found|manifest unknown|denied|unauthorized|does not exist' <<< "$1"
}

# Returns 1, never exits, when an image could not be pulled: GVM comes from a registry
# RedAmon does not control, and its callers still start the core services without it.
pull_gvm_images() {
    # GVM images are large (~250MB each) and can fail with "unexpected EOF"
    # due to a known Docker+Go 1.24 bug (moby/moby#49513) and Greenbone
    # registry instability. Pull individually, retrying an error that can pass.
    local max_retries=5 svc
    local gvm_services
    gvm_services=$(docker compose config --services 2>/dev/null | grep '^gvm-')

    if [[ -z "$gvm_services" ]]; then
        return 0
    fi

    # Skip pull if all GVM images already exist locally (pass force=true to override)
    local force="${1:-false}"
    if [[ "$force" != "true" ]]; then
        local need_pull=false
        local compose_json
        compose_json=$(docker compose config --format json 2>/dev/null)
        for svc in $gvm_services gvmd; do
            local img
            img=$(echo "$compose_json" | jq -r ".services.\"$svc\".image // empty")
            if [[ -n "$img" ]] && ! docker image inspect "$img" &>/dev/null; then
                need_pull=true
                break
            fi
        done
        if [[ "$need_pull" == "false" ]]; then
            info "GVM images already present locally, skipping pull."
            return 0
        fi
    fi

    info "Pulling GVM images (with retry)..."
    local failed=() reasons=() attempt out reason eof=false permanent=false
    # gvmd has no gvm- prefix.
    for svc in $gvm_services gvmd; do
        attempt=1
        while true; do
            if out="$(docker compose pull "$svc" 2>&1)"; then
                break
            fi
            reason="$(grep -v '^[[:space:]]*$' <<< "$out" | tail -n1 || true)"
            if _pull_error_is_permanent "$out"; then
                permanent=true
            elif [[ $attempt -lt $max_retries ]]; then
                warn "Pull failed for $svc (attempt $attempt/$max_retries), retrying: ${reason:-no error message}"
                sleep 5
                attempt=$((attempt + 1))
                continue
            fi
            [[ "$out" == *"unexpected EOF"* ]] && eof=true
            failed+=("$svc")
            reasons+=("$svc: ${reason:-no error message}")
            break
        done
    done

    if [[ ${#failed[@]} -gt 0 ]]; then
        error "Could not pull these GVM images: ${failed[*]}"
        for reason in "${reasons[@]}"; do
            error "  $reason"
        done
        echo ""
        if [[ "$permanent" == true ]]; then
            echo -e "  ${YELLOW}The registry does not serve these images (or refuses them): retrying will not help.${NC}"
            echo -e "  ${YELLOW}If this RedAmon is not the latest release, ./redamon.sh update brings the current image names.${NC}"
        fi
        if [[ "$eof" == true ]]; then
            echo -e "  ${YELLOW}An 'unexpected EOF' is often a Docker+Go 1.24 bug (moby/moby#49513).${NC}"
            echo -e "  ${YELLOW}Try: echo '{\"max-concurrent-downloads\":1}' | sudo tee /etc/docker/daemon.json${NC}"
            echo -e "  ${YELLOW}Then: sudo systemctl restart docker && ./redamon.sh up${NC}"
        fi
        return 1
    fi
    success "All GVM images pulled successfully."
}

# The callers' line when pull_gvm_images failed: the core services start without GVM.
_warn_starting_without_gvm() {
    warn "Starting without GVM: the core services run, GVM scans cannot."
    warn "  ./redamon.sh up pulls the GVM images again."
}

# Run `docker compose up -d` and, when it fails, say WHY if the cause is a feed
# loader that was OOM-killed.
#
# A loader dies with a bare `Killed` and exit 137, compose reports only "didn't
# complete successfully", and `restart: on-failure:5` turns that into minutes of
# silent retries before the same opaque message (issue #176). gvmd and gvm-ospd
# are gated on these completing, so the whole GVM stack then never starts and
# nothing in the output points at the memory cap that caused it.
gvm_up_or_diagnose() {
    docker compose up -d "$@" && return 0
    local rc=$? svc cid killed exitcode oom=()
    for svc in $(docker compose config --services 2>/dev/null | grep '^gvm-'); do
        cid="$(docker compose ps -aq "$svc" 2>/dev/null | head -1)"
        [[ -n "$cid" ]] || continue
        read -r killed exitcode <<< "$(docker inspect \
            -f '{{.State.OOMKilled}} {{.State.ExitCode}}' "$cid" 2>/dev/null)"
        # A zero exit is a success whatever the OOMKilled flag says about an
        # earlier restart. OOMKilled is otherwise authoritative, but some daemon
        # versions clear it, so a bare 137 on a one-shot `cp` counts too.
        [[ "${exitcode:-0}" != "0" ]] || continue
        [[ "$killed" == "true" || "$exitcode" == "137" ]] && oom+=("$svc")
    done
    [[ ${#oom[@]} -eq 0 ]] && return "$rc"

    error "GVM feed loader(s) out of memory: ${oom[*]}"
    error "  These copy a multi-GB Greenbone feed and were killed by their memory cap."
    error "  Current cap: GVM_DATA_MEM=${GVM_DATA_MEM:-<unset>} (needs >= 512m)."
    error "  Raise it by adding this to .env ABOVE the '${_MEM_BLOCK_BEGIN}' line,"
    error "  which pins it so the governor stops recomputing it:"
    error "      GVM_DATA_MEM=1g"
    error "  Then re-run: ./redamon.sh up"
    return "$rc"
}

# ---------------------------------------------------------------------------
# Knowledge Base helpers
# ---------------------------------------------------------------------------

KB_CONFIG_YAML="$SCRIPT_DIR/services/knowledge_base/kb_config.yaml"

# Read a value from kb_config.yaml. Dotted paths are supported for nested
# keys. Falls back to $2 if the file, key, or python is unavailable.
#   $1: dotted key path (e.g. "runtime.mode" or "KB_ENABLED")
#   $2: fallback value
_kb_yaml_get() {
    local key="$1"
    local fallback="$2"
    python3 -c "
import sys, yaml
try:
    with open('$KB_CONFIG_YAML') as f:
        cfg = yaml.safe_load(f) or {}
    value = cfg
    for k in '$key'.split('.'):
        value = value[k]
    if isinstance(value, bool):
        print('true' if value else 'false')
    else:
        print(value)
except Exception:
    print('$fallback')
" 2>/dev/null || echo "$fallback"
}

# Feature gate mirroring is_gvm_enabled(). Single source of truth: the
# `.kbase-enabled` flag file, written by `install --kbase`. The README contract
# is that KB is opt-in — default install has no KB.
is_kb_enabled() {
    is_kbase_enabled
}

# --- GPU / PyTorch build variant --------------------------------------------
# The CPU-vs-CUDA PyTorch decision is made ONCE at build time and frozen. A GPU
# is "usable" only if the NVIDIA *container runtime* is present -- a bare card
# with no nvidia-container-toolkit cannot be handed to a container, so a CUDA
# image there would be pure bloat. We therefore key off the runtime, not the card.
gpu_runtime_available() {
    # Authoritative signal: an "nvidia" entry among the docker RUNTIME KEYS
    # (registered by nvidia-container-toolkit). Match keys only -- NOT docker
    # info's giant features blob, which mentions unrelated tokens.
    if docker info --format '{{range $k, $v := .Runtimes}}{{$k}} {{end}}' 2>/dev/null \
        | grep -qiw nvidia; then
        return 0
    fi
    # Fallback: a WORKING driver. The nvidia-smi *binary* can exist on a host
    # with no functional driver (it then errors), so require it to actually run.
    command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi -L >/dev/null 2>&1
}

is_gpu_enabled() {
    # Explicit flag wins; otherwise auto-detect once (unless disabled explicitly).
    if [[ -f "$GPU_ENABLED_FLAG_FILE" ]]; then
        return 0
    elif [[ -f "$GPU_DISABLED_FLAG_FILE" ]]; then
        return 1
    else
        gpu_runtime_available
    fi
}

# Export TORCH_INDEX_URL for `docker compose build` and freeze the decision into
# the `.torch-variant` marker. The runtime GPU device grant (docker-compose.gpu.yml)
# is overlaid via COMPOSE_FILE ONLY when the build produced a CUDA image, so a
# CPU host never requests a device it cannot provide.
#   cu124 is a safe default CUDA series; override with TORCH_CUDA_INDEX_URL if a
#   host's driver needs a different one.
_gpu_export_env() {
    local cuda_index="${TORCH_CUDA_INDEX_URL:-https://download.pytorch.org/whl/cu124}"
    local variant="cpu"
    if is_gpu_enabled; then
        export TORCH_INDEX_URL="$cuda_index"
        variant="gpu"
    else
        export TORCH_INDEX_URL="https://download.pytorch.org/whl/cpu"
    fi
    # The marker is what every later command obeys, so a failed write is NOT
    # cosmetic: a GPU build whose marker never landed would start with no device
    # grant and silently run its CUDA image on the CPU. Say so loudly.
    if ! printf '%s' "$variant" > "$TORCH_VARIANT_MARKER" 2>/dev/null; then
        warn "Could not write $TORCH_VARIANT_MARKER (root-owned or read-only checkout?)."
        warn "  Built variant '$variant' will not be remembered; GPU device access may not be applied."
        warn "  If an earlier run used sudo:  sudo chown -R \"\$(id -un):\$(id -gn)\" \"$SCRIPT_DIR\""
    fi
}

# Compose-file args for the GPU device grant. Empty on CPU builds.
# Call sites that pass their OWN -f flags (e.g. $DEV_COMPOSE) MUST append this,
# because explicit -f overrides $COMPOSE_FILE entirely.
GPU_COMPOSE_ARGS=""

# Apply the GPU runtime device grant, but ONLY when the frozen build marker says
# a CUDA image was built. Two mechanisms, deliberately:
#   * COMPOSE_FILE  -> every plain `docker compose ...` call site, no edits.
#   * GPU_COMPOSE_ARGS -> the call sites that pass explicit -f (dev overlay),
#     where COMPOSE_FILE is ignored by compose.
# Inert on CPU builds -> zero risk on GPU-less hosts.
_gpu_compose_overlay() {
    local variant
    variant="$(cat "$TORCH_VARIANT_MARKER" 2>/dev/null)" || variant=""

    # Re-export the FROZEN build arg (read from the marker, never re-detected).
    # `up` does not build today, but any build reached from a runtime command must
    # reproduce the variant this install was built with rather than silently
    # falling back to the compose default (CPU).
    case "$variant" in
        gpu) export TORCH_INDEX_URL="${TORCH_CUDA_INDEX_URL:-https://download.pytorch.org/whl/cu124}" ;;
        cpu) export TORCH_INDEX_URL="https://download.pytorch.org/whl/cpu" ;;
    esac

    [[ "$variant" == "gpu" ]] || return 0

    # The build decision is frozen, but the HARDWARE can disappear underneath it
    # (driver upgrade, toolkit removed, image rsynced to another host). Requesting
    # an nvidia device the daemon cannot provide makes `up` fail hard and the whole
    # stack unstartable. Degrade to CPU with a loud warning instead: a CUDA image
    # runs fine on CPU, just slower.
    if ! gpu_runtime_available; then
        warn "Built for GPU (.torch-variant=gpu) but no NVIDIA container runtime is available now."
        warn "  Starting WITHOUT GPU access (the CUDA image falls back to CPU)."
        warn "  Restore nvidia-container-toolkit, or rebuild for CPU: ./redamon.sh install --cpu"
        return 0
    fi

    # Idempotent: install -> _kb_bootstrap both call this in one process.
    if [[ "${COMPOSE_FILE:-}" != *"docker-compose.gpu.yml"* ]]; then
        # Absolute paths: some call sites run from a different cwd.
        export COMPOSE_FILE="${COMPOSE_FILE:-$SCRIPT_DIR/docker-compose.yml}:$SCRIPT_DIR/docker-compose.gpu.yml"
    fi
    GPU_COMPOSE_ARGS="-f $SCRIPT_DIR/docker-compose.gpu.yml"
}

# Export KB-related env vars so downstream processes (docker compose, make)
# see a value that matches the flag file. Called from every cmd_* that
# shells out to docker compose. Always exports — the flag is authoritative,
# any pre-existing $KB_ENABLED in the environment is overwritten so direct
# `KB_ENABLED=true docker compose up` shenanigans can't lie to the agent
# when the image was built without KB deps.
_kb_export_env() {
    if is_kbase_enabled; then
        export KB_ENABLED="true"
        export SKIP_KB="false"
    else
        export KB_ENABLED="false"
        export SKIP_KB="true"
    fi
}

# Wait for the Neo4j container to become healthy. Starts it if not running.
# Returns 0 on success, 1 on timeout.
# Every Knowledge Base `make` goes through here so it inherits the REAL Neo4j
# credentials from .env (redamon.sh does not source .env), instead of the Makefile's
# insecure `changeme123` fallback which fails auth on any rotated/custom-password DB
# (#160 / the `kb stats` failure). An env var (even empty) defeats the Makefile's
# `?=` default, so this is authoritative.
_kb_make() {
    NEO4J_PASSWORD="$(_env_get NEO4J_PASSWORD)" \
        make -C services/knowledge_base "$@"
}

_kb_wait_neo4j() {
    if ! docker ps --format '{{.Names}}' | grep -q '^redamon-neo4j$'; then
        info "Neo4j not running — starting it..."
        docker compose up -d neo4j
    fi

    info "Waiting for Neo4j to become healthy..."
    local waited=0
    local max_wait=60
    while [[ $waited -lt $max_wait ]]; do
        local health
        health=$(docker inspect --format='{{.State.Health.Status}}' \
                   redamon-neo4j 2>/dev/null || echo "unknown")
        if [[ "$health" == "healthy" ]]; then
            success "Neo4j is healthy"
            return 0
        fi
        sleep 2
        waited=$((waited + 2))
    done

    error "Neo4j did not become healthy within ${max_wait}s"
    error "Check: docker logs redamon-neo4j"
    return 1
}

# Check if the agent container has a CUDA-capable GPU available.
_kb_has_gpu() {
    docker exec redamon-agent python -c \
        "import torch; exit(0 if torch.cuda.is_available() else 1)" &>/dev/null
}

# Check if .env has an embedding API configured and ready to use.
_kb_has_api_key() {
    local env_file="$SCRIPT_DIR/.env"
    [[ -f "$env_file" ]] || return 1
    local use_api key
    use_api=$(grep -E '^KB_EMBEDDING_USE_API=' "$env_file" 2>/dev/null \
              | cut -d= -f2 | tr -d '"' | tr -d "'")
    key=$(grep -E '^KB_EMBEDDING_API_KEY=' "$env_file" 2>/dev/null \
          | cut -d= -f2 | tr -d '"' | tr -d "'")
    [[ "$use_api" == "true" && -n "$key" ]]
}

# Detect the best ingestion profile and show terminal feedback.
# Prints the chosen profile name to stdout. Shows an interactive
# prompt on CPU-only systems asking the user whether to run full
# ingestion or quick-start with fewer sources.
_kb_choose_profile() {
    if _kb_has_api_key; then
        local base_url
        base_url=$(grep -E '^KB_EMBEDDING_API_BASE_URL=' "$SCRIPT_DIR/.env" \
                   | cut -d= -f2 | tr -d '"' | tr -d "'")
        info "KB Embedding: API mode (${base_url:-https://api.openai.com/v1})" >&2
        info "Ingesting all lite sources via API embeddings..." >&2
        echo "lite"
        return
    fi

    if _kb_has_gpu; then
        info "KB Embedding: GPU detected" >&2
        info "Ingesting all lite sources with GPU acceleration..." >&2
        echo "lite"
        return
    fi

    # CPU-only with existing FAISS data: skip the interactive prompt.
    # The manifest dedup will skip unchanged chunks anyway, so a re-run
    # finishes in seconds. To upgrade the profile, use:
    #   ./redamon.sh kb build lite
    #
    # Note: FAISS files are created by Docker (root-owned, mode 600), so
    # we cannot read their contents as a normal user. Use -s (non-zero size)
    # instead of trying to parse the JSON.
    local faiss_index="$SCRIPT_DIR/services/knowledge_base/data/index.faiss"
    if [[ -s "$faiss_index" ]]; then
        info "KB Embedding: CPU mode (FAISS index exists, refreshing unchanged chunks)" >&2
        echo "cpu-lite"
        return
    fi

    # First-time CPU-only: show explanation and let user choose
    echo ""                                                            >&2
    echo "==========================================================" >&2
    echo "  Knowledge Base -- Embedding Configuration"                 >&2
    echo "==========================================================" >&2
    echo ""                                                            >&2
    echo "  No GPU and no embedding API key detected."                 >&2
    echo "  The KB needs to convert security datasets into vector"     >&2
    echo "  embeddings. On CPU this is slow for large datasets."       >&2
    echo ""                                                            >&2
    echo "  Source          Chunks    Est. time on CPU"                 >&2
    echo "  --------------- --------- ----------------"                >&2
    echo "  tool_docs            ~35   ~2 min"                         >&2
    echo "  gtfobins            ~400   ~7 min"                         >&2
    echo "  lolbas              ~450   ~7 min"                         >&2
    echo "  owasp               ~880   ~35 min"                        >&2
    echo "  exploitdb        ~45,000   ~3 hours"                       >&2
    echo ""                                                            >&2
    echo "  Option 1: Quick start (~15 min)"                           >&2
    echo "    Ingest tool_docs + gtfobins + lolbas only."              >&2
    echo "    You can add owasp/exploitdb later."                      >&2
    echo ""                                                            >&2
    echo "  Option 2: Full ingestion (~4 hours)"                       >&2
    echo "    Ingest all 5 sources now. Go grab a coffee."             >&2
    echo ""                                                            >&2
    echo "  Tip: To skip this wait in the future, configure an"        >&2
    echo "  embedding API in .env (see .env.example):"                 >&2
    echo "    KB_EMBEDDING_USE_API=true"                                >&2
    echo "    KB_EMBEDDING_API_KEY=sk-..."                              >&2
    echo "    KB_EMBEDDING_API_BASE_URL=  (leave empty for OpenAI)"    >&2
    echo "  With an API, full ingestion takes ~2-3 minutes."           >&2
    echo ""                                                            >&2
    echo "==========================================================" >&2
    echo ""                                                            >&2

    read -erp "  Run full ingestion now? [y/N] " full_ingest </dev/tty

    if [[ "$full_ingest" =~ ^[Yy]$ ]]; then
        info "Full ingestion selected. This will take a while..." >&2
        echo "lite"
    else
        info "Quick start selected (tool_docs + gtfobins + lolbas)" >&2
        echo "cpu-lite"
    fi
}

# Internal: run `make kb-build-<profile>` with Neo4j health check first.
# Fails gracefully -- callers decide whether to treat failure as fatal.
_kb_bootstrap() {
    local profile="${1:-lite}"
    _kb_export_env
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)
    _kb_wait_neo4j || return 1
    info "Bootstrapping Knowledge Base (profile=${profile})..."
    _kb_make "kb-build-${profile}" MODE=docker
}

# Status helpers: read KB and Tavily state directly from disk/env without
# requiring Python deps, running containers, or Neo4j connections. These
# should always succeed (or return a safe fallback) so `./redamon.sh status`
# works in any state.

# Count FAISS vectors by reading chunk_ids.json directly. No Python dep
# required — uses python3's stdlib json module, which is always present.
# Returns "0" if the file is missing or unreadable.
_kb_get_faiss_count() {
    local chunk_ids="$SCRIPT_DIR/services/knowledge_base/data/chunk_ids.json"
    if [[ ! -f "$chunk_ids" ]]; then
        echo "0"
        return
    fi
    python3 -c "
import json, sys
try:
    with open('$chunk_ids') as f:
        data = json.load(f)
    print(len(data) if isinstance(data, list) else 0)
except Exception:
    print('0')
" 2>/dev/null || echo "0"
}

# Count Neo4j KBChunk nodes via cypher-shell inside the neo4j container.
# Returns "0" if the container isn't running, "unknown" if the query fails.
_kb_get_neo4j_count() {
    if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^redamon-neo4j$'; then
        echo "0"
        return
    fi
    # S13: after rotation the live password is in .env, NOT changeme123 and NOT in
    # this shell's env (redamon.sh does not source .env). Read .env first so the
    # `status` / `kb stats` KB count still authenticates on a rotated DB; fall back
    # to the env var, then the fresh-install default.
    local pass
    pass="$(_env_get NEO4J_PASSWORD)"
    pass="${pass:-${NEO4J_PASSWORD}}"
    local user="${NEO4J_USER:-neo4j}"
    local count
    count=$(docker exec redamon-neo4j cypher-shell \
        -u "$user" -p "$pass" --format plain \
        "MATCH (c:KBChunk) RETURN count(c) AS total" 2>/dev/null \
        | tail -n 1 | tr -d '[:space:]"' || true)
    # Validate it's a non-negative integer; fall back to unknown otherwise
    if [[ "$count" =~ ^[0-9]+$ ]]; then
        echo "$count"
    else
        echo "unknown"
    fi
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

cmd_install() {
    local gvm_mode="false"
    local kbase_mode="false"
    local gpu_mode=""   # "on" | "off" | "" (auto-detect); set by --gpu / --cpu

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --gvm)   gvm_mode="true" ;;
            --kbase) kbase_mode="true" ;;
            --gpu)   gpu_mode="on" ;;
            --cpu)   gpu_mode="off" ;;
            *) error "Unknown flag: $1"; exit 1 ;;
        esac
        shift
    done
    ensure_logs_dir

    print_banner
    check_prerequisites
    require_plugin_engine || exit 1
    # A fresh install cannot pull, so this cannot block anything here - but a
    # `sudo ./redamon.sh install` is exactly what creates the root-owned files
    # that break the NEXT update. Say so at the point the mistake is made.
    _warn_root_owned_runtime_files

    local version
    version="$(get_version)"
    info "Installing RedAmon v${version}..."
    if [[ "$gvm_mode" == "true" ]]; then
        info "Mode: Full stack (with GVM/OpenVAS)"
        touch "$GVM_FLAG_FILE"
    else
        info "Mode: Core services (without GVM/OpenVAS)"
        rm -f "$GVM_FLAG_FILE"
    fi
    # KB is OPT-IN at install time. The install always writes ONE of the two
    # markers (.kbase-enabled or .kbase-disabled) so the user's explicit choice
    # is sticky — `clean` keeps KB data on disk, and without an explicit
    # "disabled" marker the migration heuristic would later see leftover FAISS
    # data and re-enable KB. The legacy `.skipkbase` flag is removed.
    rm -f "$LEGACY_SKIPKBASE_FLAG_FILE"
    if [[ "$kbase_mode" == "true" ]]; then
        info "Mode: Including Knowledge Base (--kbase)"
        touch "$KBASE_FLAG_FILE"
        rm -f "$KBASE_DISABLED_FLAG_FILE"
    else
        info "Mode: Skipping Knowledge Base (default; pass --kbase to enable)"
        rm -f "$KBASE_FLAG_FILE"
        touch "$KBASE_DISABLED_FLAG_FILE"
    fi
    # GPU is opt-in like KB. --gpu / --cpu are sticky (mirrors the KB markers);
    # with neither, auto-detect the NVIDIA container runtime at build time.
    if [[ "$gpu_mode" == "on" ]]; then
        info "Mode: GPU PyTorch build (--gpu, CUDA wheel for the agent KB)"
        touch "$GPU_ENABLED_FLAG_FILE"; rm -f "$GPU_DISABLED_FLAG_FILE"
    elif [[ "$gpu_mode" == "off" ]]; then
        info "Mode: CPU-only PyTorch build (--cpu)"
        touch "$GPU_DISABLED_FLAG_FILE"; rm -f "$GPU_ENABLED_FLAG_FILE"
    else
        rm -f "$GPU_ENABLED_FLAG_FILE" "$GPU_DISABLED_FLAG_FILE"
        if gpu_runtime_available; then
            info "Mode: GPU PyTorch build (auto-detected NVIDIA container runtime)"
        else
            info "Mode: CPU-only PyTorch build (no NVIDIA container runtime detected)"
        fi
    fi
    # The dispatch sized every service before the markers above existed, so a first
    # `install --gvm` started GVM on the compose fallbacks, sized everything else as
    # if GVM were not there, and wrote a .env block without GVM (#268). Size the
    # stack again for the profiles this install runs.
    export_resource_caps

    # Gate BEFORE any Docker work, and after the sizing above, so `--gvm` and
    # `--kbase` are gated with their services counted. `install` used to build 16
    # images (30-60 min) and only then discover the host was too small, because the
    # RAM gate lived in cmd_up and install ends in a raw `docker compose up -d`.
    # `update` never ran it at all.
    if ! preflight_ram_gate; then exit 1; fi
    if ! preflight_disk_gate "$DISK_FULL_BUILD_GB" "install"; then exit 1; fi

    ensure_wiki_checkout

    _kb_export_env
    _gpu_export_env      # freeze CPU/CUDA torch decision into .torch-variant
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)
    echo ""

    # Export version for docker build arg
    export_version

    # Generate auth secrets if not present
    ensure_auth_secrets
    mcp_server_preflight || exit 1
    ensure_volume_ownership
    ensure_db_secrets
    # Pin a strong GVM admin password BEFORE `up`, so the orchestrator starts with
    # it; reconcile_gvm_admin_password (post-up) applies it to the live gvmd.
    ensure_gvm_secret

    # Build all images (tools + core services + the on-demand capture proxy).
    # The capture-proxy / traffic-ingest pair lives in the "capture" profile and is
    # spawned on demand by the orchestrator (never by `up`), but its image
    # (redamon-capture-proxy:latest) must still EXIST or the first Settings toggle
    # fails with an image-not-found pull error. Building it here — alongside tools —
    # guarantees a fresh install can start capture without any extra step.
    _core_updater_edition
    info "Building all images (this may take a while on first run)..."
    compose_build --profile tools --profile capture build
    _plugins_build_runner || exit 1
    _core_updater_build || true

    # Reap the images the build just orphaned. A rebuild does not replace an image
    # in place: it builds a new one and MOVES the tag, leaving the previous image
    # untagged and uncollected. On a genuinely fresh install this is a no-op (there
    # is nothing to orphan), but `install` re-run on a host that already has RedAmon
    # images rebuilds the ENTIRE set in one shot -- a retry after a failed install, a
    # `--gvm`/`--kbase` mode switch, or an `install` used where `update` was meant.
    # That is the largest orphaning event the script can produce, and it was the only
    # build path with no cleanup; cmd_update has always done this after its rebuilds.
    #
    # `prune -f`, NEVER `prune -af`: the plain form removes only untagged images that
    # no container references. `-af` removes every image not backing a RUNNING
    # container, and at this point in install NOTHING is running yet -- it would
    # delete the whole tool set that was just built (tool images are build-only and
    # never run) and the core images too, immediately after paying for them.
    prune_dangling_images

    # AFTER the tool build: the sync runs inside the analyzer image, so calling
    # it earlier silently skipped on a fresh install and left the offline OSV
    # database empty - the supply-chain feature would then report "no <eco>
    # ecosystem" on every scan until someone ran supply-chain-sync by hand.
    ensure_osv_db
    ensure_sca_intel

    # Pull GVM images with retry (large images, unreliable registry)
    local gvm_start="$gvm_mode"
    if [[ "$gvm_mode" == "true" ]] && ! pull_gvm_images; then
        gvm_start=false
        _warn_starting_without_gvm
    fi

    # Before the first `up`: it loads the plugins overlay into COMPOSE_FILE.
    _plugins_prepare || exit 1
    _core_updater_prepare || true

    # Start services (force-recreate ensures compose changes like command: are applied)
    info "Starting services..."
    _retire_shared_kali
    _ensure_pentest_net
    if [[ "$gvm_start" == "true" ]]; then
        gvm_up_or_diagnose --force-recreate
    else
        # shellcheck disable=SC2086
        docker compose up -d --force-recreate $CORE_SERVICES
    fi

    # Verify BEFORE announcing. See verify_core_running(). This matters most on a
    # fresh install: it is the run where a wrong .env, an unwritable volume, or a
    # container OOM is most likely, and the one where a false "ready!" sends the
    # operator off to configure a reverse proxy in front of nothing.
    if ! verify_core_running; then
        exit 1
    fi
    plugins_converge || exit 1
    _core_updater_converge
    # Every image was just built from this checkout, which finishes any stopped update.
    rm -f "$UPDATE_PENDING_FILE"
    _remove_unpinned_images_once

    # Show "ready" banner before the KB prompt so the user knows the app
    # is already usable (they can Ctrl+C the KB question and start working).
    echo ""
    echo -e "  ${GREEN}${BOLD}==========================================================${NC}"
    echo -e "  ${GREEN}${BOLD}  RedAmon v${version} is ready!${NC}"
    echo -e "  ${GREEN}${BOLD}  Open ${CYAN}$(_webapp_url)${GREEN}${BOLD} in your browser${NC}"
    echo -e "  ${GREEN}${BOLD}==========================================================${NC}"
    echo ""

    # Ensure an admin user exists (prompts if none found)
    ensure_admin

    # HTTP Traffic Capture: start the orchestrator-spawned proxy if the master
    # switch is on (it is not compose-managed, so `up`/restart won't bring it back).
    ensure_capture_proxy_running

    # Bootstrap the Knowledge Base if enabled (the .kbase-enabled flag file).
    # Install always runs a fresh bootstrap -- first-time setup populates FAISS +
    # Neo4j from committed caches. Graceful failure: if bootstrap fails
    # (network, missing deps, etc.) the agent still starts with an empty KB
    # and the user gets a clear retry command.
    if is_kb_enabled; then
        echo ""
        local kb_profile
        kb_profile=$(_kb_choose_profile)

        if _kb_bootstrap "$kb_profile"; then
            success "Knowledge Base ready (profile: ${kb_profile})"
        else
            warn "KB bootstrap failed -- agent will start with an empty KB"
            warn "Retry with: ./redamon.sh kb build ${kb_profile}"
        fi
    else
        info "KB_ENABLED=false -- skipping Knowledge Base bootstrap"
    fi

    echo ""
    echo -e "  ${CYAN}Status:${NC}  ./redamon.sh status"
    echo ""
    echo -e "  ${YELLOW}If RedAmon is useful to you, a GitHub star helps others find the project:${NC}"
    echo -e "  ${CYAN}https://github.com/samugit83/redamon${NC}"
    echo ""
    if [[ "$gvm_mode" == "true" ]]; then
        # Apply the pinned GVM_PASSWORD to the live gvmd 'admin' user (gvmd only
        # created it during the `up` above). Runs last so core readiness is
        # announced first; best-effort (never aborts the install).
        reconcile_gvm_admin_password
        warn "GVM/OpenVAS feed sync takes ~30 minutes on first run."
        warn "  ./redamon.sh status shows when the VT feed is imported, or why it is stuck."
        echo -e "  ${CYAN}GVM credentials:${NC} admin / (see GVM_PASSWORD in .env)"
    fi
}

# Which core services a release must rebuild or restart, from the paths it
# changed. Appends to the CALLER's `rebuild_core` and `restart_only` arrays
# (bash scoping is dynamic), so cmd_update and tests/redamon_update_map_test.sh
# run the one map.
_map_core_changes() {
    local changed_files="$1"
    # webapp: always needs rebuild (no volume mount in production). VERSION too:
    # it becomes the REDAMON_VERSION build argument the image bakes as the
    # version it reports (MCP serverInfo, agent onboarding).
    if grep -qE "^(webapp/|VERSION$)" <<<"$changed_files"; then
        rebuild_core+=(webapp)
    fi

    # recon-orchestrator: rebuild only if Dockerfile/requirements changed, else restart
    if grep -q "^recon_orchestrator/\(Dockerfile\|requirements\)" <<<"$changed_files"; then
        rebuild_core+=(recon-orchestrator)
    elif grep -q "^recon_orchestrator/" <<<"$changed_files"; then
        restart_only+=(recon-orchestrator)
    fi

    # agent: always rebuild when agentic/ changes — source code is baked into
    # the image (no volume mount for ./agentic:/app), so restart alone won't
    # pick up .py changes.
    if grep -q "^agentic/" <<<"$changed_files"; then
        rebuild_core+=(agent)
    elif grep -qE "^(services/knowledge_base|graph_db)/" <<<"$changed_files"; then
        rebuild_core+=(agent)
    fi

    # docker-broker: the Docker-socket filtering proxy. Rebuild when its
    # source changes (it builds from ./services/docker_broker, no volume mount).
    if grep -q "^services/docker_broker/" <<<"$changed_files"; then
        rebuild_core+=(docker-broker)
    fi

    # recon_settings/ (the settings registry and the RoE prompt built from it) is
    # COPY-baked into the agent image, which refuses every RoE upload with a 503
    # when the registry digest it was built with no longer matches; the
    # orchestrator reads it through a read-only mount it loads at start.
    if grep -q "^recon_settings/" <<<"$changed_files"; then
        [[ " ${rebuild_core[*]-} " == *" agent "* ]] || rebuild_core+=(agent)
        [[ " ${rebuild_core[*]-} ${restart_only[*]-} " == *" recon-orchestrator "* ]] \
            || restart_only+=(recon-orchestrator)
    fi

    # core_hooks/ (the Core plugin contract and its loader) is COPY-baked into the agent
    # image, and the orchestrator imports it from a read-only mount at start.
    if grep -q "^core_hooks/" <<<"$changed_files"; then
        [[ " ${rebuild_core[*]-} " == *" agent "* ]] || rebuild_core+=(agent)
        [[ " ${rebuild_core[*]-} ${restart_only[*]-} " == *" recon-orchestrator "* ]] \
            || restart_only+=(recon-orchestrator)
    fi

    # The orchestrator imports graph_db (its Neo4jClient), for /defaults
    # recon/project_settings.py and recon/settings_registry.py, and the TruffleHog
    # source registry (trufflehog_scan.{sources,findings}, through
    # trufflehog_registry.py) from its read-only mounts. Python keeps them cached
    # until the process restarts, so a registry change would otherwise be gated
    # and redacted with the old rules while the rebuilt scanner runs the new ones.
    # tests/redamon_update_map_test.sh derives this list from the imports.
    if grep -qE "^(graph_db/|recon/(project_settings|settings_registry)\.py$|scanners/trufflehog_scan/[^/]+\.py$)" <<<"$changed_files"; then
        [[ " ${rebuild_core[*]-} ${restart_only[*]-} " == *" recon-orchestrator "* ]] \
            || restart_only+=(recon-orchestrator)
    fi
}

# graph_db/ is COPY-baked into these tool images (their Dockerfiles COPY it; the
# supply-chain images only bind-mount it). The orchestrator mounts the live copy
# over it at spawn, except where it cannot resolve the host path (Docker Desktop /
# WSL2, issue #169), and there the baked copy runs. Appends to the CALLER's
# `rebuild_tools`; called by _map_tool_changes, which runs even when
# docker-compose.yml changed (that skips _map_core_changes).
_map_baked_graph_db() {
    grep -q "^graph_db/" <<<"$1" || return 0
    local img
    for img in recon vuln-scanner github-secret-hunter; do
        [[ " ${rebuild_tools[*]-} " == *" $img "* ]] || rebuild_tools+=("$img")
    done
}

# changed file -> tool-profile image map for `update`. Appends to the CALLER's
# `rebuild_tools` and sets the CALLER's `rebuild_capture` / `rebuild_plugins` / `rebuild_core_updater`.
_map_tool_changes() {
    local changed_files="$1"
    # Tool-profile images build ONLY from their own source dirs — a docker-compose.yml
    # change never alters their content. So rebuild a tool image ONLY when its source
    # actually changed, even under rebuild_all. This avoids spuriously rebuilding heavy
    # / fragile tool images (e.g. ai-attack-surface, whose pyrit deps need a Rust
    # toolchain on arm64) on an unrelated compose change.
    # The recon image also COPYs recon_settings/ (the registry bounds and caps) and
    # core_hooks/ (the Core plugin contract), and a scan whose host path for either
    # does not resolve runs the baked copy.
    if grep -qE "^(recon|recon_settings|core_hooks)/" <<<"$changed_files"; then
        rebuild_tools+=(recon)
    fi
    # wcvs: the Web Cache Vulnerability Scanner image (web cache poisoning module),
    # run docker-in-docker by the recon container. Build-only; rebuild when its
    # Dockerfile (or pinned WCVS_REF) changes.
    if grep -q "^scanners/wcvs/" <<<"$changed_files"; then
        rebuild_tools+=(wcvs)
    fi
    if grep -q "^scanners/gvm_scan/" <<<"$changed_files"; then
        rebuild_tools+=(vuln-scanner)
    fi
    if grep -q "^scanners/github_secret_hunt/" <<<"$changed_files"; then
        rebuild_tools+=(github-secret-hunter)
    fi
    if grep -q "^scanners/trufflehog_scan/" <<<"$changed_files"; then
        rebuild_tools+=(trufflehog-scanner)
    fi
    if grep -q "^scanners/baddns_scan/" <<<"$changed_files"; then
        rebuild_tools+=(baddns-scanner)
    fi
    # ai-attack-surface: heavy build-only image (Node + promptfoo + per-tool venvs).
    # The adapter .py files are volume-mounted into the scan container at spawn
    # (hot-reload, no rebuild); ONLY the baked-in toolchain — the Dockerfile or any
    # requirements file — needs a rebuild. It also COPYs recon_settings/ (the IP-mode
    # hostname rule its target loader admits names with), which nothing mounts there.
    if grep -qE "^(scanners/ai_attack_surface_scan/(Dockerfile|.*requirements)|recon_settings/)" <<<"$changed_files"; then
        rebuild_tools+=(ai-attack-surface)
    fi
    # codefix-sandbox: the isolated CodeFix build sandbox (T6/E10). Build-only
    # image; rebuild when anything in its build context changes.
    if grep -q "^scanners/codefix_sandbox/" <<<"$changed_files"; then
        rebuild_tools+=(codefix-sandbox)
    fi
    # supply-chain (L1 CLEAN scanner): the .py source is volume-mounted into the
    # spawned scan container (hot-reload), so rebuild the image ONLY when the
    # baked layer changes -- the Dockerfile (osv-scanner binary) or requirements.
    # Matches recon-orchestrator's precise rule. On the FIRST update onto this
    # release these files are new, so the image is built; thereafter a pure .py
    # change hot-reloads at spawn with no rebuild.
    if grep -qE "^scanners/supply_chain_scan/(Dockerfile|requirements)" <<<"$changed_files"; then
        rebuild_tools+=(supply-chain)
    fi
    # supply-chain-analyzer (DIRTY analyzer): entrypoint.py is BAKED (COPY), not
    # mounted, so rebuild on ANY change to the analyzer dir (entrypoint or Dockerfile).
    if grep -q "^scanners/supply_chain_analyzer/" <<<"$changed_files"; then
        rebuild_tools+=(supply-chain-analyzer)
    fi
    # kali-sandbox: the image each person's sandbox starts from bakes everything
    # under mcp/kali-sandbox/ (pip constraints, the adkc helpers, the motd) and
    # mcp/requirements.txt. Nothing to restart: the orchestrator drains every
    # sandbox started on an older image or older mcp/servers code onto a new one
    # (TD-28), so a change elsewhere in mcp/ needs neither a build nor a restart.
    # mcp/.dockerignore decides what COPY servers/ bakes in (it keeps old scan output
    # out of the image), so a change to it rebuilds the image too.
    if grep -qE "^(mcp/kali-sandbox/|mcp/requirements\.txt$|mcp/\.dockerignore$)" <<<"$changed_files"; then
        rebuild_tools+=(kali-sandbox)
    fi
    _map_baked_graph_db "$changed_files"
    # capture-proxy / traffic-ingest (HTTP Traffic Capture): both share the
    # redamon-capture-proxy:latest image, built from scanners/capture_proxy/. It is in the
    # "capture" profile — never started by `up`, but SPAWNED on demand by the
    # orchestrator, which just runs the image (no on-demand build; scanners/capture_proxy/ is
    # not mounted into the orchestrator). So `update` MUST rebuild it here or the
    # proxy would keep serving stale capture/ingest/redaction/egress code. Handled
    # separately from rebuild_tools because it needs its own profile flag to build.
    if grep -q "^scanners/capture_proxy/" <<<"$changed_files"; then
        rebuild_capture=true
    fi
    # The proxy image also COPYs two files OUT of recon_orchestrator/ at build
    # time (hard_guardrail.py, ip_denylist.py — the shared hostname and
    # resolved-IP denylists). Those live outside scanners/capture_proxy/, so a
    # change to either would otherwise leave the proxy enforcing a stale guard
    # while the orchestrator enforced the new one. tests/redamon_update_map_test.sh
    # checks every COPY source of every built image against these rules.
    if grep -qE "^recon_orchestrator/(hard_guardrail|ip_denylist)\.py$" <<<"$changed_files"; then
        rebuild_capture=true
    fi
    # No rule for scanners/supply_chain_common/, which traffic-ingest imports from
    # a bind mount: cmd_update recreates a running capture pair on every update
    # (its last _reconcile_capture_if_running), and the update-map test fails if
    # that call ever becomes conditional.
    # The plugin runner image: rebuilt when its sources or a compose file it depends on
    # changed (cmd_update also builds it when missing). Never in rebuild_core or
    # restart_only: plugins_converge alone starts the runner and the gateway, and
    # recreates both after this rebuild.
    if grep -qE "^(docker-compose(\.plugins)?\.yml$|services/plugin_runner/)" <<<"$changed_files"; then
        rebuild_plugins=true
    fi
    # The Core plugin updater bakes the contract and the schemas it checks a plugin with, beside
    # its own code. Like the runner, only _core_updater_converge starts it. An installed plugin
    # is never in git, so core-plugins/ maps to nothing.
    if grep -qE "^(services/core_updater|core_hooks|webapp/src/lib/corePlugins/schemas/json)/" <<<"$changed_files"; then
        rebuild_core_updater=true
    fi
}

# The webapp reaches the plugin services only through the overlay's network and volume,
# which it gets when it is created, but update recreates only what it rebuilds or
# restarts. A running webapp created without the overlay (a plain `docker compose up`, or
# a release that loaded the overlay only on request) would stay unwired, and an
# overlay-only release would never reach it. Runs after _plugins_prepare; appends to the
# CALLER's `restart_only` like _map_core_changes. Reads the running webapp, so a stack
# that is down is left down.
_map_plugin_consumers() {
    local changed_files="$1" id nets
    _service_running webapp || return 0
    id="$(docker compose ps -q webapp 2>/dev/null | head -1)" || id=""
    nets="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}' "$id" 2>/dev/null)" || nets=""
    if grep -qx 'redamon-plugins-edge' <<<"$nets" \
        && ! grep -qx 'docker-compose\.plugins\.yml' <<<"$changed_files"; then
        return 0
    fi
    [[ " ${rebuild_core[*]-} ${restart_only[*]-} " == *" webapp "* ]] || restart_only+=(webapp)
}

# Bring every RUNNING core service onto the current .env and images. compose
# recreates a service only when its configuration drifted, so an unchanged one
# keeps running (and keeps its chats); a stopped one stays stopped, because an
# update never starts what someone took down. Runs in update's own environment:
# the GPU and plugins overlays and the caps computed for this host, which a bare
# `docker compose` call from outside redamon.sh would not reproduce.
_converge_running_core() {
    local svc running=()
    for svc in $CORE_SERVICES; do
        _service_running "$svc" && running+=("$svc")
    done
    [[ ${#running[@]} -eq 0 ]] && return 0
    docker compose up -d --no-deps "${running[@]}"
}

# An update with nothing to pull still applies a changed .env: an edit by hand,
# or a single-host deploy's seeds (a switch such as AGENT_IN_THE_LOOP_ENABLED or
# WORKSPACE_URL_IMPORT_ENABLED), would otherwise reach a container only at the
# next release that rebuilds it. Secrets first, so nothing comes up with one empty.
_update_apply_env() {
    local svc any=false
    for svc in $CORE_SERVICES; do
        _service_running "$svc" && { any=true; break; }
    done
    [[ "$any" == true ]] || return 0
    ensure_auth_secrets
    mcp_server_preflight || exit 1
    _plugins_prepare || exit 1
    _core_updater_prepare || true
    export_resource_caps
    info "Applying the current .env to the running services..."
    _converge_running_core
    if _service_running webapp; then
        plugins_converge || exit 1
        _core_updater_converge
    fi
}

# The read-only report of what the new release changes for the accounts of this install
# (webapp/scripts/rbac-upgrade-preview.mjs), run from the webapp image this update just
# built against the live database. `run --no-deps` starts a one-off container: the running
# webapp, its port and its startup scripts are untouched. -T and </dev/null because the
# single-host deploy pipes its remote script into this shell's stdin, so nothing here may
# read it. Only an update that rebuilt the webapp changes what the report covers.
#   $1 true for --preview (print, never ask)   $2 true when the webapp image was rebuilt
# Returns 0 to go on, 1 when the operator answered no, 2 when --preview got no report.
_update_preview() {
    local preview_only="$1" webapp_rebuilt="$2" rc=0 answer=""
    if [[ "$webapp_rebuilt" != true ]]; then
        if [[ "$preview_only" == true ]]; then
            info "This update does not change the webapp: there is nothing to preview."
        fi
        return 0
    fi
    if ! _service_running postgres; then
        warn "Upgrade preview skipped: the database is not running."
        [[ "$preview_only" == true ]] && return 2
        return 0
    fi
    info "Upgrade preview (read-only) from the new webapp image:"
    docker compose run --rm --no-deps -T --entrypoint node webapp scripts/rbac-upgrade-preview.mjs </dev/null || rc=$?
    # The script's exit status: 0 nothing changes for anyone (no question, as a
    # single-operator install expects), 10 (REVIEW_EXIT) changes to read, else no report.
    case "$rc" in
        0) return 0 ;;
        10) ;;
        *)
            warn "The upgrade preview did not run (exit $rc); the update itself does not depend on it."
            [[ "$preview_only" == true ]] && return 2
            return 0 ;;
    esac
    [[ "$preview_only" == true ]] && return 0
    # A deploy, a CI job or `update | tee` is not someone at a terminal: print and go on.
    [[ -t 0 && -t 1 ]] || return 0
    read -erp "Continue? [Y/n] " answer || return 1
    [[ "$answer" =~ ^[Nn] ]] && return 1
    return 0
}

cmd_update() {
    # --gpu / --cpu are accepted here too, so switching the PyTorch variant does
    # not require a full `install`. Unlike install, omitting them PRESERVES the
    # existing sticky choice (same contract as the GVM/KB flags: an update must
    # never silently flip a decision the user made at install time).
    local gpu_mode="" preview_only=false update_args=() without_core=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --gpu) gpu_mode="on";  update_args+=("$1") ;;
            --cpu) gpu_mode="off"; update_args+=("$1") ;;
            --preview) preview_only=true; update_args+=("$1") ;;
            --without-core-plugin)
                # Not for the copy that is started after the merge: the plugin is gone by then.
                [[ "${2:-}" =~ ^[a-z][a-z0-9-]{1,39}$ ]] || { error "--without-core-plugin needs a plugin id"; exit 1; }
                without_core+=("$2"); shift ;;
            *) error "Unknown flag: $1"; exit 1 ;;
        esac
        shift
    done
    if [[ "$preview_only" == true && ${#without_core[@]} -gt 0 ]]; then
        error "--preview changes nothing that runs, and --without-core-plugin removes a plugin: use one of them."
        exit 1
    fi
    # The re-exec'd copy: the pull already happened, so whatever stops this run from
    # here on must leave the next `update` a way to finish it, and say so. The trap
    # comes first: a marker an earlier `sudo` update left root-owned stops the write.
    if [[ -n "${REDAMON_UPDATE_FROM:-}" ]]; then
        # The notice first: it reads the exit code.
        trap '_update_unfinished_notice || true; _core_updater_release' EXIT
        printf '%s\n' "$REDAMON_UPDATE_FROM" > "$UPDATE_PENDING_FILE"
    fi
    if [[ "$gpu_mode" == "on" ]]; then
        info "Switching to a GPU PyTorch build (--gpu)"
        touch "$GPU_ENABLED_FLAG_FILE"; rm -f "$GPU_DISABLED_FLAG_FILE"
    elif [[ "$gpu_mode" == "off" ]]; then
        info "Switching to a CPU-only PyTorch build (--cpu)"
        touch "$GPU_DISABLED_FLAG_FILE"; rm -f "$GPU_ENABLED_FLAG_FILE"
    fi

    # Before anything writes: a mixed root/user checkout fails halfway through
    # otherwise, and the resulting errors point nowhere near the real cause.
    _assert_checkout_writable
    _warn_root_owned_runtime_files
    ensure_logs_dir

    _migrate_reorg_layout
    _migrate_legacy_kbase_flag
    _kb_export_env
    _gpu_export_env      # freeze CPU/CUDA torch decision into .torch-variant
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)

    print_banner
    check_prerequisites
    # Before the pull on a current copy. The re-exec'd copy of an update from an older
    # release runs it after its predecessor pulled, hence the resume hint inside.
    require_plugin_engine || exit 1

    # The re-exec'd copy runs after the pull, when VERSION already holds the new
    # release: it reads the file at the commit it updates from.
    local old_version
    if [[ -n "${REDAMON_UPDATE_FROM:-}" ]]; then
        old_version="$(_update_from_version)"
    else
        old_version="$(get_version)"
    fi
    info "Current version: v${old_version}"
    info "Checking for updates..."
    echo ""

    # Save current HEAD
    local old_head new_head
    if [[ -n "${REDAMON_UPDATE_FROM:-}" ]]; then
        # We were re-exec'd by our previous self after the pull (see below). Reuse
        # the recorded pre-pull HEAD and do NOT pull again — just run the rebuild
        # logic from the freshly-pulled (newer) script.
        old_head="$REDAMON_UPDATE_FROM"
        new_head="$(git -C "$SCRIPT_DIR" rev-parse HEAD)"
        ensure_wiki_checkout
    else
        old_head="$(git -C "$SCRIPT_DIR" rev-parse HEAD)"

        # Drop RedAmon's own runtime scribbles first — they are the single most
        # common reason this pull fails, and they are not the user's changes.
        _restore_runtime_tracked_files

        _update_core_plugins_first ${without_core[@]+"${without_core[@]}"} || exit 1

        # Pull latest (upstream tracking branch, then origin/master), diagnosing
        # and self-healing the failure modes users actually hit.
        _update_pull
        ensure_wiki_checkout

        # A heal moved HEAD by reset, not by fast-forward. Diff from the real
        # pre-divergence base so the rebuild map, the up-to-date check and the
        # REDAMON_UPDATE_FROM handed to the re-exec all see only what the RELEASE
        # changed.
        if [[ -n "$UPDATE_BASE_HEAD" ]]; then
            old_head="$UPDATE_BASE_HEAD"
        fi

        new_head="$(git -C "$SCRIPT_DIR" rev-parse HEAD)"

        # An earlier update pulled but did not finish: diff from where it started, so
        # its changes are rebuilt too, whether or not this pull brought anything new.
        local pending_base
        pending_base="$(_update_pending_base "$new_head")"
        if [[ -n "$pending_base" ]]; then
            info "Finishing the update that started at ${pending_base:0:8}..."
            old_head="$pending_base"
        fi

        _stale_webapp_base "$old_head" "$new_head" || exit 1
        [[ -z "$STALE_WEBAPP_BASE" ]] || old_head="$STALE_WEBAPP_BASE"

        if [[ "$old_head" == "$new_head" ]]; then
            # The shared container outlives only a checkout that no update finished: a
            # manual `git pull`, or an earlier update whose Kali build failed. Its images
            # then predate the code, and converging the services here would recreate
            # them from those images against the new compose file.
            if _shared_kali_present; then
                error "Nothing to pull, but the images predate this checkout: the shared Kali container redamon-kali"
                error "  is still here, so the code came from a manual git pull (or an earlier update whose Kali build failed)."
                error "  Rebuild the agent and webapp images and the Kali image, then start the stack (it removes redamon-kali):"
                error "    docker compose build agent webapp"
                error "    docker compose --profile tools build kali-sandbox"
                error "    ./redamon.sh up"
                exit 1
            fi
            local stale_baked
            stale_baked="$(_stale_baked_services)"
            if [[ -z "$stale_baked" ]]; then
                success "Already up to date (v$(get_version))."
                if [[ "$preview_only" == true ]]; then
                    info "Nothing to preview: there is no new version to apply."
                else
                    _ensure_pentest_net
                    _update_apply_env
                fi
                return
            fi
            info "Nothing to pull, but these images were built from other code than this checkout: ${stale_baked}. Rebuilding them."
        fi

        # Self-heal across versions: re-exec the freshly-pulled script so the
        # update logic from the version being INSTALLED runs (it may know about
        # services or build rules this older copy does not — e.g. a new service
        # added in the target release). Guarded by REDAMON_UPDATE_FROM so we do
        # not pull or loop again.
        export REDAMON_UPDATE_FROM="$old_head"
        exec bash "$SCRIPT_DIR/redamon.sh" update ${update_args[@]+"${update_args[@]}"}
    fi

    local new_version
    new_version="$(get_version)"
    info "Updating v${old_version} -> v${new_version}"
    echo ""

    # Detect what changed
    local changed_files
    changed_files="$(git -C "$SCRIPT_DIR" diff --name-only "$old_head" "$new_head")"

    # Map changed paths to services
    local rebuild_core=()
    local rebuild_tools=()
    local rebuild_all=false

    if grep -q "^docker-compose\.yml$" <<<"$changed_files"; then
        rebuild_all=true
    fi

    # Track services that need restart only (volume-mounted source code changes)
    local restart_only=()

    if [[ "$rebuild_all" == "true" ]]; then
        info "docker-compose.yml changed -- rebuilding core service images"
        rebuild_core=(recon-orchestrator agent webapp docker-broker)
    else
        _map_core_changes "$changed_files"
    fi

    local rebuild_capture=false rebuild_plugins=false rebuild_core_updater=false
    _map_tool_changes "$changed_files"
    # The diff cannot see an image a manual pull or a failed build left behind.
    local stale_svc
    for stale_svc in $(_stale_baked_services); do
        case "$stale_svc" in
            recon) [[ " ${rebuild_tools[*]-} " == *" recon "* ]] || rebuild_tools+=(recon) ;;
            *) [[ " ${rebuild_core[*]-} " == *" $stale_svc "* ]] || rebuild_core+=("$stale_svc") ;;
        esac
    done
    if [[ "$rebuild_plugins" != "true" ]] && ! docker image inspect "$PLUGINS_RUNNER_IMAGE" >/dev/null 2>&1; then
        rebuild_plugins=true
    fi
    # Without it no person's sandbox can start (sandbox_image_missing).
    if [[ " ${rebuild_tools[*]-} " != *" kali-sandbox "* ]] \
        && ! docker image inspect redamon-kali-sandbox:latest >/dev/null 2>&1; then
        rebuild_tools+=(kali-sandbox)
    fi

    # Remember whether the stack was serving BEFORE anything is touched. `update`
    # only restarts what it rebuilds, so a user who ran `down` first, or who
    # updates before ever starting, must not be told the update failed at the end.
    local stack_was_up=false
    if _service_running webapp; then
        stack_was_up=true
    fi

    # Disk gate BEFORE the first build. compose_build gates itself too, but the
    # tool-image build below runs in an `if !` condition so it only warns and
    # continues — on a full disk that would march on and fail again at the core
    # rebuild. Checking once here aborts the update while everything still works,
    # which is the whole point: a failed update must never leave the host worse
    # off than before it started.
    if [[ ${#rebuild_core[@]} -gt 0 || ${#rebuild_tools[@]} -gt 0 || "$rebuild_capture" == "true" ]]; then
        if ! preflight_disk_gate "$DISK_FULL_BUILD_GB" "update to v${new_version}"; then
            error "Update stopped before any image was built: the images are still v${old_version}."
            _update_resume_hint
            exit 1
        fi
    fi
    # RAM gate too: `update` never ran one, so a release that adds a service (or
    # a host that shrank) was only discovered after the rebuild. Same contract as
    # the disk gate above -- abort while the old version is still working.
    if ! preflight_ram_gate; then
        error "Update stopped before any image was built: the images are still v${old_version}."
        _update_resume_hint
        exit 1
    fi

    # Export version for build arg
    export_version

    # Generate auth/db secrets BEFORE recreating any container. A release may add
    # new inbound secrets (e.g. AGENT_WS_TICKET_SECRET for S6, TUNNEL_AUTH_TOKEN
    # for I19/S14); if the recreate below runs before they exist in .env, the
    # containers start with empty values and those protections FAIL OPEN until the
    # next recreate. Generating first guarantees a single `update` fully enforces.
    # Both are idempotent (append-if-absent), so this is a no-op once present.
    ensure_auth_secrets
    mcp_server_preflight || exit 1
    ensure_volume_ownership
    ensure_db_secrets
    # Same generate-before-recreate ordering as the DB/auth secrets: pin
    # GVM_PASSWORD so the recon-orchestrator recreate below picks it up.
    ensure_gvm_secret

    # What was staged before the merge goes with this version: the images below are built from
    # core-plugins/, so it must be there first.
    if [[ -n "$(_core_plugin_ids)" ]]; then
        local placed="" outside="" image plugin fits=false waits=()
        if [[ "$rebuild_core_updater" == true ]]; then
            rebuild_core_updater=false
            _core_updater_build || true
        fi
        # Under --preview too: it builds the images the update then uses, and what runs keeps running.
        [[ "$preview_only" != "true" ]] || waits=(--preview)
        if _core_updater_ready && placed="$(_core_updater_run core-updater place ${waits[@]+"${waits[@]}"})"; then
            # Before the next command: compose refuses each one while its list names a file that is gone.
            ! grep -q '^placed ' <<<"$placed" || _core_plugins_changed
            ! outside="$(_core_updater_run core-updater check-range "$new_version" \
                "$(_core_hooks_version < "$SCRIPT_DIR/core_hooks/version.py")")" || fits=true
        fi
        if [[ "$fits" != true ]]; then
            [[ -n "$outside" ]] || printf '%s\n' "$placed"
            while read -r plugin; do
                [[ -z "$plugin" ]] || error "$plugin does not work with RedAmon v$new_version."
            done <<<"$outside"
            error "Update stopped before RedAmon's images were built: they are still v${old_version}."
            error "  A Core plugin could not be put in place (see above). To go on without it:"
            error "    ./redamon.sh core-plugin remove <plugin id>    (more than one: name them all in one command)"
            _update_resume_hint
            exit 1
        fi
        if grep -q '^placed ' <<<"$placed"; then
            for image in agent webapp; do
                [[ " ${rebuild_core[*]-} " == *" $image "* ]] || rebuild_core+=("$image")
            done
            # It reads the plugins from the checkout, once, when it starts.
            [[ " ${rebuild_core[*]-} ${restart_only[*]-} " == *" recon-orchestrator "* ]] \
                || restart_only+=(recon-orchestrator)
            [[ " ${rebuild_tools[*]-} " == *" recon "* ]] || rebuild_tools+=(recon)
        fi
    fi

    # Rebuild tool-profile images. A tool image is build-only (not a running core
    # service), so a failure here must NOT abort the rest of the update (core
    # services, broker, auth key): it continues, and fails at the end naming the
    # image, with the marker kept so the next `update` builds it. A scan runs this
    # checkout's code on the tool images, so one left on the old release is not a
    # finished update: the recon image's entrypoint then calls broker routes the new
    # broker no longer has. The shared Kali container stays while the Kali image has
    # not built: every person's sandbox starts from it and speaks the new protocol.
    local kali_build_failed=false tool_build_failed=() tool
    if [[ ${#rebuild_tools[@]} -gt 0 ]]; then
        info "Rebuilding tool images: ${rebuild_tools[*]}"
        if ! compose_build --profile tools build "${rebuild_tools[@]}"; then
            warn "One or more tool images failed to build (${rebuild_tools[*]}); building each alone to find which, then continuing with the core update."
            # The status does not name the image that failed, and a failed batch skips
            # the batches after it: building each image alone settles it, a cache hit
            # for one that did build. No prune: it would drop the partial cache of the
            # image that failed, which its retry resumes from.
            for tool in "${rebuild_tools[@]}"; do
                REDAMON_NO_AUTO_PRUNE=1 compose_build --profile tools build "$tool" || tool_build_failed+=("$tool")
            done
            if [[ " ${tool_build_failed[*]-} " == *" kali-sandbox "* ]]; then
                kali_build_failed=true
            fi
        fi
    fi

    # AFTER the tool rebuild: the sync runs inside the analyzer image, so a
    # release that rebuilds it (or a prior `clean` that removed it) must not be
    # synced against a missing image.
    ensure_osv_db
    ensure_sca_intel

    # Rebuild the capture-proxy image if its source changed; the running proxy is
    # refreshed onto it after the preview below. Build-only + best-effort: a failure
    # must not abort the update.
    local capture_rebuilt=false
    if [[ "$rebuild_capture" == "true" ]]; then
        info "Rebuilding capture proxy image (redamon-capture-proxy:latest)..."
        if ! compose_build --profile capture build capture-proxy; then
            warn "capture-proxy image failed to build; the existing image keeps working. Re-run later: docker compose --profile capture build capture-proxy"
        else
            capture_rebuilt=true
        fi
    fi

    # Rebuild core service images
    if [[ ${#rebuild_core[@]} -gt 0 ]]; then
        info "Rebuilding service images: ${rebuild_core[*]}"
        compose_build build "${rebuild_core[@]}"
    fi
    if [[ "$rebuild_plugins" == "true" ]] && ! _plugins_build_runner; then
        _update_resume_hint
        exit 1
    fi
    [[ "$rebuild_core_updater" != "true" ]] || _core_updater_build || true

    # Everything is built and nothing has restarted yet: the last point where the
    # operator can still say no. Stopping here keeps the pre-pull commit in
    # UPDATE_PENDING_FILE, so the next `update` finishes this one.
    local webapp_rebuilt=false preview_rc=0
    [[ " ${rebuild_core[*]-} " == *" webapp "* ]] && webapp_rebuilt=true
    _update_preview "$preview_only" "$webapp_rebuilt" || preview_rc=$?
    if [[ "$preview_only" == true ]]; then
        info "Preview only: the images are built and nothing was restarted. ./redamon.sh update applies v${new_version}."
        UPDATE_FINISH_TOLD=true
        [[ $preview_rc -eq 0 ]] || exit 1
        return 0
    fi
    if [[ $preview_rc -eq 1 ]]; then
        warn "Update stopped before any service restarted: v${old_version} keeps running on the old images."
        warn "  Run ./redamon.sh update to finish it; it shows the preview again."
        UPDATE_FINISH_TOLD=true
        exit 1
    fi

    # It restarts the proxy, so it waits for the answer above; the old orchestrator still
    # serves it here, and the second reconcile at the end applies the new spawn spec.
    if [[ "$capture_rebuilt" == true ]]; then
        _reconcile_capture_if_running
    fi

    # Before any service is recreated: it loads the plugins overlay into COMPOSE_FILE.
    _plugins_prepare || exit 1
    _core_updater_prepare || true
    _map_plugin_consumers "$changed_files"

    # Clean up dangling images left by rebuilds
    if [[ ${#rebuild_core[@]} -gt 0 || ${#rebuild_tools[@]} -gt 0 ]]; then
        prune_dangling_images
    fi

    # Only now: the images are built and the operator has not said no, so an update
    # that stops earlier leaves the shared container (and its sessions) running. So
    # does one whose Kali image did not build: no sandbox could start from it yet.
    [[ "$kali_build_failed" == true ]] || _retire_shared_kali
    _ensure_pentest_net

    # Restart rebuilt core services (tool images are build-only, not running).
    # When docker-compose.yml changed (rebuild_all), recreate ALL core services so
    # compose-level changes — e.g. the memory-governor mem_limits + neo4j heap —
    # reach the NON-rebuilt ones too (neo4j, postgres). A per-service --no-deps loop
    # would skip those. export_resource_caps first so the adaptive per-service caps
    # are applied, matching `up`.
    if [[ "$rebuild_all" == "true" ]]; then
        info "Recreating core services to apply docker-compose.yml changes..."
        export_resource_caps
        # shellcheck disable=SC2086
        docker compose up -d $CORE_SERVICES
    elif [[ ${#rebuild_core[@]} -gt 0 ]]; then
        info "Restarting rebuilt services..."
        for svc in "${rebuild_core[@]}"; do
            docker compose up -d --no-deps "$svc"
        done
    fi
    # The services this release did not rebuild still pick up a changed .env.
    if [[ "$rebuild_all" != "true" ]]; then
        export_resource_caps
        _converge_running_core
    fi

    # Converge the GVM stack onto the current compose config + .env.
    #
    # This runs on EVERY GVM-enabled update, not only when docker-compose.yml
    # changed. The per-service memory caps live in .env, which the governor
    # rewrites on every run, so a release that only touches redamon.sh (e.g. the
    # GVM_DATA_MEM floor that fixes #176) would otherwise leave the old cap baked
    # into the running containers until some unrelated later `up`. A plain
    # `up -d` recreates exactly the containers whose config drifted and leaves
    # the rest alone, so the nothing-changed case costs nothing.
    #
    # Enumerate EVERY gvm-* service from the compose file, not just the four
    # long-running ones. Naming only those relies on depends_on to pull in the
    # feed loaders, and gvm-notus-data has no depends_on edge, so it alone would
    # be skipped and keep its stale (too-small) GVM_DATA_MEM cap. Deriving the
    # list from `docker compose config` (as pull_gvm_images does) means it cannot
    # drift from the file. compose recreates exactly the containers whose config
    # changed -- so a loader whose only change is the new cap is re-run, while an
    # unchanged one is left alone.
    if is_gvm_enabled; then
        # `gvmd` has no `gvm-` prefix, so the grep misses it; append it the same
        # way pull_gvm_images does. Without it the runtime scanner daemon would
        # keep its stale config on a rebuild_all update.
        local gvm_svcs
        gvm_svcs="$(docker compose config --services 2>/dev/null | grep '^gvm-' | tr '\n' ' ')"
        [[ -n "$gvm_svcs" ]] && gvm_svcs="$gvm_svcs gvmd"
        if [[ -z "$gvm_svcs" ]]; then
            warn "No gvm-* services in the compose config; skipping GVM convergence."
        else
            local gvm_flags=() gvm_pulled=true
            if [[ "$rebuild_all" == "true" ]]; then
                info "Recreating GVM containers to apply compose changes..."
                pull_gvm_images true || gvm_pulled=false
                gvm_flags=(--force-recreate)
            else
                info "Converging GVM containers onto the current resource caps..."
            fi
            # Non-fatal: an update must still finish, bump the version and run its
            # own stack verification even if GVM itself will not come up.
            if [[ "$gvm_pulled" != "true" ]]; then
                warn "GVM was not updated: its containers are left as they were; the core services are updated."
                warn "  ./redamon.sh up pulls the GVM images again."
            else
                # shellcheck disable=SC2086
                gvm_up_or_diagnose "${gvm_flags[@]}" $gvm_svcs || warn "GVM stack did not converge -- see above; core services are unaffected."
            fi
        fi
    fi

    # Converge the gvmd 'admin' password onto GVM_PASSWORD from .env. Runs on every
    # GVM-enabled update (self-guards + idempotent), so an existing install left on
    # a stale/mismatched GVM admin — e.g. one provisioned before this fix — is
    # repaired in one `update`, not just when docker-compose.yml changed.
    is_gvm_enabled && reconcile_gvm_admin_password

    # Restart services with volume-mounted code changes (no rebuild needed).
    #
    # `up -d --no-deps`, NOT `docker compose restart`: restart reuses the
    # EXISTING container, and a container's environment is fixed at creation
    # time. So a release that both changes orchestrator/mcp source AND adds a
    # new secret would restart the service onto the new code with the OLD env -
    # the new secret missing, its protection failing open until some unrelated
    # later `up` happened to recreate the container. That silently defeats the
    # "generate secrets before recreating" ordering above.
    #
    # Verified with a scratch compose project: after rewriting .env,
    # `compose restart` still reported the old value and only `compose up -d`
    # picked up the new one.
    #
    # Recreating also still picks up the volume-mounted source change, so this
    # is strictly better; it costs one container recreate.
    #
    # `--force-recreate` is REQUIRED, not optional. A volume-mounted `.py`-only
    # change alters no image and no container config, so a plain `up -d` sees no
    # drift and leaves the OLD process running — the long-lived uvicorn/python
    # process never re-reads the file, and the new code (e.g. a new orchestrator
    # endpoint) is on disk but not served until some unrelated later recreate.
    # Without force it only "worked" incidentally, when the per-service resource
    # caps the previous `up` exported happened to differ from this update shell;
    # an install that pins those caps in .env has no such drift and would silently
    # ship stale orchestrator/MCP code. Forcing the recreate makes the restart
    # deterministic. Safe: these services are stateless per-container (code is
    # mounted, persistent state lives in volumes/DB).
    if [[ ${#restart_only[@]} -gt 0 ]]; then
        info "Recreating services for code changes: ${restart_only[*]}"
        for svc in "${restart_only[@]}"; do
            docker compose up -d --no-deps --force-recreate "$svc"
        done
    fi
    _update_mark_core_current

    # Only beside a running webapp: an update must not start half a stack someone stopped.
    # The next `up` starts the pair, and compose recreates it onto a rebuilt image.
    if _service_running webapp; then
        plugins_converge || exit 1
        _core_updater_converge
    fi
    # Everything the release changed is built and applied; what remains is a health
    # check. Not a tool image that failed: the marker stays, so the next `update`
    # builds it and finishes this one.
    [[ ${#tool_build_failed[@]} -gt 0 ]] || rm -f "$UPDATE_PENDING_FILE"

    # An update that leaves the stack down must not report success. This is the
    # exact gap the v6.1.1 -> v6.4.1 field report hit: the update finished, said
    # nothing was wrong, and the operator only discovered the stack was gone when
    # their reverse proxy started serving 502s.
    if [[ "$stack_was_up" == "true" ]] && ! verify_core_running; then
        error "Update to v${new_version} completed its build, but the stack is NOT running."
        error "It was running before the update. Recover with:"
        error "    ./redamon.sh up        (or ./redamon.sh install if images are missing)"
        exit 1
    fi

    echo ""
    if [[ ${#tool_build_failed[@]} -eq 0 ]]; then
        success "Updated to v${new_version}!"
    elif [[ "${tool_build_failed[*]}" == kali-sandbox ]]; then
        warn "Updated to v${new_version}, all but the Kali sandbox image (see the end of this output)."
    else
        warn "Updated to v${new_version}, all but these tool images: ${tool_build_failed[*]} (see the end of this output)."
    fi
    if [[ ${#rebuild_core[@]} -gt 0 || ${#rebuild_tools[@]} -gt 0 ]]; then
        local rebuilt_list="${rebuild_core[*]:+${rebuild_core[*]} }"
        for tool in ${rebuild_tools[@]+"${rebuild_tools[@]}"}; do
            if [[ " ${tool_build_failed[*]-} " == *" $tool "* ]]; then
                rebuilt_list="${rebuilt_list}${tool} (failed) "
            else
                rebuilt_list="${rebuilt_list}${tool} "
            fi
        done
        echo -e "  ${CYAN}Rebuilt:${NC}  ${rebuilt_list% }"
    fi
    if [[ ${#restart_only[@]} -gt 0 ]]; then
        echo -e "  ${CYAN}Restarted:${NC} ${restart_only[*]}"
    fi
    if [[ ${#rebuild_core[@]} -eq 0 && ${#rebuild_tools[@]} -eq 0 && ${#restart_only[@]} -eq 0 ]]; then
        info "No container images or source code needed updating."
    fi
    echo -e "  ${CYAN}Webapp:${NC}  $(_webapp_url)"
    echo ""

    # Auth/db secrets are generated earlier (before the container recreate) so
    # newly-added inbound secrets take effect on this same update — see above.

    # Ensure an admin user exists (prompts if none found)
    ensure_admin
    _confirm_root

    _urlscan_backfill_once
    _old_page_cache_volume_remove_once
    _remove_unpinned_images_once

    # HTTP Traffic Capture. Order matters, and it is the reverse of what it looks
    # like: the capture pair is spawned BY THE ORCHESTRATOR, so it must be
    # reconciled AFTER the orchestrator has been recreated onto the new code, not
    # only after its own image was rebuilt.
    #
    # The early _reconcile_capture_if_running (after the image build above)
    # refreshes the pair onto the new IMAGE, but it necessarily runs while the
    # OLD orchestrator is still serving, so the pair comes back with the old
    # SPAWN SPEC - old mounts, old env. Anything this release adds to that spec
    # (e.g. the supply-chain incident catalog mount) would be missing, silently,
    # until someone toggled capture off and on. Reconciling again here, after the
    # restarts, is what actually applies it. Idempotent and best-effort.
    # Keep it unconditional: it is also what reloads the supply_chain_common
    # modules the ingest worker imports from its bind mount, which no map rule
    # restarts (tests/redamon_update_map_test.sh checks both).
    _reconcile_capture_if_running
    # ...and start it if it was down (a stack recreate leaves the pair stopped).
    ensure_capture_proxy_running

    # Last, so the deploy (and anyone scripting this) cannot read the update as done.
    if [[ ${#tool_build_failed[@]} -gt 0 ]]; then
        local others=()
        for tool in "${tool_build_failed[@]}"; do
            [[ "$tool" == kali-sandbox ]] || others+=("$tool")
        done
        echo ""
        if [[ "$kali_build_failed" == true ]]; then
            error "The Kali sandbox image did not build: each person's sandbox starts from the previous image (none starts"
            error "  where there was none), and the shared Kali container redamon-kali, if this host still has it, was kept."
        fi
        if [[ ${#others[@]} -gt 0 ]]; then
            error "These tool images did not build and still hold the previous release: ${others[*]}."
            error "  Scans that run them use the old image, and a scan refuses to start while the recon image"
            error "  does not match this checkout's code."
        fi
        error "  The build's own output says why: docker compose --profile tools build ${tool_build_failed[*]}"
        error "  Once it builds, run ./redamon.sh update again: it builds the image and finishes this update."
        UPDATE_FINISH_TOLD=true
        exit 1
    fi
}

# Populate the offline OSV database volume (supply-chain feature). Lazy and
# per-ecosystem: never downloaded at install time, only on explicit request or
# first scan. Mirrors the GVM-pull step. Runs osv-scanner's own download inside
# the analyzer image, writing into the read-only-everywhere-else osv_db volume.
cmd_supply_chain_sync() {
    local ecos="${*:-npm}"
    local analyzer_img="redamon-supply-chain-analyzer:latest"
    export_version
    if ! docker image inspect "$analyzer_img" &>/dev/null; then
        info "Supply-chain analyzer image not found, building it (first time only)..."
        if ! compose_build --profile tools build supply-chain-analyzer; then
            error "Could not build $analyzer_img. Build the tool images first: ./redamon.sh update"
            exit 1
        fi
    fi
    docker volume inspect redamon-osv-db &>/dev/null || docker volume create redamon-osv-db >/dev/null
    info "Syncing offline OSV database (ecosystems: $ecos). First npm sync is ~208 MB."
    # Runs as root: the DB volume is root-owned and read-only to every scan
    # container; the sync is the one privileged writer.
    #
    # supply_chain_common MUST be bind-mounted. It is NOT baked into the
    # analyzer image (see scanners/supply_chain_analyzer/Dockerfile - only the
    # entrypoint is COPYed); every other caller mounts it at spawn, and this
    # one did not. Without the mount the sync died with
    #   ModuleNotFoundError: No module named 'supply_chain_common'
    # which left the offline DB empty forever - and an empty DB makes every
    # supply-chain scan fail with "run './redamon.sh supply-chain-sync' first",
    # pointing at the command that could not work.
    if docker run --rm --user root \
        -v redamon-osv-db:/osv-db \
        -v "$SCRIPT_DIR/scanners/supply_chain_common:/app/supply_chain_common:ro" \
        -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv-db \
        -e PYTHONPATH=/app \
        --entrypoint python3 \
        "$analyzer_img" \
        -m supply_chain_common.osv_db_sync --db-path /osv-db --ecosystems "$ecos"; then
        success "OSV database sync complete."
    else
        error "OSV database sync failed."
        exit 1
    fi
}

cmd_sca_intel_sync() {
    local analyzer_img="redamon-supply-chain-analyzer:latest"
    # --seed-only: install the bundled offline copy into an empty volume and never
    # contact the feed. Used by ensure_sca_intel when SCA_INTEL_AUTO_REFRESH=false.
    local mode="" net_args=()
    case "${1:-}" in
        --force)     mode="--force" ;;
        --seed-only) mode="--seed-only"; net_args=(--network none) ;;
        "") ;;
        *) error "Unknown flag: $1 (expected --force or --seed-only)"; exit 1 ;;
    esac
    export_version
    if ! docker image inspect "$analyzer_img" &>/dev/null; then
        info "Supply-chain analyzer image not found, building it (first time only)..."
        if ! compose_build --profile tools build supply-chain-analyzer; then
            error "Could not build $analyzer_img. Build the tool images first: ./redamon.sh update"
            exit 1
        fi
    fi
    docker volume inspect redamon-sca-intel &>/dev/null || docker volume create redamon-sca-intel >/dev/null
    if [[ "$mode" == "--seed-only" ]]; then
        info "Installing the bundled offline incident catalog if the volume is empty (no network)."
    else
        info "Syncing supply-chain incident intel (supplychainattack.org, ~5 MB)."
    fi
    # Same two rules as cmd_supply_chain_sync above:
    #   --user root       the volume is root-owned and read-only to every scanner
    #   supply_chain_common bind-mount is MANDATORY - intel_sync.py is our module
    #                     and is NOT baked into the analyzer image, so without
    #                     this the run dies with ModuleNotFoundError.
    # --network none in seed-only mode makes "never contacts the feed" a property
    # of the container, not just of the code path.
    if docker run --rm --user root ${net_args[@]+"${net_args[@]}"} \
        -v redamon-sca-intel:/sca-intel \
        -v "$SCRIPT_DIR/scanners/supply_chain_common:/app/supply_chain_common:ro" \
        -e PYTHONPATH=/app \
        --entrypoint python3 \
        "$analyzer_img" \
        -m supply_chain_common.intel_sync --out /sca-intel $mode; then
        # The sync printed what happened (synced, up to date, or bundled offline
        # copy installed because the feed is down); all three leave a usable catalog.
        success "Supply-chain incident intel ready."
    else
        # warn, not error: the reason line above says whether a stored catalog was
        # kept, and RedAmon runs normally either way. The exit code still says the
        # refresh did not happen.
        warn "Supply-chain incident intel was not refreshed (reason above). RedAmon runs normally."
        exit 1
    fi
}

ensure_tool_images() {
    local missing=false
    for img in $TOOL_IMAGES; do
        if ! docker image inspect "$img" &>/dev/null; then
            missing=true
            break
        fi
    done
    if [[ "$missing" == "true" ]]; then
        info "Tool images not found, building them (first time only)..."
        export_version
        compose_build --profile tools build
        success "Tool images built."
    fi
}

# Image tags compose would use for the core buildable services. Resolved through
# `docker compose config` rather than hardcoded, because compose derives untagged
# image names from the project name — a clone in a directory not called "redamon",
# or a COMPOSE_PROJECT_NAME override, produces different tags. Empty output means
# "could not resolve", and callers must then not block.
#
# Any leading args are passed to compose as file selectors (e.g. $DEV_COMPOSE),
# so dev mode resolves ITS overrides: dev swaps webapp for a stock node image,
# which the redamon- filter then correctly drops from the required set.
_core_image_names() {
    local files=("$@")
    # `|| true`: the script runs with pipefail, and both a compose failure and a
    # grep that matches nothing are legitimate "cannot resolve" answers here, not
    # errors to abort on. The caller treats empty output as "do not block".
    # shellcheck disable=SC2086
    docker compose ${files[@]+"${files[@]}"} config --images $CORE_BUILD_SERVICES 2>/dev/null \
        | grep '^redamon-' | sort -u || true
}

# Refuse to "start" a stack that has no images to start. Without this, `up` on a
# host whose images were wiped (a build that ran out of disk, a `docker system
# prune`) hands off to `docker compose up -d`, which silently tries to REBUILD
# everything — the same 40GB build that just failed — or exits doing nothing.
# Either way the user sees no explanation, only a 502 later.
ensure_core_images() {
    local names img missing=()
    names="$(_core_image_names "$@")"
    [[ -z "$names" ]] && return 0          # unresolvable: never block on a guess
    while IFS= read -r img; do
        [[ -z "$img" ]] && continue
        docker image inspect "$img" &>/dev/null || missing+=("$img")
    done <<< "$names"

    [[ ${#missing[@]} -eq 0 ]] && return 0

    error "Cannot start RedAmon: ${#missing[@]} core image(s) are missing."
    for img in "${missing[@]}"; do
        error "    ${img}"
    done
    error "Build them with:"
    error "    ./redamon.sh install"
    error "This is normal after a failed update or a 'docker system prune'."
    return 1
}

# True when compose reports at least one RUNNING container for <service>.
# One-off: mask the urlscan tokens earlier releases stored in clear, in the graph
# and in every recon JSON file (tooling/scripts/urlscan_backfill.py). It runs in
# the recon image, which carries the quarantine rules; markers make it once only.
# Best-effort: a failure never fails the update, and the script can be run by hand.
_urlscan_backfill_once() {
    local out="$SCRIPT_DIR/recon/output"
    [[ -f "$out/.urlscan_backfill_v1" && -f "$out/.urlscan_backfill_graph_v1" ]] && return 0
    if ! _service_running neo4j || ! docker image inspect redamon-recon >/dev/null 2>&1; then
        warn "urlscan backfill skipped: Neo4j or the recon image is not available."
        warn "  Run it later: see tooling/scripts/urlscan_backfill.py"
        return 0
    fi
    mkdir -p "$out"
    info "Masking urlscan values stored by earlier releases (one-off)..."
    NEO4J_PASSWORD="$(_env_get NEO4J_PASSWORD)" docker run --rm --network host \
        -v "$SCRIPT_DIR:/repo:ro" -v "$out:/data/recon-output" -w /repo \
        -e PYTHONPATH=/repo:/repo/recon -e HOME=/tmp \
        -e NEO4J_URI="bolt://localhost:$(_env_get NEO4J_BOLT_PORT | grep -E '^[0-9]+$' || echo 7687)" \
        -e NEO4J_USER="$(_env_get NEO4J_USER | grep . || echo neo4j)" -e NEO4J_PASSWORD \
        --entrypoint python redamon-recon tooling/scripts/urlscan_backfill.py --apply \
        || warn "urlscan backfill did not finish; run it again by hand (tooling/scripts/urlscan_backfill.py)"
}

# One-off: Tradecraft 1.x kept a page cache in the volume named below; 2.0 keeps its
# pages in Postgres and the agent no longer mounts it (T9.4). Called after the agent was
# recreated without the mount, so nothing holds the volume. A volume still in use (an agent
# container left from the old release) is a warning, never a failure: the marker is then not
# written and the next update tries again. Never touches .env (R-001). The volume held only pages
# 1.x had downloaded and could download again (§7 item 12): an operator who wants it kept anyway
# creates the marker first (touch .tradecraft-cache-removed), and this never runs.
OLD_PAGE_CACHE_VOLUME="redamon_tradecraft_cache"
OLD_PAGE_CACHE_MARKER="$SCRIPT_DIR/.tradecraft-cache-removed"
_old_page_cache_volume_remove_once() {
    [[ -f "$OLD_PAGE_CACHE_MARKER" ]] && return 0
    if docker volume inspect "$OLD_PAGE_CACHE_VOLUME" >/dev/null 2>&1; then
        if ! docker volume rm "$OLD_PAGE_CACHE_VOLUME" >/dev/null 2>&1; then
            warn "The old Tradecraft page cache (volume $OLD_PAGE_CACHE_VOLUME) is still in use; it is removed at the next update."
            warn "  Or remove it by hand once no container uses it: docker volume rm $OLD_PAGE_CACHE_VOLUME"
            return 0
        fi
        info "Removed the old Tradecraft page cache (volume $OLD_PAGE_CACHE_VOLUME)."
    fi
    touch "$OLD_PAGE_CACHE_MARKER" 2>/dev/null || true
}

_service_running() {
    local svc="$1" ids id state
    ids="$(docker compose ps -q "$svc" 2>/dev/null)" || return 1
    [[ -n "$ids" ]] || return 1
    while IFS= read -r id; do
        [[ -z "$id" ]] && continue
        state="$(docker inspect -f '{{.State.Running}}' "$id" 2>/dev/null || echo false)"
        [[ "$state" == "true" ]] && return 0
    done <<< "$ids"
    return 1
}

# Confirm the stack is actually serving before anything announces that it is.
# `docker compose up -d` exits 0 once containers are CREATED, so a container that
# dies a second later (bad env, unwritable volume, OOM) still leaves a green exit
# code. Printing "RedAmon is ready!" over that is how a broken host stays broken:
# the operator trusts the banner and only learns otherwise from a 502 served by
# whatever proxy sits in front of :3000.
verify_core_running() {
    local failed=() svc
    for svc in webapp agent; do
        _service_running "$svc" || failed+=("$svc")
    done
    [[ ${#failed[@]} -eq 0 ]] && return 0

    error "RedAmon did not start: ${failed[*]} not running."
    error "Nothing is listening on port 3000. Diagnose with:"
    error "    docker compose ps -a"
    for svc in "${failed[@]}"; do
        error "    docker compose logs --tail 50 ${svc}"
    done
    return 1
}

cmd_up_dev() {
    ensure_logs_dir
    require_plugin_engine || exit 1
    _warn_update_pending
    _migrate_reorg_layout
    _migrate_legacy_kbase_flag
    _kb_export_env
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)

    local gvm_flag="false"
    if is_gvm_enabled; then
        gvm_flag="true"
    fi

    # shellcheck disable=SC2086
    if ! ensure_core_images $DEV_COMPOSE $GPU_COMPOSE_ARGS $CORE_COMPOSE_ARGS; then
        exit 1
    fi

    ensure_tool_images
    ensure_auth_secrets
    mcp_server_preflight || exit 1
    # Explicit -f files ignore COMPOSE_FILE, so the dev calls pass PLUGINS_COMPOSE_ARGS
    # and CORE_COMPOSE_ARGS.
    _plugins_prepare || exit 1
    _core_updater_prepare || true
    if [[ -n "$(_core_plugin_ids)" ]]; then
        warn "In dev mode the webapp runs from the source tree, which holds no Core plugin: their pages are missing."
    fi
    ensure_volume_ownership
    ensure_osv_db
    ensure_sca_intel
    ensure_db_secrets

    info "Starting RedAmon in DEV mode (GVM: ${gvm_flag})..."
    _retire_shared_kali
    _ensure_pentest_net

    local gvm_start="$gvm_flag"
    if [[ "$gvm_flag" == "true" ]] && ! pull_gvm_images; then
        gvm_start=false
        _warn_starting_without_gvm
    fi
    if [[ "$gvm_start" == "true" ]]; then
        # shellcheck disable=SC2086
        docker compose $DEV_COMPOSE $GPU_COMPOSE_ARGS $PLUGINS_COMPOSE_ARGS $CORE_COMPOSE_ARGS up -d
    else
        # shellcheck disable=SC2086
        docker compose $DEV_COMPOSE $GPU_COMPOSE_ARGS $PLUGINS_COMPOSE_ARGS $CORE_COMPOSE_ARGS up -d $CORE_SERVICES
    fi

    # Verify BEFORE announcing. See verify_core_running().
    if ! verify_core_running; then
        exit 1
    fi
    # shellcheck disable=SC2086
    plugins_converge $DEV_COMPOSE $GPU_COMPOSE_ARGS $PLUGINS_COMPOSE_ARGS $CORE_COMPOSE_ARGS || exit 1
    _core_updater_converge

    # Show "ready" banner before the KB prompt so the user knows the app
    # is already usable (they can Ctrl+C the KB question and start working).
    echo ""
    echo -e "  ${GREEN}${BOLD}==========================================================${NC}"
    echo -e "  ${GREEN}${BOLD}  RedAmon DEV is ready!${NC}"
    echo -e "  ${GREEN}${BOLD}  Open ${CYAN}$(_webapp_url)${GREEN}${BOLD} in your browser (hot-reload)${NC}"
    echo -e "  ${GREEN}${BOLD}==========================================================${NC}"
    echo ""

    # Ensure an admin user exists (prompts if none found)
    ensure_admin

    # HTTP Traffic Capture: start the orchestrator-spawned proxy if the master
    # switch is on (it is not compose-managed, so `up`/restart won't bring it back).
    ensure_capture_proxy_running

    # Refresh the Knowledge Base if enabled (behavior B -- always run ingest,
    # trust manifest dedup). Same rationale as cmd_up. Dev mode still benefits
    # from fresh KB on restart.
    if is_kb_enabled; then
        echo ""
        local kb_profile
        kb_profile=$(_kb_choose_profile)

        if _kb_bootstrap "$kb_profile"; then
            success "Knowledge Base ready (profile: ${kb_profile})"
        else
            warn "KB refresh failed -- agent will start with the existing KB state"
            warn "Retry with: ./redamon.sh kb build ${kb_profile}"
        fi
    fi
}

cmd_up() {
    ensure_logs_dir
    require_plugin_engine || exit 1
    _refuse_stale_images || exit 1
    _migrate_reorg_layout
    _migrate_legacy_kbase_flag
    _kb_export_env
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)

    local gvm_mode="false"
    if is_gvm_enabled; then
        gvm_mode="true"
    fi

    # Memory governor (Part 4): refuse to start if the host can't hold the core
    # services, and export adaptive per-service memory caps for docker-compose.
    if ! preflight_ram_gate; then
        exit 1
    fi

    # Nothing can start if nothing was ever built. Check before the tool-image
    # build below, so a wiped host is told to run `install` in one second rather
    # than after a long tool build that still leaves the core services missing.
    if ! ensure_core_images; then
        exit 1
    fi

    # Warn (never block) on a nearly-full disk: scans write into volumes, and
    # Postgres/Neo4j fail hard when the filesystem fills under them.
    local free_gb=""
    free_gb="$(_disk_free_gb "$(_docker_disk_path)")" || true
    # Proportional, not a flat 10GB: on the 500GB disk of the incident this work
    # came from, 10GB is 2% -- it would have warned only long after 97% full.
    local disk_warn_gb; disk_warn_gb="$(_disk_reserve_gb "$(_docker_disk_path)")"
    if [[ -n "$free_gb" && "$free_gb" -lt "$disk_warn_gb" ]]; then
        warn "Only ${free_gb}GB free on the Docker filesystem (want ~${disk_warn_gb}GB). Scans and the database need room."
        warn "  Reclaim space with: ./redamon.sh prune"
        # Below the absolute floor this stops being advisory: Postgres and Neo4j
        # fail hard when the filesystem fills under them, and a scan writing into
        # a volume is how that happens.
        if ! preflight_disk_gate "$DISK_PARTIAL_BUILD_GB" "start the stack"; then
            return 1
        fi
    fi

    export_resource_caps
    setup_zram   # optional one-time compressed-swap cushion (REDAMON_ENABLE_ZRAM=1)

    ensure_tool_images
    ensure_auth_secrets
    mcp_server_preflight || exit 1
    # Before the first `up`: it loads the plugins overlay into COMPOSE_FILE.
    _plugins_prepare || exit 1
    _core_updater_prepare || true
    ensure_volume_ownership
    ensure_osv_db
    ensure_sca_intel
    ensure_db_secrets

    info "Starting RedAmon (GVM: ${gvm_mode})..."

    # Pull GVM images with retry (large images, unreliable registry)
    local gvm_start="$gvm_mode"
    if [[ "$gvm_mode" == "true" ]] && ! pull_gvm_images; then
        gvm_start=false
        _warn_starting_without_gvm
    fi

    _retire_shared_kali
    _ensure_pentest_net
    if [[ "$gvm_start" == "true" ]]; then
        gvm_up_or_diagnose
    else
        # shellcheck disable=SC2086
        docker compose up -d $CORE_SERVICES
    fi

    # Verify BEFORE announcing. See verify_core_running().
    if ! verify_core_running; then
        exit 1
    fi
    plugins_converge || exit 1
    _core_updater_converge

    # Show "ready" banner before the KB prompt so the user knows the app
    # is already usable (they can Ctrl+C the KB question and start working).
    echo ""
    echo -e "  ${GREEN}${BOLD}==========================================================${NC}"
    echo -e "  ${GREEN}${BOLD}  RedAmon is ready!${NC}"
    echo -e "  ${GREEN}${BOLD}  Open ${CYAN}$(_webapp_url)${GREEN}${BOLD} in your browser${NC}"
    echo -e "  ${GREEN}${BOLD}==========================================================${NC}"
    echo ""

    # Ensure an admin user exists (prompts if none found)
    ensure_admin

    # HTTP Traffic Capture: start the orchestrator-spawned proxy if the master
    # switch is on (it is not compose-managed, so `up`/restart won't bring it back).
    ensure_capture_proxy_running

    # Refresh the Knowledge Base if enabled. Behavior B: always run the ingest
    # pipeline on up. The two-layer dedup (file hashes + manifest) skips
    # unchanged work, and NVD uses the `since` mechanism for incremental
    # updates -- so a routine restart is ~20-30s even though it touches the
    # network. First-ever up is ~2-3 min (full NVD fetch + embedding).
    # Fresh-clone scenario: no FAISS on disk -> full bootstrap.
    if is_kb_enabled; then
        echo ""
        local kb_profile
        kb_profile=$(_kb_choose_profile)

        if _kb_bootstrap "$kb_profile"; then
            success "Knowledge Base ready (profile: ${kb_profile})"
        else
            warn "KB refresh failed -- agent will start with the existing KB state"
            warn "Retry with: ./redamon.sh kb build ${kb_profile}"
        fi
    fi
}

cmd_down() {
    info "Stopping RedAmon..."
    # The on-demand LLM + any in-flight AI scan containers are orchestrator-spawned
    # (not compose-managed), so stop them too — otherwise the local LLM keeps
    # holding RAM after `down`.
    _sandbox_stop_all_post || true
    remove_spawned_containers --stop-sandboxes
    _retire_shared_kali
    # --profile plugins: older Compose leaves profile containers running otherwise.
    docker compose --profile plugins --profile core-updater down
    # Again: a sandbox the orchestrator started while compose was stopping it.
    remove_spawned_containers --stop-sandboxes
    success "All services stopped. Volumes and images preserved."
}

cmd_clean() {
    warn "This will remove all RedAmon containers and images."
    warn "Your data (databases, reports, scan results) will be preserved in Docker volumes."
    echo ""
    read -erp "Continue? [y/N] " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        info "Cancelled."
        return
    fi

    info "Stopping containers..."
    _sandbox_stop_all_post || true
    remove_spawned_containers --stop-sandboxes
    docker compose --profile tools --profile plugins --profile core-updater down
    # Again: a sandbox the orchestrator started while compose was stopping it.
    remove_spawned_containers --stop-sandboxes

    info "Removing RedAmon images..."
    remove_redamon_images
    docker image prune -f >/dev/null 2>&1 || true

    local kept
    kept=$(docker ps -aq "${_SANDBOX_LABEL_FILTERS[@]}" --filter "$(_sandbox_owner_filter)" 2>/dev/null | wc -l | tr -d ' ')
    if [[ "${kept:-0}" -gt 0 ]]; then
        info "${kept} stopped Kali sandbox(es) are kept, with the Kali image they use, so their reverse-shell"
        info "ports stay held for their people; the next start removes them, and ./redamon.sh purge does now."
    fi
    success "All RedAmon containers and images removed. Volumes preserved."
    echo ""
    info "To reinstall: ./redamon.sh install"
}

# On demand, for a small disk: the cleanup install and update run after a build, plus
# the build cache that a failed build or a hand-run `docker compose build` left
# (prune_stale_build_cache runs only after redamon.sh's own build succeeds). Plain
# `builder prune`, never `-a`: what `-a` adds is the cache of the images' own layers,
# which stay on disk anyway, so it frees nothing more and makes the next build cold.
cmd_prune() {
    local yes=false
    case "${1:-}" in
        "") ;;
        -y|--yes) yes=true ;;
        *) error "Unknown option: $1 (usage: ./redamon.sh prune [--yes])"; exit 1 ;;
    esac
    if ! docker info >/dev/null 2>&1; then
        error "Docker is not running."
        exit 1
    fi

    info "This removes what RedAmon does not need to run:"
    echo "    - Docker build cache that is not part of an image (left by a failed or hand-run build)"
    echo "    - old versions of RedAmon's images, and tool images pulled by tag before versions were pinned"
    info "Running services, your data and the images RedAmon runs are kept."
    warn "The build cache belongs to the whole Docker host: other projects' unused cache goes too."
    warn "If an install or update failed, its retry builds from the start."
    if [[ "$yes" != true ]]; then
        local confirm=""
        read -erp "Continue? [y/N] " confirm || true
        if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
            info "Cancelled."
            return 0
        fi
    fi

    local path before after images_out="" cache_out="" images_total cache_total
    path="$(_docker_disk_path)"
    before="$(_disk_free_gb "$path")"
    if _protect_pinned_images; then
        _remove_superseded_pinned_images
        if _remove_unpinned_images; then
            touch "$UNPINNED_IMAGES_MARKER" 2>/dev/null || true
        fi
        images_out="$(docker image prune -f 2>/dev/null)" || true
    else
        warn "Old image versions kept: reading versions/pins.json needs python3."
    fi
    cache_out="$(docker builder prune -f 2>/dev/null)" || true
    after="$(_disk_free_gb "$path")"

    images_total="$(awk -F': *' '/^Total reclaimed space:/ {print $2}' <<< "$images_out" | tail -1)"
    cache_total="$(awk '/^Total:/ {print $NF}' <<< "$cache_out" | tail -1)"
    success "Build cache freed: ${cache_total:-0B}. Dangling images freed: ${images_total:-0B}."
    if [[ -n "$before" && -n "$after" ]]; then
        info "Free on ${path}: ${after}GB (was ${before}GB)."
    fi
}

cmd_purge() {
    echo ""
    warn "This will PERMANENTLY DELETE:"
    warn "  - All RedAmon containers and images"
    warn "  - ALL DATA: PostgreSQL, Neo4j, GVM feeds, reports, scan results"
    warn "  - Every person's Kali sandbox output (mcp/output/users) and reverse-shell port holds"
    warn "  - Every project's saved logs (./logs: scans, agent chats, Triage and CodeFix runs)"
    warn "  - The installed Core plugins"
    warn "  - Host-side KB index state (FAISS index, manifest, last-ingest marker)"
    warn "  - KB dedup state (.manifest.json, .file_hashes.json)"
    warn "  - Downloaded source files under services/knowledge_base/data/cache are PRESERVED"
    echo ""
    echo -e "${RED}${BOLD}This action cannot be undone.${NC}"
    echo ""
    read -erp "Type 'yes' to confirm: " confirm
    if [[ "$confirm" != "yes" ]]; then
        info "Cancelled."
        return
    fi

    info "Stopping containers and removing volumes..."
    # Remove orchestrator-spawned containers FIRST: the on-demand local LLM holds
    # the models volume, so `down --volumes` can't remove it until that container
    # is gone.
    remove_spawned_containers
    docker compose --profile tools --profile plugins --profile core-updater down --volumes --remove-orphans
    # Again: a sandbox the orchestrator started while compose was stopping it.
    remove_spawned_containers
    # `compose down --volumes` only removes volumes attached to the services it
    # actually loaded, so several always survive and a "purge" silently keeps
    # data: capture_* (the proxy/ingest are orchestrator-spawned, not compose
    # services), the webapp dev caches (webapp_next_cache / webapp_node_modules
    # live in docker-compose.dev.yml, unknown to a plain `compose`), and
    # profile-gated volumes like kb_data. Sweep EVERY remaining <project>_*
    # volume by name so purge truly leaves nothing behind.
    local _proj; _proj="$(compose_project_name)"
    docker volume ls --format '{{.Name}}' 2>/dev/null \
        | grep -E "^${_proj}_" \
        | xargs -r docker volume rm >/dev/null 2>&1 || true
    # Belt-and-suspenders: explicitly drop the local-LLM models volume in case it
    # was created outside the compose lifecycle (its name is not <project>_-prefixed).
    docker volume rm "$LOCAL_LLM_VOLUME" >/dev/null 2>&1 || true
    # Networks created at RUNTIME by the orchestrator (no compose service is
    # attached to them), so `compose down` never removes them.
    docker network rm redamon-codefix-net >/dev/null 2>&1 || true
    docker network rm "${TRUFFLEHOG_NETWORK:-redamon-trufflehog-net}" >/dev/null 2>&1 || true
    _purge_kali_sandbox_resources
    _purge_kali_sandbox_output
    _purge_logs
    find "$SCRIPT_DIR/core-plugins" -mindepth 1 -maxdepth 1 ! -name README.md -exec rm -rf {} + 2>/dev/null \
        || warn "Could not remove every installed Core plugin from core-plugins/; remove them by hand."
    # No profile of the down above has a service on it (_ensure_pentest_net).
    docker network rm "${_proj}_pentest-net" >/dev/null 2>&1 || true
    # Per-run TruffleHog scratch dirs (job file + findings before publication).
    # One per project+source, so bounded — but `purge` claims to leave nothing.
    # (/tmp/redamon/trufflehog_* is where releases before 8.1.1 kept them.)
    rm -rf /tmp/redamon-trufflehog/trufflehog_* /tmp/redamon/trufflehog_* >/dev/null 2>&1 || true
    # The volumes the Docker broker mounts host folders through. Removing one
    # removes the volume only, never the folder it stands for.
    docker volume ls -q --filter 'name=^redamon-bind-' 2>/dev/null \
        | xargs -r docker volume rm >/dev/null 2>&1 || true
    # JS Recon's TruffleHog stage dirs: copies of a target's JavaScript, which a
    # run removes itself unless its container was killed or crashed.
    rm -rf /tmp/redamon/js_recon_th_* >/dev/null 2>&1 || true

    info "Removing RedAmon images..."
    remove_redamon_images
    docker image prune -f >/dev/null 2>&1 || true

    # Host-side KB state files that must be wiped in lockstep with the
    # Neo4j volume. Leaving these behind after a purge causes a
    # split-brain on reinstall: Neo4j is empty but FAISS still has
    # stale vectors, and the dedup layers still think every chunk is
    # already ingested, so the bootstrap build becomes a no-op and
    # Neo4j stays empty.
    #
    # The on-disk content under services/knowledge_base/data/cache (tarballs,
    # CSVs, YAML templates, markdown) is deliberately preserved —
    # those are ~30+ MB of downloaded source files that don't need to
    # be re-fetched from GitHub/GitLab/NVD on every reinstall. What we
    # DO wipe are the dedup sidecars that model "what Neo4j already
    # has":
    #   - .manifest.json          (chunk-level hash dedup, Layer 2)
    #   - .file_hashes.json       (file-level hash dedup, Layer 1)
    # These live inside data/cache but are state, not content.
    info "Removing host-side KB index state..."
    # These files are created by Docker (root-owned), so normal rm may fail.
    # Try without sudo first; escalate only if needed.
    local kb_files=(
        "$SCRIPT_DIR/services/knowledge_base/data/index.faiss"
        "$SCRIPT_DIR/services/knowledge_base/data/chunk_ids.json"
        "$SCRIPT_DIR/services/knowledge_base/data/index.faiss.manifest.json"
        "$SCRIPT_DIR/services/knowledge_base/data/.last_ingest"
    )
    if ! rm -f "${kb_files[@]}" 2>/dev/null; then
        warn "Root-owned files detected, elevating with sudo..."
        # Non-fatal: a sudo-less / non-interactive run must not abort purge here
        # and leave the later volume/flag cleanup undone. Worst case these stale
        # FAISS files remain, which only matters if KB is later re-enabled.
        sudo rm -f "${kb_files[@]}" || warn "Could not remove root-owned KB index files; remove manually: sudo rm -f ${kb_files[*]}"
    fi

    info "Removing host-side KB dedup state (manifest + file hashes)..."
    if ! rm -f "$SCRIPT_DIR/services/knowledge_base/data/cache/.manifest.json" 2>/dev/null; then
        sudo rm -f "$SCRIPT_DIR/services/knowledge_base/data/cache/.manifest.json" \
            || warn "Could not remove root-owned KB manifest; remove manually with sudo."
    fi
    # Wipe every per-source .file_hashes.json without touching the
    # downloaded content alongside it. -print is for operator feedback.
    if [[ -d "$SCRIPT_DIR/services/knowledge_base/data/cache" ]]; then
        if ! find "$SCRIPT_DIR/services/knowledge_base/data/cache" \
            -type f -name '.file_hashes.json' -print -delete \
            2>/dev/null; then
            sudo find "$SCRIPT_DIR/services/knowledge_base/data/cache" \
                -type f -name '.file_hashes.json' -print -delete \
                2>/dev/null || true
        fi
    fi

    rm -f "$GVM_FLAG_FILE"
    rm -f "$KBASE_FLAG_FILE"
    rm -f "$KBASE_DISABLED_FLAG_FILE"
    rm -f "$LEGACY_SKIPKBASE_FLAG_FILE"
    rm -f "$GPU_ENABLED_FLAG_FILE" "$GPU_DISABLED_FLAG_FILE" "$TORCH_VARIANT_MARKER"
    success "Full cleanup complete. All RedAmon data and images have been removed."
    echo ""
    info "To reinstall: ./redamon.sh install"
}

# Operational memory view for `status`.
#
# WHY: status printed version, flags, KB counts and `docker compose ps` -- no
# restart counts, no OOM flag, no disk. The operator whose 502 investigation
# started this work had to run `docker inspect --format '{{.RestartCount}}'` by
# hand to find the cause. An OOM kill is the single most useful thing this
# command can tell you, so it says it.
_status_memory_report() {
    echo ""
    echo -e "  ${CYAN}Memory:${NC}"

    # The computed allocation (does not touch .env; status must stay read-only).
    if allocate_memory >/dev/null 2>&1 || [[ "${_ALLOC_TOTAL_MB:-0}" -gt 0 ]]; then
        printf '    host %sMB  |  os %sMB  services %sMB  scan pool %sMB  (burst %s%%)\n' \
            "$_ALLOC_TOTAL_MB" "$_ALLOC_OS_MB" "$_ALLOC_SERVICES_MB" "$_ALLOC_SCAN_MB" "${_ALLOC_BURST_PCT:-?}"
    fi

    local any=0 c name mem restarts oomk drift
    while read -r c; do
        [[ -z "$c" ]] && continue
        read -r mem restarts oomk <<< "$(docker inspect "$c" \
            --format '{{.HostConfig.Memory}} {{.RestartCount}} {{.State.OOMKilled}}' 2>/dev/null)"
        [[ -z "$mem" ]] && continue
        name="${c#redamon-}"
        drift=""
        # Drift: a running container whose cap differs from what we would compute
        # now. Usually means a bare `docker compose up` bypassed the governor --
        # on a deploy host that ALSO republishes ports off loopback.
        local want; want="$(_status_expected_mb "$name")"
        if [[ -n "$want" && "$mem" != "0" ]] && [[ $(( mem / 1048576 )) -ne "$want" ]]; then
            drift=" ${YELLOW}(expected ${want}MB)${NC}"
        fi
        if [[ "$oomk" == "true" ]]; then
            echo -e "    ${RED}OOM-KILLED${NC}  ${c} (cap $(( mem / 1048576 ))MB, restarts ${restarts})"
            any=1
        elif [[ "${restarts:-0}" -gt 0 ]]; then
            echo -e "    ${YELLOW}restarts=${restarts}${NC}  ${c} (cap $(( mem / 1048576 ))MB)${drift}"
            any=1
        elif [[ -n "$drift" ]]; then
            echo -e "    ${c}: $(( mem / 1048576 ))MB${drift}"
            any=1
        fi
    done <<< "$(docker ps --format '{{.Names}}' 2>/dev/null | grep '^redamon-' || true)"
    [[ "$any" -eq 0 ]] && echo -e "    ${GREEN}no OOM kills, no restarts, no cap drift${NC}"

    # Disk: the incident had 187GB used against ~70GB of images, and nothing
    # surfaced the missing ~117GB of build cache and volumes.
    local path free reserve
    path="$(_docker_disk_path)"; free="$(_disk_free_gb "$path")"
    reserve="$(_disk_reserve_gb "$path")"
    if [[ -n "$free" ]]; then
        if [[ "$free" -lt "$reserve" ]]; then
            echo -e "    ${YELLOW}disk: ${free}GB free on ${path} (want ~${reserve}GB) -- docker system df${NC}"
        else
            echo -e "    disk: ${free}GB free on ${path}"
        fi
    fi
}

# The containers the GVM feed check reads (tests point them at a copy of the stack).
_GVMD_CONTAINER=redamon-gvm-gvmd
_GVM_PG_CONTAINER=redamon-gvm-postgres

# The VTs in gvmd's database; empty when it cannot be read (gvmd still creating it).
_gvm_vt_count() {
    docker exec "$_GVM_PG_CONTAINER" psql -U gvmd -d gvmd -tAc 'SELECT count(*) FROM nvts' \
        2>/dev/null | tr -dc '0-9' || true
}

# The processes the kernel killed in gvmd's container for its memory cap since the
# container started (cgroup v2, else v1); empty when it cannot be read.
_gvmd_oom_kills() {
    docker exec "$_GVMD_CONTAINER" sh -c \
        'cat /sys/fs/cgroup/memory.events 2>/dev/null || cat /sys/fs/cgroup/memory/memory.oom_control 2>/dev/null' \
        2>/dev/null | awk '$1 == "oom_kill" { print $2; exit }' || true
}

# gvmd holds no VTs until it has imported the VT feed, and a memory cap below what
# that import needs kills it partway, over and over, while the container still
# looks healthy and scans wait for scan configs that never come (#268). Say which:
# imported, still on its way, or stuck, with the fix for the last.
_status_gvm_feed_report() {
    is_gvm_enabled || return 0
    local state cap_bytes cap_mb vts kills want_mb want_gb fix
    read -r state cap_bytes <<< "$(docker inspect -f '{{.State.Status}} {{.HostConfig.Memory}}' \
        "$_GVMD_CONTAINER" 2>/dev/null)"
    # Not running: the container table above already says so.
    [[ "$state" == "running" ]] || return 0
    [[ "$cap_bytes" =~ ^[0-9]+$ ]] || cap_bytes=0
    cap_mb=$(( cap_bytes / 1048576 ))

    echo ""
    echo -e "  ${CYAN}GVM feed:${NC}"
    vts="$(_gvm_vt_count)"
    if [[ -z "$vts" ]]; then
        echo -e "    ${YELLOW}gvmd's database cannot be read yet${NC} (gvmd is still starting)"
        return 0
    fi
    if [[ "$vts" -gt 0 ]]; then
        echo -e "    ${GREEN}${vts} VTs imported${NC}"
        return 0
    fi

    kills="$(_gvmd_oom_kills)"
    [[ "$kills" =~ ^[0-9]+$ ]] || kills=0
    if [[ "$kills" -eq 0 && ( "$cap_mb" -eq 0 || "$cap_mb" -ge "$_GVMD_MIN_MB" ) ]]; then
        echo -e "    ${YELLOW}0 VTs imported so far.${NC} gvmd imports the VT feed after the SecInfo data: ~30 min on a first start."
        return 0
    fi

    # A cap of 1.5x the one that failed, and never below the import's own floor.
    want_mb=$(( cap_mb * 3 / 2 ))
    [[ "$want_mb" -lt "$_GVMD_MIN_MB" ]] && want_mb="$_GVMD_MIN_MB"
    want_gb=$(( (want_mb + 1023) / 1024 ))
    if _mem_pinned GVMD_MEM; then
        fix="GVMD_MEM is pinned in .env at $(_env_knob GVMD_MEM): raise it to ${want_gb}g, then run ./redamon.sh up"
    elif [[ "$cap_mb" -lt "$_GVMD_MIN_MB" ]]; then
        fix="Run ./redamon.sh up: it recreates gvmd with at least ${_GVMD_MIN_MB}MB"
    else
        fix="Add GVMD_MEM=${want_gb}g to .env, outside the memory governor's block, then run ./redamon.sh up"
    fi
    if [[ "$kills" -gt 0 ]]; then
        echo -e "    ${RED}VT feed NOT imported:${NC} 0 VTs, and the kernel killed gvmd ${kills} time(s) at its memory cap (${cap_mb}MB)."
        echo -e "    gvmd starts the import over each time and never finishes it. ${fix}."
    else
        echo -e "    ${RED}VT feed will not import:${NC} 0 VTs, and gvmd's memory cap (${cap_mb}MB) is below the ${_GVMD_MIN_MB}MB its import needs."
        echo -e "    ${fix}."
    fi
}

# The MB this service should have, from the allocation just computed.
_status_expected_mb() {
    local svc="$1" i n=${#_ALLOC_NAMES[@]} key
    case "$svc" in
        webapp) key=WEBAPP ;; agent) key=AGENT ;; neo4j) key=NEO4J ;;
        postgres) key=POSTGRES ;;
        recon-orchestrator) key=RECON_ORCHESTRATOR ;; docker-broker) key=DOCKER_BROKER ;;
        capture-proxy) key=CAPTURE_PROXY ;; traffic-ingest) key=TRAFFIC_INGEST ;;
        plugin-runner) key=PLUGIN_RUNNER ;;
        *) return ;;
    esac
    for (( i = 0; i < n; i++ )); do
        [[ "${_ALLOC_NAMES[$i]}" == "$key" ]] && { printf '%s' "${_ALLOC_MB[$i]}"; return; }
    done
}

# Report any CORE service that is not running. A container that exited or is
# restart-looping still resolves to nothing in Docker's embedded DNS, so the
# webapp's calls to it fail with ENOTFOUND and the operator sees an error next
# to whatever form they were filling in (issue #184). Naming the dead service
# here is the difference between a 30-second fix and a bug report.
_status_core_service_report() {
    local svc state down=() have_any=0
    for svc in $CORE_SERVICES; do
        # `ps -a --format` prints one line per container; empty means the
        # service has no container at all (never created, or removed).
        state="$(docker compose ps -a --format '{{.State}}' "$svc" 2>/dev/null | head -1)"
        [[ -n "$state" ]] && have_any=1
        [[ "$state" == "running" ]] && continue
        down+=("${svc}: ${state:-not created}")
    done

    # No container for ANY core service: this is a clone that was never
    # installed, not an outage. Calling it one would hand a new user the wrong
    # command - `up` cannot start images that were never built.
    if (( have_any == 0 )); then
        echo ""
        echo -e "  ${YELLOW}No RedAmon services are installed yet.${NC} Run: ./redamon.sh install"
        return 0
    fi

    if (( ${#down[@]} > 0 )); then
        echo ""
        echo -e "  ${RED}Core services NOT running:${NC}"
        for svc in "${down[@]}"; do
            echo -e "    ${RED}x${NC} ${svc}"
        done
        echo -e "  ${YELLOW}The webapp reaches these by container name, so while one is down the UI"
        echo -e "  fails with 'ENOTFOUND <name>'. Inspect with:${NC}"
        echo "    docker compose logs --tail=100 <service>"
        echo -e "  ${YELLOW}then bring it back with:${NC} ./redamon.sh up"
    fi
}

cmd_status() {
    _migrate_reorg_layout
    _migrate_legacy_kbase_flag

    local version
    version="$(get_version)"

    print_banner
    echo -e "  ${CYAN}Version:${NC}       v${version}"
    _status_update_report "$version"

    # GVM feature gate
    if is_gvm_enabled; then
        echo -e "  ${CYAN}GVM_ENABLED:${NC}   ${GREEN}true${NC}"
    else
        echo -e "  ${CYAN}GVM_ENABLED:${NC}   false"
    fi

    # PyTorch build variant, read from the FROZEN marker (not re-detected): this
    # is what the installed images actually contain. "not built yet" on a clone
    # that has never run install/update.
    local _tv
    _tv="$(cat "$TORCH_VARIANT_MARKER" 2>/dev/null)" || _tv=""
    case "$_tv" in
        gpu) echo -e "  ${CYAN}TORCH_BUILD:${NC}   ${GREEN}gpu (CUDA)${NC}" ;;
        cpu) echo -e "  ${CYAN}TORCH_BUILD:${NC}   cpu" ;;
        *)   echo -e "  ${CYAN}TORCH_BUILD:${NC}   not built yet" ;;
    esac

    # KB feature gate (from kb_config.yaml / env var)
    if is_kb_enabled; then
        echo -e "  ${CYAN}KB_ENABLED:${NC}    ${GREEN}true${NC}"
    else
        echo -e "  ${CYAN}KB_ENABLED:${NC}    false"
    fi

    _status_plugins_report
    _status_core_plugins_report

    # KB data state — always shown, independent of KB_ENABLED
    local faiss_count neo4j_count kb_state
    faiss_count=$(_kb_get_faiss_count)
    neo4j_count=$(_kb_get_neo4j_count)

    if [[ "$faiss_count" == "0" && "$neo4j_count" == "0" ]]; then
        kb_state="${YELLOW}empty${NC}"
    elif [[ "$faiss_count" == "unknown" || "$neo4j_count" == "unknown" ]]; then
        kb_state="${YELLOW}unknown${NC}"
    elif [[ "$faiss_count" == "0" || "$neo4j_count" == "0" ]]; then
        kb_state="${YELLOW}partial${NC}"
    else
        kb_state="${GREEN}populated${NC}"
    fi
    echo -e "  ${CYAN}KB:${NC}            ${kb_state} (FAISS: ${faiss_count} vectors; NEO4J: ${neo4j_count} chunks)"

    echo ""

    # Container list — filter to redamon containers only. Keeps the header
    # row and any container whose name starts with "redamon-".
    # `-a`, not a bare `ps`: without it an EXITED core service is simply absent
    # from the table, so a crashed agent looked like a clean stack while the UI
    # failed with "getaddrinfo ENOTFOUND agent" (issue #184).
    docker compose ps -a | grep -E '^(NAME|redamon-)' || {
        # grep returns non-zero if no lines match (no containers at all).
        # Fall back to plain ps so the user still sees the "no services" message.
        docker compose ps -a
    }

    _status_core_service_report

    _status_memory_report

    _status_gvm_feed_report

    # Orchestrator-spawned AI containers (NOT compose-managed, so absent above):
    # the on-demand local LLM + any in-flight AI Attack Surface scan containers.
    local spawned
    spawned=$(docker ps "${SPAWNED_CONTAINER_NAME_FILTERS[@]}" \
                --format '    {{.Names}}  ({{.Status}})' 2>/dev/null || true)
    if [[ -n "$spawned" ]]; then
        echo ""
        echo -e "  ${CYAN}AI Attack Surface (on-demand, orchestrator-spawned):${NC}"
        echo "$spawned"
    fi

    _status_kali_sandboxes
}

# The Version line is the checkout's VERSION, not what runs: an update that stopped
# after its pull, or a manual `git pull`, leaves the services on older images under a
# version number that says otherwise.
_status_update_report() {
    local version="$1" image
    if [[ -f "$UPDATE_PENDING_FILE" ]]; then
        _warn_update_pending
        return 0
    fi
    image="$(_webapp_image_version)"
    if [[ -n "$image" && "$image" != "$version" ]]; then
        warn "The webapp image was built for v${image}, but this checkout is v${version}: the code changed without a rebuild."
        warn "  Run ./redamon.sh update to rebuild it."
    fi
    image="$(_stale_baked_services)"
    if [[ -n "$image" ]]; then
        warn "These images were built from other code than this checkout: ${image}. Scans may fail or refuse to start."
        warn "  Run ./redamon.sh update to rebuild them."
    fi
    return 0
}

# Names and status only: a sandbox's environment holds its tokens.
_status_kali_sandboxes() {
    local sandboxes
    sandboxes=$(docker ps -a "${_SANDBOX_LABEL_FILTERS[@]}" --filter "$(_sandbox_owner_filter)" \
                --format '    {{.Names}}  ({{.Status}})' 2>/dev/null || true)
    if [[ -n "$sandboxes" ]]; then
        echo ""
        echo -e "  ${CYAN}Kali sandboxes (one per person, orchestrator-spawned):${NC}"
        echo "$sandboxes"
    fi
}

# ---------------------------------------------------------------------------
# Knowledge Base commands
# ---------------------------------------------------------------------------

cmd_kb_build() {
    local profile="${1:-lite}"
    case "$profile" in
        cpu-lite|lite|standard|full) ;;
        *)
            error "Unknown KB profile: $profile"
            echo "Usage: ./redamon.sh kb build [lite|standard|full]"
            exit 1
            ;;
    esac

    print_banner
    info "Building Knowledge Base (profile=${profile})"
    echo ""

    _kb_export_env
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)
    _kb_wait_neo4j || exit 1

    info "Running ingestion pipeline..."
    if ! _kb_make "kb-build-${profile}" MODE=docker; then
        error "KB build failed"
        exit 1
    fi

    echo ""
    success "Knowledge Base built successfully"
    _kb_make kb-stats MODE=docker
}

cmd_kb_update() {
    local source="${1:-}"

    print_banner
    _kb_export_env
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)
    _kb_wait_neo4j || exit 1

    if [[ -n "$source" ]]; then
        case "$source" in
            nvd|exploitdb|nuclei|gtfobins|lolbas|owasp|tools) ;;
            *)
                error "Unknown KB source: $source"
                echo "Valid sources: nvd, exploitdb, nuclei, gtfobins, lolbas, owasp, tools"
                exit 1
                ;;
        esac
        info "Updating KB source: ${source}"
        if ! _kb_make "kb-update-${source}" MODE=docker; then
            error "KB update failed for ${source}"
            exit 1
        fi
    else
        info "Updating all KB sources (incremental)"
        local failed=()
        for src in nvd exploitdb nuclei gtfobins lolbas owasp tools; do
            echo ""
            info "→ ${src}"
            _kb_make "kb-update-${src}" MODE=docker || failed+=("$src")
        done
        if [[ ${#failed[@]} -gt 0 ]]; then
            echo ""
            warn "Some sources failed to update: ${failed[*]}"
        fi
    fi

    echo ""
    success "Knowledge Base update complete"
    _kb_make kb-stats MODE=docker
}

cmd_kb_rebuild() {
    local profile="${1:-standard}"
    case "$profile" in
        cpu-lite|lite|standard|full) ;;
        *)
            error "Invalid profile '$profile'. Use cpu-lite, lite, standard, or full."
            echo "Usage: ./redamon.sh kb rebuild [cpu-lite|lite|standard|full]"
            exit 1
            ;;
    esac

    print_banner
    warn "This will WIPE and rebuild the entire Knowledge Base."
    info "Profile: $profile"
    echo ""

    _kb_export_env
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)
    _kb_wait_neo4j || exit 1

    info "Rebuilding Knowledge Base from scratch..."
    if ! _kb_make "kb-rebuild-${profile}" MODE=docker; then
        error "KB rebuild failed"
        exit 1
    fi

    echo ""
    success "Knowledge Base rebuilt"
    _kb_make kb-stats MODE=docker
}

cmd_kb_stats() {
    _kb_export_env
    _gpu_compose_overlay # honor the frozen GPU decision at runtime (inert on CPU)
    _kb_wait_neo4j || exit 1
    _kb_make kb-stats MODE=docker
}

cmd_kb_help() {
    echo -e "${BOLD}Usage:${NC} ./redamon.sh kb <command> [args]"
    echo ""
    echo -e "${BOLD}Commands:${NC}"
    echo -e "  ${GREEN}build [profile]${NC}    Build KB — profile: lite (default) | standard | full"
    echo -e "  ${GREEN}update [source]${NC}    Update KB — all sources, or one: nvd|exploitdb|nuclei|gtfobins|lolbas|owasp|tools"
    echo -e "  ${GREEN}rebuild${NC}            Wipe and rebuild (standard profile)"
    echo -e "  ${GREEN}stats${NC}              Show FAISS + Neo4j chunk counts"
    echo -e "  ${GREEN}help${NC}               Show this help"
    echo ""
    echo -e "${BOLD}Profiles:${NC}"
    echo "  lite      tool_docs + metasploit + gtfobins + lolbas + owasp + exploitdb + NVD (90 days)"
    echo "  standard  same sources as lite + NVD (2 years)"
    echo "  full      standard + Nuclei templates (downloaded from GitHub)"
    echo ""
    echo -e "${BOLD}Examples:${NC}"
    echo "  ./redamon.sh kb build             # Build lite KB (default)"
    echo "  ./redamon.sh kb build standard    # Build with 2 years of NVD"
    echo "  ./redamon.sh kb rebuild           # Wipe + rebuild standard (default)"
    echo "  ./redamon.sh kb rebuild lite      # Wipe + rebuild lite profile"
    echo "  ./redamon.sh kb rebuild full      # Wipe + rebuild full profile (incl. nuclei)"
    echo "  ./redamon.sh kb update nvd        # Incremental NVD refresh"
    echo "  ./redamon.sh kb update            # Update all sources"
    echo "  ./redamon.sh kb stats             # See what's in the KB"
    echo ""
}

cmd_help() {
    print_banner
    echo -e "${BOLD}Usage:${NC} ./redamon.sh <command> [options]"
    echo ""
    echo -e "${BOLD}Commands:${NC}"
    echo -e "  ${GREEN}install${NC}              Build and start RedAmon (no GVM, no Knowledge Base)"
    echo -e "  ${GREEN}install --gvm${NC}        Build and start RedAmon (with GVM/OpenVAS)"
    echo -e "  ${GREEN}install --kbase${NC}      Build with Knowledge Base (~4.4 GB heavier, local KB enabled)"
    echo -e "  ${GREEN}install --gpu${NC}        Build the KB on CUDA PyTorch (~2.5 GB heavier; needs nvidia-container-toolkit)"
    echo -e "  ${GREEN}install --cpu${NC}        Force CPU-only PyTorch (default; auto-detected when neither flag is given)"
    echo -e "  ${GREEN}update${NC}           Pull latest version and smart-rebuild changed services; before the restart"
    echo -e "                   it previews what changes for existing accounts and, in a terminal, asks to continue"
    echo -e "  ${GREEN}update --preview${NC} Same pull and build, then print the preview and stop: nothing restarts,"
    echo -e "                   but the checkout IS pulled (a later 'update' applies it)"
    echo -e "  ${GREEN}update --without-core-plugin <id>${NC}  Remove a Core plugin that the new version leaves behind,"
    echo -e "                   keeping its data, then update"
    echo -e "  ${GREEN}up${NC}               Start services"
    echo -e "  ${GREEN}up dev${NC}           Start in dev mode (hot-reload, auto-detects GVM mode)"
    echo -e "  ${GREEN}down${NC}             Stop services (preserves data)"
    echo -e "  ${GREEN}clean${NC}            Remove containers and images (keeps data)"
    echo -e "  ${GREEN}prune${NC}            Free disk: unused build cache and old image versions; keeps data, running"
    echo -e "                   services and the images RedAmon runs (--yes: no prompt)"
    echo -e "  ${GREEN}purge${NC}            Remove everything including all data"
    echo -e "  ${GREEN}status${NC}           Show running services, version, GVM, and KB state"
    echo -e "  ${GREEN}migrate-layout${NC}   Move data left at pre-6.9 paths (runs automatically on update/up)"
    echo -e "  ${GREEN}create-admin${NC}     Create the admin login (or reset it); use if no prompt appeared at install"
    echo -e "  ${GREEN}reset-password${NC}   Reset an existing user's password"
    echo -e "  ${GREEN}set-root <email>${NC} Make that account the instance's Root (break-glass; signs it and the"
    echo -e "                   previous Root out), or confirm the Root chosen at upgrade"
    echo -e "  ${GREEN}kb <command>${NC}     Knowledge Base management (build/update/rebuild/stats)"
    echo -e "  ${GREEN}supply-chain-sync [ecos]${NC}  Populate the offline OSV DB (default: npm; e.g. 'npm PyPI Go')"
    echo -e "  ${GREEN}sca-intel-sync [--force|--seed-only]${NC}  Populate the supply-chain incident intel (supplychainattack.org; --seed-only installs the bundled offline copy, no network)"
    echo -e "  ${GREEN}core-plugin <command>${NC}  Core plugins: status, verify, apply, remove, reset-clock, dev-install, dev-link"
    echo -e "  ${GREEN}test [tier]${NC}      Run the test suite: unit (default) | integration | live | all | coverage | private"
    echo -e "  ${GREEN}versions${NC}         List every pinned image, tool and lock this checkout installs (--group, --json, --kali-drift)"
    echo -e "  ${GREEN}verify${NC}           Check that the code, the built images and the running containers match the pins"
    echo -e "                   (--static: no Docker; --tag pinned: inspect redamon-*:pinned)"
    echo -e "  ${GREEN}help${NC}             Show this help message"
    echo ""
    echo -e "${BOLD}Examples:${NC}"
    echo "  ./redamon.sh install               # First-time setup (lightweight: no GVM, no KB)"
    echo "  ./redamon.sh install --kbase       # First-time setup with local Knowledge Base"
    echo "  ./redamon.sh install --gvm         # First-time setup with GVM/OpenVAS"
    echo "  ./redamon.sh install --gvm --kbase # First-time setup with everything"
    echo "  ./redamon.sh install --kbase --gpu  # Knowledge Base on the GPU (CUDA PyTorch)"
    echo "  ./redamon.sh update           # Update to latest version"
    echo "  ./redamon.sh update --preview # See what an update changes for accounts; pulls and builds, restarts nothing"
    echo "  ./redamon.sh up               # Start after reboot"
    echo "  ./redamon.sh up dev           # Dev mode with hot-reload (auto-detects GVM)"
    echo "  ./redamon.sh prune            # Free disk space RedAmon does not need"
    echo "  ./redamon.sh create-admin     # Create the admin login (or reset it)"
    echo "  ./redamon.sh reset-password   # Reset a user's password"
    echo "  ./redamon.sh set-root a@b.c   # Make a@b.c the instance's Root"
    echo "  ./redamon.sh kb build lite    # Build Knowledge Base"
    echo "  ./redamon.sh kb update        # Refresh all KB sources"
    echo "  ./redamon.sh kb stats         # Show KB chunk counts"
    echo "  ./redamon.sh versions         # What this checkout pins (images, tools, locks)"
    echo "  ./redamon.sh verify           # Built and running images match the pins?"
    echo ""
}

# ---------------------------------------------------------------------------
# Pinned versions (versions/pins.json; docs/readmes/README.VERSIONS.md)
# ---------------------------------------------------------------------------
# install and update build and pull only what this checkout pins; these two
# commands only read. `versions` needs python3 alone, `verify` also asks Docker
# what is built, pulled and running.
_versions_need_python() {
    command -v python3 >/dev/null 2>&1 && return 0
    error "python3 is needed for this command (its standard library only)"
    return 1
}

cmd_versions() {
    _versions_need_python || return 1
    python3 "$SCRIPT_DIR/versions/report.py" "$@"
}

cmd_verify() {
    _versions_need_python || return 1
    python3 "$SCRIPT_DIR/versions/verify.py" "$@"
}

# ---------------------------------------------------------------------------
# Test runner (Part F of the testing foundation)
# ---------------------------------------------------------------------------
# One systematic entry point across every Python section. Each section runs in
# its own image with the WHOLE repo mounted at /repo (so cross-layer/sibling
# imports and git HEAD resolve), test deps runtime-installed if not already
# baked, and each test FILE isolated in its own pytest subprocess via
# tooling/scripts/pytest_isolated.py (determinism — see docs/readmes/README.TESTING.md).
# A section whose image is absent fails the unit/all/coverage gate unless
# REDAMON_TEST_ALLOW_MISSING names it (_test_missing_input below).
#
#   ./redamon.sh test              # unit gate across all sections (canonical)
#   ./redamon.sh test unit|integration|live|all|coverage [--require-private]
#   ./redamon.sh test private [<file or folder in redamon-private-plugins/>]
#
# The root `tests/` dir is a grab-bag: most files exercise the agent image, but a
# set of them import recon enrichment modules (recon/main_recon_modules/*) and so
# must run in the recon image, not the agent image. We route them explicitly.
_ROOT_RECON_TESTS="test_censys_enrich.py,test_criminalip_enrich.py,test_fofa_enrich.py,test_netlas_enrich.py,test_otx_enrich.py,test_uncover_enrich.py,test_virustotal_enrich.py,test_zoomeye_enrich.py,test_gau_parallel.py,test_gau_urlscan_api_key.py,test_recon_mixin_split.py,test_custom_templates_integration.py,test_masscan_integration.py,test_registry_tool_wiring.py"

# Section spec: name|image|workdir|PYTHONPATH|testpaths|covpkg|exclude
_TEST_SECTIONS=(
    "agent|redamon-agent|/repo/agentic|/repo/agentic:/repo:/repo/mcp/servers:/repo/recon_orchestrator:/repo/services|tests|.|"
    "root-agent|redamon-agent|/repo|/repo:/repo/agentic:/repo/mcp/servers:/repo/services:/repo/scanners|tests scanners/supply_chain_common scanners/supply_chain_analyzer scanners/supply_chain_scan graph_db services/knowledge_base mcp|supply_chain_common|${_ROOT_RECON_TESTS}"
    "root-recon|redamon-recon|/repo|/repo:/repo/recon:/repo/recon/main_recon_modules:/repo/scanners|tests|.|"
    "recon|redamon-recon|/repo/recon|/repo/recon:/repo|tests|.|"
    "recon_orchestrator|redamon-recon-orchestrator|/repo/recon_orchestrator|/repo/recon_orchestrator:/repo|.|.|"
    "ai_attack_surface|redamon-ai-attack-surface|/repo/scanners/ai_attack_surface_scan|/repo/scanners/ai_attack_surface_scan:/repo|tests adapters|.|"
    "capture_proxy|redamon-capture-proxy|/repo/scanners/capture_proxy|/repo/scanners/capture_proxy:/repo|tests|.|"
    "docker_broker|redamon-docker-broker|/repo/services/docker_broker|/repo/services/docker_broker:/repo|.|.|"
    "plugin_runner|redamon-plugin-runner|/repo/services/plugin_runner|/repo/services/plugin_runner:/repo/services/plugin_runner/sdk|tests|.|"
    "core_updater|redamon-core-updater|/repo/services/core_updater|/repo/services/core_updater:/repo|tests|.|"
)

# For the root-recon section we run ONLY the recon-oriented files, not the whole
# tests/ tree. The runner passes them as explicit files when name == root-recon.
_ROOT_RECON_PATHS=""
for _f in ${_ROOT_RECON_TESTS//,/ }; do _ROOT_RECON_PATHS="$_ROOT_RECON_PATHS tests/$_f"; done

# A section, a shell suite or the webapp suite that cannot run is a gate
# FAILURE, not a skip. A green run that never executed the tests is worse than a
# red one: it reports that a control holds when nothing checked it.
#
# `REDAMON_TEST_ALLOW_MISSING` is the deliberate, named opt-out for a working
# copy that genuinely lacks an input (comma-separated section names, shell suite
# names, or `all`).
# It prints a line containing the word SKIPPED so the hole is visible in any log
# rather than being inferable only from a count.
_test_section_may_skip() {
    local name="$1"
    local allow="${REDAMON_TEST_ALLOW_MISSING:-}"
    [[ -z "$allow" ]] && return 1
    [[ "$allow" == "all" ]] && return 0
    local entry
    local -a _allow_list
    IFS=',' read -ra _allow_list <<< "$allow"
    for entry in "${_allow_list[@]}"; do
        [[ "${entry// /}" == "$name" ]] && return 0
    done
    return 1
}

_test_missing_input() {
    local name="$1" what="$2" fix="$3" tier="$4"
    if [[ "$tier" != "unit" && "$tier" != "all" && "$tier" != "coverage" ]]; then
        warn "SKIP section '$name' ($what)"
        return 0
    fi
    if _test_section_may_skip "$name"; then
        error "SKIPPED section '$name' ($what) — allowed by REDAMON_TEST_ALLOW_MISSING"
        return 0
    fi
    error "section '$name' CANNOT RUN: $what"
    error "  This fails the gate rather than skipping: a suite that never ran proves nothing."
    error "  Fix: $fix"
    error "  Or, deliberately: REDAMON_TEST_ALLOW_MISSING=$name ./redamon.sh test $tier"
    return 1
}

# More `docker run` arguments, which only the private section sets.
_TEST_MORE_ARGS=()

_test_run_section() {
    local name="$1" image="$2" workdir="$3" pypath="$4" testpaths="$5" covpkg="$6" exclude="$7"
    local tier="$8"
    # REDAMON_TEST_IMAGE_TAG runs the gate against another build of every section
    # (e.g. images built as :pinned beside the running :latest stack).
    [[ "$image" == *:* ]] || image="$image:${REDAMON_TEST_IMAGE_TAG:-latest}"
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        _test_missing_input "$name" "$image is not built" \
            "./redamon.sh install  (or: docker compose build ${image#redamon-})" "$tier"
        return $?
    fi
    # root-recon runs ONLY the recon-oriented files from tests/, in the recon image.
    if [[ "$name" == "root-recon" ]]; then
        testpaths="$_ROOT_RECON_PATHS"
    fi
    info "=== section: $name  (image: $image, tier: $tier) ==="
    local cov_args=""
    if [[ "$tier" == "coverage" ]]; then
        # Sourced here, not at the top: every other command, and the bash 3.2 suite's
        # copy of redamon.sh alone, must run without tooling/ beside it.
        source "$SCRIPT_DIR/tooling/coverage-floors.sh"
        cov_args="--cov $covpkg --cov-floor ${REDAMON_COV_FLOOR:-$(redamon_coverage_floor "$name")}"
        tier="all"
    fi
    [[ -n "$exclude" ]] && cov_args="$cov_args --exclude $exclude"
    # Ensure pytest is available (baked in the daily images; runtime-installed
    # for the slim ones), silence git's dubious-ownership guard on the mount.
    # RedAmon's own tests see no Core plugin: not one the image holds, and no file of one that is
    # installed, linked or checked out here. Only a folder that is there is covered: Docker would
    # create the others on the host.
    local -a alone=(-e REDAMON_CORE_PLUGINS_DIR=/nonexistent)
    local folder
    if [[ ${#_TEST_MORE_ARGS[@]} -eq 0 ]]; then
        for folder in "$SCRIPT_DIR"/redamon-private-plugins/ "$SCRIPT_DIR"/core-plugins/*/ "$SCRIPT_DIR"/webapp/src/core-plugins/*/; do
            [[ ! -d "$folder" ]] || alone+=(--tmpfs "/repo/${folder#"$SCRIPT_DIR/"}:ro")
        done
    fi
    local prep='python -c "import pytest" 2>/dev/null || pip install -q -r /repo/requirements-test.txt >/dev/null 2>&1; git config --global --add safe.directory "*" 2>/dev/null || true;'
    docker run --rm \
        -v "$SCRIPT_DIR:/repo" \
        -w "$workdir" \
        -e PYTHONPATH="$pypath" \
        -e COVERAGE_FILE=/tmp/redamon.coverage \
        -e HOME=/tmp \
        -e REDAMON_TEST_PARALLEL="${REDAMON_TEST_PARALLEL:-8}" \
        `# the wiki-dependent tests read it to decide whether an empty wiki may skip` \
        -e REDAMON_TEST_ALLOW_MISSING="${REDAMON_TEST_ALLOW_MISSING:-}" \
        `# recon_orchestrator/api.py resolves host paths at import; satisfy the` \
        `# *_PATH lookups so its tests import outside docker-compose (harmless elsewhere).` \
        -e RECON_PATH=/repo/recon \
        -e GVM_SCAN_PATH=/repo/scanners/gvm_scan \
        -e GITHUB_HUNT_PATH=/repo/scanners/github_secret_hunt \
        -e TRUFFLEHOG_PATH=/repo/scanners/trufflehog_scan \
        -e SUPPLY_CHAIN_PATH=/repo/scanners/supply_chain_scan \
        -e GRAPH_DB_PATH=/repo/graph_db \
        -e AI_ATTACK_SURFACE_PATH=/repo/scanners/ai_attack_surface_scan \
        -e CUSTOM_TEMPLATES_PATH=/repo/custom_templates \
        -e CODEFIX_WORK_PATH=/repo/scanners/codefix_sandbox \
        "${alone[@]}" ${_TEST_MORE_ARGS[@]+"${_TEST_MORE_ARGS[@]}"} \
        --entrypoint sh \
        "$image" -c "$prep exec python /repo/tooling/scripts/pytest_isolated.py $tier $testpaths $cov_args"
}

cmd_test() {
    local tier="" private_only="" require_private=0 arg
    [[ "${REDAMON_TEST_REQUIRE_PRIVATE:-}" != 1 ]] || require_private=1
    for arg in "$@"; do
        if [[ "$arg" == --require-private ]]; then
            require_private=1
        elif [[ "$arg" == -* ]]; then
            error "Unknown option: $arg (use --require-private)"; return 2
        elif [[ -z "$tier" ]]; then
            tier="$arg"
        elif [[ "$tier" == private && -z "$private_only" ]]; then
            private_only="$arg"
        else
            error "Usage: ./redamon.sh test [unit|integration|live|all|coverage] [--require-private] | test private [<path>]"; return 2
        fi
    done
    tier="${tier:-unit}"
    case "$tier" in
        unit|integration|live|all|coverage) ;;
        private)
            # Asked for by name, so a checkout that is not there is no reason to pass.
            [[ -d "$SCRIPT_DIR/redamon-private-plugins" ]] || require_private=1
            _test_run_private unit "$require_private" "$private_only"; return $? ;;
        *) error "Unknown test tier: $tier (use unit|integration|live|all|coverage|private)"; return 2 ;;
    esac
    if [[ "$tier" =~ ^(integration|live)$ && $require_private -eq 1 ]]; then
        error "The $tier tier has no private plugins' section, so it cannot require one: use unit, all or coverage"; return 2
    fi
    local failed=0 spec
    # redamon.wiki is a submodule: an empty checkout fails every wiki-dependent
    # test (Python and vitest) unless REDAMON_TEST_ALLOW_MISSING names `wiki`.
    if [[ ! -f "$SCRIPT_DIR/redamon.wiki/Home.md" ]]; then
        if _test_section_may_skip wiki; then
            error "SKIPPED the wiki checks (redamon.wiki is empty) — allowed by REDAMON_TEST_ALLOW_MISSING"
        else
            error "redamon.wiki is empty, so the wiki-dependent tests will fail."
            error "  Fix: git submodule update --init redamon.wiki   (or REDAMON_TEST_ALLOW_MISSING=wiki)"
        fi
    fi
    for spec in "${_TEST_SECTIONS[@]}"; do
        IFS='|' read -r name image workdir pypath testpaths covpkg exclude <<< "$spec"
        if ! _test_run_section "$name" "$image" "$workdir" "$pypath" "$testpaths" "$covpkg" "$exclude" "$tier"; then
            failed=1
            error "section '$name' had failures"
        fi
    done
    echo
    if [[ $failed -eq 0 ]]; then
        success "ALL TEST SECTIONS GREEN (tier: $tier)"
    else
        error "TEST FAILURES ABOVE (tier: $tier)"
    fi
    # Shell (bash) — the redamon.sh/deploy logic the Python sections cannot reach.
    # Same tiers as webapp: these suites are hermetic, so they belong in the gate.
    if [[ "$tier" == "all" || "$tier" == "coverage" || "$tier" == "unit" ]]; then
        _test_run_shell "$tier" || failed=1
    fi
    # Webapp (vitest) — only for the broader tiers; needs node_modules.
    if [[ "$tier" == "all" || "$tier" == "coverage" || "$tier" == "unit" ]]; then
        _test_run_webapp "$tier" || failed=1
        _test_run_private "$tier" "$require_private" || failed=1
    fi
    return $failed
}

# Bash suites for the parts of the system written in shell: the memory allocator,
# the preflight gates, secret/admin handling and the deploy driver. They exercise
# redamon.sh itself (sourcing it — the BASH_SOURCE guard at the bottom stops the
# dispatch from firing), so they need no image and run on the host.
#
# A suite that cannot run on this host, because a tool every gate host has
# (python3 with PyYAML, git, docker compose) or a tracked file it reads is
# missing, exits _TEST_SHELL_CANNOT_RUN after a line saying what is missing. That
# is a missing input like an unbuilt image: it fails the gate unless
# REDAMON_TEST_ALLOW_MISSING names `shell` or the suite (with or without .sh).
# Exit 0 means the suite checked what it claims. Only a check that needs a
# running stack (e.g. scan_timeline_db_test.sh without postgres) or a platform
# feature (unshare, GNU grep -P) may print SKIP and exit 0: the shell form of the
# live tier, which the gate does not promise.
# Files named *_smoke.sh / *_live.sh are deliberately NOT matched by the glob.
# 77 is the automake/meson "skipped" code, so no suite returns it by accident.
_TEST_SHELL_CANNOT_RUN=77
_test_run_shell() {
    local tier="${1:-unit}"
    local files=("$SCRIPT_DIR"/tests/*_test.sh)
    if [[ ! -e "${files[0]}" ]]; then
        _test_missing_input "shell" "no tests/*_test.sh were found" \
            "check out the tests/ directory" "$tier"
        return $?
    fi
    info "=== section: shell (bash) ==="
    local f name rc reason allow_as log shell_failed=0 passed=0 skipped=0
    # A file, not a pipe: a suite that leaves a background child holding its
    # stdout would hang a command substitution until that child exits.
    log="$(mktemp)"
    for f in "${files[@]}"; do
        name="$(basename "$f")"
        if bash "$f" >"$log" 2>&1; then
            rc=0
        else
            rc=$?
        fi
        if [[ $rc -eq 0 ]]; then
            passed=$(( passed + 1 ))
            echo -e "  ${GREEN}ok${NC}    $name"
        elif [[ $rc -eq $_TEST_SHELL_CANNOT_RUN ]]; then
            reason="$(grep -v '^[[:space:]]*$' "$log" | tail -n 1 \
                | sed -E 's/^[[:space:]]*(CANNOT RUN|SKIP:?)[[:space:]]*//')" || reason=""
            allow_as="$name"
            if _test_section_may_skip shell; then
                allow_as=shell
            elif _test_section_may_skip "${name%.sh}"; then
                allow_as="${name%.sh}"
            fi
            if _test_missing_input "$allow_as" "shell suite $name exited 77: ${reason:-it printed no reason}" \
                "provide what it names, then: bash tests/$name" "$tier"; then
                skipped=$(( skipped + 1 ))
            else
                shell_failed=1
            fi
        else
            shell_failed=1
            echo -e "  ${RED}FAIL${NC}  $name (exit $rc) — re-run: bash tests/$name"
        fi
    done
    rm -f "$log"
    if [[ $shell_failed -eq 0 && $skipped -gt 0 ]]; then
        success "shell suites: ${passed} file(s) green, ${skipped} SKIPPED"
    elif [[ $shell_failed -eq 0 ]]; then
        success "shell suites: ${passed} file(s) green"
    else
        error "shell suites: failures above"
    fi
    return $shell_failed
}

_test_run_webapp() {
    local tier="$1"
    if [[ ! -x "$SCRIPT_DIR/webapp/node_modules/.bin/vitest" ]]; then
        _test_missing_input "webapp" "webapp/node_modules is absent, so vitest cannot run" \
            "cd webapp && npm ci" "$tier"
        return $?
    fi
    info "=== section: webapp (vitest) ==="
    if [[ "$tier" == "coverage" ]]; then
        ( cd "$SCRIPT_DIR/webapp" && npm run test:coverage )
    else
        ( cd "$SCRIPT_DIR/webapp" && npm run test )
    fi
}

# The plugins of redamon-private-plugins/, a repository of its own that most checkouts do not
# have: each plugin's tests, in the images of the sections above and with a Core plugin where the
# installer puts it; the rules every Core plugin keeps (tooling/core_plugins/); that repository's own
# tools; and the check that nothing of it is in this one. The last line always begins with
# `private plugins:`, and only its PASSED says that they were tested, and what. A checkout that is not there
# passes, unless --require-private or REDAMON_TEST_REQUIRE_PRIVATE=1 asks for it.
_PRIVATE_IN_IMAGE=/opt/redamon/core-plugins

# One of the plugins' folders in a section's image: <section> <workdir, or "" for the section's>
# <tier> <file or folder of tests> [<more docker run arguments>...]
_test_private_python() {
    local section="$1" own_workdir="$2" tier="$3" paths="$4" spec name image workdir pypath rest rc=0
    shift 4
    for spec in "${_TEST_SECTIONS[@]}"; do
        IFS='|' read -r name image workdir pypath rest <<< "$spec"
        [[ "$name" == "$section" ]] || continue
        _TEST_MORE_ARGS=(-e PYTEST_PLUGINS=private_tiers -e "PYTEST_ADDOPTS=-c $workdir/pytest.ini" "$@")
        # Nothing excuses an image that is missing here: PASSED would then say too much.
        REDAMON_TEST_ALLOW_MISSING="" _test_run_section "private-$section" "$image" "${own_workdir:-$workdir}" \
            "$pypath:/repo/tooling/core_plugins" "$paths --fail-on-empty" . "" "$tier" </dev/null || rc=1
        _TEST_MORE_ARGS=()
        return $rc
    done
    return 1
}

_test_private_webapp() {   # <plugin folder> <file or folder in its webapp part> <its edition, or "">
    local folder="$1" id copy ours="" rc=0
    id="$(basename "$folder")"
    copy="$SCRIPT_DIR/webapp/src/core-plugins/$id"
    if [[ ! -x "$SCRIPT_DIR/webapp/node_modules/.bin/vitest" ]]; then
        error "webapp/node_modules is absent, so vitest cannot run. Fix: cd webapp && npm ci"
        return 1
    fi
    # One that dev-link keeps for the plugin's developer stays. Any other goes, after a Ctrl-C too:
    # the public tests read webapp/src, and the next run would take it for a developer's.
    [[ -e "$copy" ]] || ours="$copy"
    (
        # Here as well as below: whether the shell around it goes on after this depends on the Bash.
        trap '[[ -z "$ours" ]] || rm -rf "$ours"; exit 130' INT TERM
        _core_plugin_dev_link "$folder" --once >/dev/null && cd "$SCRIPT_DIR/webapp" \
            && REDAMON_EDITION_DIR="$3" npx vitest run --no-file-parallelism --config vitest.private.config.ts \
                "src/core-plugins/$id/$2"
    ) </dev/null || rc=$?
    [[ -z "$ours" ]] || rm -rf "$ours"
    [[ $rc -ne 130 ]] || exit 130
    return $rc
}

_test_private_checks() {   # <a check of tooling/core_plugins/, without .py> [<argument>]
    # The checkout's modules, not the copies the image was built with.
    docker run --rm -v "$SCRIPT_DIR:/repo:ro" -w /repo -e PYTHONPATH=/repo:/repo/agentic -e PYTHONDONTWRITEBYTECODE=1 --entrypoint python \
        "redamon-agent:${REDAMON_TEST_IMAGE_TAG:-latest}" "tooling/core_plugins/$1.py" ${2:+"$2"} </dev/null
}

# RedAmon's generated files with one plugin's entries, as the installer makes them. A name that is in
# both fails here, so an entry of a private plugin that reached a public file is found too.
_test_private_edition() {   # <plugin id> <empty folder to write to>
    docker run --rm --user "$(id -u):$(id -g)" -v "$SCRIPT_DIR:/repo:ro" -v "$2:/out" -w /repo --entrypoint python \
        "redamon-agent:${REDAMON_TEST_IMAGE_TAG:-latest}" tooling/scripts/build_edition.py --edition /out \
        --plugin "redamon-private-plugins/$1" </dev/null
}

_test_run_private() {   # <tier> <1: it must be there> [<file or folder in redamon-private-plugins/>]
    local tier="$1" must="$2" only="${3:-}" root="$SCRIPT_DIR/redamon-private-plugins"
    local folder id key path part section work edition mounts parts ids="" count=0 ran=0 failed="" result=""
    only="${only#redamon-private-plugins/}"; only="${only%/}"
    if [[ ! -d "$root" ]]; then
        [[ "$must" -eq 1 ]] || { success "private plugins: SKIPPED (not present, public edition)"; return 0; }
        error "private plugins: FAILED (not present, and it was asked for)"
        return 1
    fi
    [[ "$tier" != coverage ]] || tier=all   # the floors are those of RedAmon's own code
    info "=== section: private plugins (tier: $tier) ==="
    work="$(mktemp -d)"
    for folder in "$root"/*/; do
        folder="${folder%/}"; id="$(basename "$folder")"
        [[ -f "$folder/core-plugin.json" || -f "$folder/plugin.json" ]] || continue
        [[ -z "$only" || "$only/" == "$id"/* ]] || continue
        count=$((count + 1)); parts=""
        edition="" mounts=()
        if grep -qs '"generatorInputs"' "$folder/core-plugin.json"; then
            edition="$work/$id.edition" mounts=(-v "$work/$id.edition:$_PRIVATE_IN_IMAGE/.edition:ro")
            mkdir "$edition"
            _test_private_edition "$id" "$edition" || { failed="$failed${failed:+, }$id generated files"; continue; }
            [[ -f "$edition/EDITION.json" ]] || { edition="" mounts=(); }
        fi
        if ! python3 "$SCRIPT_DIR/tooling/core_plugins/private_plan.py" "$folder" "$work/$id.json" ${edition:+"$edition"} \
            > "$work/$id.plan"; then
            failed="$failed${failed:+, }$id"
            continue
        fi
        while read -r key path part <&3; do
            case "$key" in
                orchestrator) section=recon_orchestrator ;;
                graph_db) section=root-agent ;;
                *) section="$key" ;;
            esac
            if [[ "$only/" == "$id/$path"/* ]]; then
                # One file or folder of it, in the section whose tests it is among.
                path="${only#"$id"/}"
            elif [[ -n "$only" && "$id/$path/" != "$only"/* ]]; then
                continue
            fi
            ran=$((ran + 1)); parts="$parts${parts:+, }$key"
            if [[ "$key" == webapp ]]; then
                path="${path#"$part"}"
                _test_private_webapp "$folder" "${path#/}" "$edition"
            elif [[ "$key" == plugin_runner ]]; then
                # A Sandboxed plugin, against the platform of this checkout.
                _test_private_python "$section" "" "$tier" "/repo/redamon-private-plugins/$id/$path" \
                    -e REDAMON_PLATFORM_SDK=/repo/services/plugin_runner/sdk
            else
                _test_private_python "$section" "" "$tier" "$_PRIVATE_IN_IMAGE/$id/$path" \
                    -v "$folder:$_PRIVATE_IN_IMAGE/$id:ro" -v "$work/$id.json:$_PRIVATE_IN_IMAGE/installed.json:ro" \
                    -e "REDAMON_CORE_PLUGINS_DIR=$_PRIVATE_IN_IMAGE" ${mounts[@]+"${mounts[@]}"}
            fi || failed="$failed${failed:+, }$id $key"
        done 3< "$work/$id.plan"
        ids="$ids${ids:+; }$id ($parts)"
        [[ -z "$only" && -f "$folder/core-plugin.json" ]] || continue
        for key in contract_check docs_lint; do
            _test_private_checks "$key" "redamon-private-plugins/$id" || failed="$failed${failed:+, }$id $key"
        done
        ( cd "$SCRIPT_DIR/webapp" && node scripts/core-plugin-contract-check.mjs "$folder" ) </dev/null \
            || failed="$failed${failed:+, }$id webapp contract"
    done
    rm -rf "$work"
    path="${only:-tests/tools}"
    if [[ "$path/" == tests/tools/* && -e "$root/$path" ]]; then
        ran=$((ran + 1)); ids="$ids${ids:+; }tools"
        _test_private_python core_updater /repo/redamon-private-plugins "$tier" "$path" || failed="$failed${failed:+, }tools"
    fi
    if [[ -n "$only" ]]; then
        [[ $ran -gt 0 || -n "$failed" ]] || failed="$only is among no plugin's tests"
        result="$only"
    else
        _test_private_checks leak_check || failed="$failed${failed:+, }leak check"
        result="$ids${ids:+; }leak check"
        if [[ $count -eq 0 && "$must" -eq 1 ]]; then
            failed="$failed${failed:+, }no plugin in redamon-private-plugins/, and one was asked for"
        fi
    fi
    if [[ -n "$failed" ]]; then
        error "private plugins: FAILED ($failed)"
        return 1
    elif [[ $count -eq 0 && -z "$only" ]]; then
        success "private plugins: none found in redamon-private-plugins/ (passed: $result)"
    else
        success "private plugins: PASSED ($result)"
    fi
}

# Containers whose SERVICE has been removed from docker-compose.yml. Compose never
# deletes those: it leaves them behind and prints "Found orphan containers" on every
# single `up`. Removing them by name keeps an upgraded install as clean as a fresh
# one. Only ever list containers that are inert by construction.
#   redamon-gvm-postgres-init: its stale-lock cleanup moved INTO gvm-postgres'
#   own entrypoint, because as a sibling one-shot it deleted the LIVE socket on
#   every repeat `up` and left gvmd crash-looping (issue #174).
_REMOVED_CONTAINERS=(redamon-gvm-postgres-init)

# The shared Kali container of earlier releases (TD-29). Its service is build-only
# now, so compose neither starts nor stops it: `up` would leave it running beside
# the per-user sandboxes, and `down` (no tools profile) would too. Not one of the
# _REMOVED_CONTAINERS: the dispatch prunes those before update's builds and its
# --preview, and this one must outlive both (the sessions still open in it end
# when it goes). The exact name only, never a per-user sandbox.
_retire_shared_kali() {
    _shared_kali_present || return 0
    info "Removing the shared Kali container redamon-kali: each person now gets their own sandbox (sessions still open in it end now)"
    docker rm -f redamon-kali >/dev/null 2>&1 \
        || warn "Could not remove redamon-kali; remove it by hand: docker rm -f redamon-kali"
    return 0
}

# Only this checkout's: a container name is daemon-wide, so another stack's (a test
# stack, a second clone) is never taken for it.
_shared_kali_present() {
    command -v docker >/dev/null 2>&1 || return 1
    [[ "$(docker container inspect -f '{{.Name}} {{index .Config.Labels "com.docker.compose.project"}}' \
        redamon-kali 2>/dev/null)" == "/redamon-kali $(compose_project_name)" ]]
}

# The orchestrator starts the capture proxy on the pentest network and the labs name
# it external, but compose creates a network only for the services it starts, and
# the shared Kali container was the only one of the default model on it (the capture
# proxy's profile is never `up`). Created here as compose would, with its subnet and
# its project and network labels, so a later `--profile capture up` adopts it.
_ensure_pentest_net() {
    command -v docker >/dev/null 2>&1 || return 0
    local proj net subnet have want n holder=""
    proj="$(compose_project_name)"; net="${proj}_pentest-net"
    # `|| true`: callers run under `set -e`, and a missing file is "no subnet known".
    subnet="$(awk '/^networks:/ { n = 1 } n && /^  pentest-net:/ { p = 1; next }
                   p && /^  [^ ]/ { exit } p && /subnet:/ { print $NF; exit }' \
               "$SCRIPT_DIR/docker-compose.yml" 2>/dev/null || true)"
    if have="$(docker network inspect -f '{{index .Labels "com.docker.compose.project"}}|{{index .Labels "com.docker.compose.network"}}|{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$net" 2>/dev/null)"; then
        want="${proj}|pentest-net|${subnet}"
        [[ -n "$subnet" ]] || { have="${have%|*}|"; want="${proj}|pentest-net|"; }
        [[ "$have" == "$want" ]] && return 0
        warn "The ${net} network is not the one docker-compose.yml describes (project|network|subnet: ${have}, expected ${want}): compose refuses one with other labels, and the capture proxy and the labs land on a wrong one. Once nothing uses it: docker network rm ${net}, then ./redamon.sh up"
        return 0
    fi
    if docker network create --driver bridge ${subnet:+--subnet "$subnet"} \
        --label "com.docker.compose.project=${proj}" --label com.docker.compose.network=pentest-net \
        --label "com.docker.compose.version=$(docker compose version --short 2>/dev/null)" \
        "$net" >/dev/null 2>&1; then
        info "Created the ${net} network (the capture proxy and the labs use it)"
        return 0
    fi
    # Usually the subnet is taken: name the network that holds it.
    if [[ -n "$subnet" ]]; then
        for n in $(docker network ls --format '{{.Name}}' 2>/dev/null); do
            [[ "$n" == "$net" ]] && continue
            if [[ " $(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$n" 2>/dev/null) " == *" ${subnet} "* ]]; then
                holder="$n"; break
            fi
        done
    fi
    if [[ "$holder" == mcp_pentest-net ]]; then
        warn "Could not create ${net}: its subnet ${subnet} is held by mcp_pentest-net, the network of an older standalone mcp/docker-compose.yml. Stop that container (docker compose -f mcp/docker-compose.yml down) or remove the network (docker network rm mcp_pentest-net), then ./redamon.sh up"
    elif [[ -n "$holder" ]]; then
        warn "Could not create ${net}: its subnet ${subnet} is held by the network ${holder}. Free it (docker network rm ${holder}, once nothing uses it), then ./redamon.sh up"
    else
        warn "Could not create ${net}; the capture proxy and the labs need it. Check the Docker daemon, then ./redamon.sh up"
    fi
    return 0
}

# Knobs of the shared Kali container that nothing reads any more. An operator's
# line stays where it is (a roll-back needs it, and --preview writes nothing) and is
# named once per run; KALI_MEM is the allocator's to name (_mem_note_ignored_pool_pins).
# The *_HOST_PORT and MCP_*_PORT keys moved the host side of that container's
# published ports; the other three reached its environment, and a sandbox's
# environment is fixed (sandbox_contract.py CONTAINER_ENV_FIXED).
_RETIRED_KALI_KEYS=(KALI_SANDBOX_MODE KALI_PIDS KALI_CPUS MSF_PROGRESS_HOST_PORT HYDRA_PROGRESS_HOST_PORT NGROK_API_HOST_PORT
    MCP_NETWORK_RECON_PORT MCP_NUCLEI_PORT MCP_METASPLOIT_PORT MCP_NMAP_PORT MCP_PLAYWRIGHT_PORT
    MSF_AUTO_UPDATE NUCLEI_AUTO_UPDATE MSF_PROJECT_LEASE_IDLE_S)
_RETIRED_KALI_NOTED=""
_env_note_retired_kali_keys() {
    local env_file="$SCRIPT_DIR/.env" key why
    [[ -f "$env_file" && -z "$_RETIRED_KALI_NOTED" ]] || return 0
    _RETIRED_KALI_NOTED=1
    for key in "${_RETIRED_KALI_KEYS[@]}"; do
        grep -qE "^[[:space:]]*(export[[:space:]]+)?${key}=[[:space:]]*[^[:space:]]" "$env_file" 2>/dev/null || continue
        case "$key" in
            *_HOST_PORT|MCP_*_PORT) why="it moved a port of the shared Kali container, and no person's sandbox publishes that port" ;;
            MSF_AUTO_UPDATE|NUCLEI_AUTO_UPDATE) why="a sandbox never updates itself: its Metasploit modules are the Kali image's, built from the pinned versions, and the orchestrator updates the shared nuclei templates" ;;
            MSF_PROJECT_LEASE_IDLE_S) why="each person's Kali sandbox has a fixed environment, with the default handover time" ;;
            *) why="each person's Kali sandbox has fixed limits and no mode switch" ;;
        esac
        info "${key} in .env is ignored: ${why}"
    done
    return 0
}

prune_removed_containers() {
    command -v docker >/dev/null 2>&1 || return 0
    local existing c
    existing="$(docker ps -a --format '{{.Names}}' 2>/dev/null)" || return 0
    for c in "${_REMOVED_CONTAINERS[@]}"; do
        if printf '%s\n' "$existing" | grep -qx "$c"; then
            docker rm -f "$c" >/dev/null 2>&1 \
                && info "Removed obsolete container $c (its service no longer exists)"
        fi
    done
    return 0
}

# The Kali image has a fixed tag, redamon-kali-sandbox:latest: the orchestrator
# starts each person's sandbox from it (docker-compose.yml `image:`). A checkout
# whose compose project is not `redamon` built it as <project>-kali-sandbox:latest;
# without this tag `up` rebuilds every tool image (ensure_tool_images) and `update`
# the Kali image. Touches no container, so --preview is safe.
_kali_image_tag_once() {
    command -v docker >/dev/null 2>&1 || return 0
    local want="redamon-kali-sandbox:latest" old
    docker image inspect "$want" >/dev/null 2>&1 && return 0
    old="$(compose_project_name)-kali-sandbox:latest"
    [[ "$old" == "$want" ]] && return 0
    docker image inspect "$old" >/dev/null 2>&1 || return 0
    if docker tag "$old" "$want" >/dev/null 2>&1; then
        info "Tagged the Kali sandbox image $old as $want"
    fi
    return 0
}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# Dispatch only when executed directly. When the script is sourced (e.g. by the
# test suite in tests/redamon_build_test.sh) this guard prevents the cd and the
# command dispatch from running, so the helper functions can be loaded and unit-
# tested in isolation.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
cd "$SCRIPT_DIR"

# #163: clamp the plugin runner's `cpus:` cap to the host's core count for EVERY
# command that can touch Docker. Done here rather than inside each command
# because `install`, `update` and the password/KB helpers all reach
# `docker compose up` by different routes, and a cap above the core count
# aborts the whole `up`. `help` is excluded so it stays offline.
case "${1:-help}" in
    help|--help|-h|versions|verify) ;;
    *)
        # Only .env says which development keys are trusted: one left in a shell must not reach
        # the containers with the next `up`.
        unset REDAMON_CORE_DEV_KEYS
        export_cpu_caps
        _core_compose_overlay ;;
esac
case "${1:-help}" in
    install|update|up|core-plugin) _deploy_env_warning ;;
esac

# Memory allocation, for EVERY command that can create or recreate a container.
# Same reasoning as the CPU clamp above, and it must be here rather than inside
# each command because they reach `docker compose up` by different routes:
#   - `install` ends in `docker compose up -d --force-recreate`, so without this
#     a FRESH install created every container with the compose fallbacks and
#     wrote no .env block at all -- the allocation only appeared after the first
#     later `up`.
#   - `up dev` (cmd_up_dev) never called it either.
#   - `update` called it only when docker-compose.yml itself had changed, so a
#     release that touched only source, or a host that had been RESIZED, kept the
#     previous allocation.
# Running it here also means the .env block is written BEFORE any `docker compose
# up` in those commands reads it.
case "${1:-help}" in
    install|update|up) _core_updater_hold || exit 1; _env_note_retired_kali_keys; _mem_forget_parent_exports; export_resource_caps; prune_removed_containers; _kali_image_tag_once ;;
esac

case "${1:-help}" in
    install) shift; cmd_install "$@" ;;
    update)  shift; cmd_update "$@" ;;
    up)
        if [[ "${2:-}" == "dev" ]]; then
            cmd_up_dev
        else
            cmd_up
        fi
        ;;
    down)    cmd_down ;;
    migrate-layout)
        # Re-run the pre-6.9 layout migration on its own. Normally it runs
        # automatically from update/up/status; run it explicitly (optionally
        # under sudo) when container-written, root-owned files were left behind.
        _REORG_MOVED=0
        _migrate_reorg_layout
        [[ "${_REORG_MOVED:-0}" -eq 0 ]] && success "Layout is already up to date; nothing to migrate."
        ;;
    clean)   cmd_clean ;;
    prune)   shift; cmd_prune "$@" ;;
    purge)   cmd_purge ;;
    status)  cmd_status ;;
    kb)
        shift
        case "${1:-help}" in
            build)   shift; cmd_kb_build   "${1:-lite}" ;;
            update)  shift; cmd_kb_update  "${1:-}" ;;
            rebuild) shift; cmd_kb_rebuild "${1:-standard}" ;;
            stats)   cmd_kb_stats ;;
            help|--help|-h|"") cmd_kb_help ;;
            *)
                error "Unknown kb command: $1"
                cmd_kb_help
                exit 1
                ;;
        esac
        ;;
    reset-password) cmd_reset_password ;;
    create-admin)   cmd_create_admin ;;
    set-root)       shift; cmd_set_root "$@" ;;
    core-plugin)    shift; cmd_core_plugin "$@" ;;
    supply-chain-sync) shift; cmd_supply_chain_sync "$@" ;;
    sca-intel-sync) shift; cmd_sca_intel_sync "$@" ;;
    test)           shift; cmd_test "$@" ;;
    versions)       shift; cmd_versions "$@" ;;
    verify)         shift; cmd_verify "$@" ;;
    help|--help|-h) cmd_help ;;
    *)
        error "Unknown command: $1"
        cmd_help
        exit 1
        ;;
esac
fi
