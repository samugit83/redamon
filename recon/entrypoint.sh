#!/bin/bash
# RedAmon Reconnaissance Module - Docker Entrypoint
# ==================================================
# Handles initialization and executes the recon pipeline

set -e

# Bash is PID 1 until the exec at the end, and PID 1 gets no default action for
# a signal it has no trap for: without this a stop during the image pulls would
# wait out the orchestrator's whole grace. Bash runs a trap only between
# commands, so every long command below is started as `cmd & wait $!`.
trap 'echo "[!] Stop requested before the pipeline started"; exit 143' TERM

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

printf '%s\n' "
                       ▄▄▄▄▄▄▄▄
                 ▄▄███████████████▄▄▄
             ▄▄█████▀▀▀        ▀▀▀█████▄▄
          ▄█████▀▀   ▄▄▄▄████▄▄▄   ▄██████▄▄
 ▄▄▄▄▄▄██████▀    ▄██████████████████▀ ▀███▀
 ████████▀▀    ▄████▀▀   ████████▀▀██▄   ▀
 ▀▀▀▀       ▄▄█████       ▀████▀    ███▄
  ▄▄▄▄▄▄▄▄████▀▀██████▄▄▄▄▄▄▄▄▄▄█████▀▀
  ████████▀▀        ▀▀▀▀▀▀███████▀
  ▀▀▀▀▀   ▄█████▄        ▄██▀▀████
          ███▀████    ▄▄██▀   ███▀
          ██▄  ▀▀  ▄▄███▀     ███
          ▀███▄▄▄████▀        ████
            ▀▀▀▀▀▀▀

  R E D A M O N — Recon Pipeline
"

# =============================================================================
# Name this run to the Docker broker
# =============================================================================
# The broker labels every tool container with the run named here, so a stop or
# a pause reaches this run's tools and no other run's. The Docker CLI sends
# HttpHeaders on every call. The directory is container-local on purpose:
# /tmp/redamon and /app/recon are host binds shared by concurrent scans.
if [ -n "${PARTIAL_RECON_RUN_ID:-}" ]; then
    REDAMON_RUN_KIND=partial_recon
    REDAMON_RUN_ID="$PARTIAL_RECON_RUN_ID"
else
    REDAMON_RUN_KIND=full_recon
    REDAMON_RUN_ID="${RECON_RUN_ID:-}"
fi
if [[ "${PROJECT_ID:-}" =~ ^[A-Za-z0-9_-]{1,128}$ && "$REDAMON_RUN_ID" =~ ^[A-Za-z0-9_-]{1,128}$ ]]; then
    export DOCKER_CONFIG=/run/redamon-docker
    mkdir -p "$DOCKER_CONFIG"
    printf '{"HttpHeaders": {"X-Redamon-Run": "%s:%s:%s"}}\n' \
        "$REDAMON_RUN_KIND" "$PROJECT_ID" "$REDAMON_RUN_ID" > "$DOCKER_CONFIG/config.json"
    echo -e "${GREEN}[+] Tool containers will be labelled with run ${REDAMON_RUN_ID}${NC}"
fi

# =============================================================================
# Check Docker Socket Access
# =============================================================================
echo -e "${YELLOW}[*] Checking Docker socket access...${NC}"

# If DOCKER_HOST is set to a unix socket, check that path instead
SOCKET_PATH=${DOCKER_HOST#unix://}
SOCKET_PATH=${SOCKET_PATH:-/var/run/docker.sock}

# The socket may be the filtering broker socket shared via a named volume
# (post-5.1.0 hardening), which can briefly race the volume mount at the first
# instant of boot. Retry the functional check before declaring failure, and
# always report the path actually in use ($SOCKET_PATH), not a hardcoded one.
DOCKER_READY=false
for _attempt in {1..8}; do
    if [ -S "$SOCKET_PATH" ] && docker info > /dev/null 2>&1; then
        DOCKER_READY=true
        break
    fi
    sleep 1
done

if [ "$DOCKER_READY" = true ]; then
    echo -e "${GREEN}[+] Docker socket accessible at ${SOCKET_PATH}${NC}"
elif [ -S "$SOCKET_PATH" ]; then
    echo -e "${RED}[!] Docker socket at ${SOCKET_PATH} exists but is not responding${NC}"
    echo -e "${RED}    Make sure the container can reach the Docker/broker daemon${NC}"
    echo -e "${YELLOW}    Continuing anyway - some tools may not work${NC}"
else
    echo -e "${RED}[!] Docker socket not found at ${SOCKET_PATH}${NC}"
    echo -e "${RED}    Expected the host socket or the broker socket mounted at this path${NC}"
    echo -e "${YELLOW}    Continuing anyway - some tools may not work${NC}"
fi

# =============================================================================
# Create necessary directories
# =============================================================================
echo -e "${YELLOW}[*] Ensuring output directories exist...${NC}"
mkdir -p /app/recon/output
mkdir -p /app/recon/wordlists
echo -e "${GREEN}[+] Directories ready${NC}"

# =============================================================================
# Download DNS resolvers for puredns (refresh every 7 days)
# =============================================================================
RESOLVER_FILE="/app/recon/data/resolvers.txt"
if [ ! -f "$RESOLVER_FILE" ] || [ $(find "$RESOLVER_FILE" -mtime +7 2>/dev/null | wc -l) -gt 0 ]; then
    echo -e "${YELLOW}[*][Puredns] Downloading fresh DNS resolvers...${NC}"
    # Downloaded beside the list and moved over it only once it looks like one:
    # -f refuses an HTTP error page, a cut transfer fails curl, and scans copy
    # this file into the shared list, so it is never seen half-written.
    RESOLVER_TMP="$(dirname "$RESOLVER_FILE")/.resolvers.txt.$$.tmp"
    if { curl -fsSL https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt \
            -o "$RESOLVER_TMP" 2>/dev/null & wait $!; } \
            && grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$RESOLVER_TMP" \
            && mv -f "$RESOLVER_TMP" "$RESOLVER_FILE"; then
        echo -e "${GREEN}[+][Puredns] Resolvers downloaded ($(wc -l < "$RESOLVER_FILE") entries)${NC}"
    else
        rm -f "$RESOLVER_TMP"
        echo -e "${RED}[!][Puredns] Failed to download resolvers${NC}"
    fi
else
    echo -e "${GREEN}[✓][Puredns] DNS resolvers up to date${NC}"
fi

# =============================================================================
# Pull required Docker images (ProjectDiscovery tools)
# =============================================================================
echo -e "${YELLOW}[*] Checking ProjectDiscovery Docker images...${NC}"

# List of images used by recon modules. Registry images are pinned by digest
# (versions/pins.json); the locally built ones by the build that made them.
IMAGES=(
    "projectdiscovery/naabu@sha256:67c120a669954b768354197fc04328e08027898dc821bc8f276b3e26cd21f6aa"
    "projectdiscovery/httpx@sha256:f8275a7c6aaec187249df9eaf4ad9196f4677adfc6a51a47b4aaa1d4db4f8ffc"
    "projectdiscovery/katana@sha256:5ef26e3fe506130acd818f098e63c4b295b399af501df29a9509d5c872b5e456"
    "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
    "projectdiscovery/subfinder@sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf"
    "projectdiscovery/tlsx@sha256:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b"
    "sxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862"
    "caffix/amass@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08"
    "frost19k/puredns@sha256:942ea6b9cc2d1919bbe5db948ca7e60a5a20c22e21b107b8494b494b55031621"
    "jauderho/hakrawler@sha256:689655aad1fb324f8de25b1ff3204f937d548b926ed8ee379ad0da16626e9655"
    "projectdiscovery/uncover@sha256:f03536e507965813a534d1fa2761b796a123ed41f689150335a6f70bfb67af2f"
    "dolevf/graphql-cop@sha256:fc0a02cd61076a4092703f7e48e9b1f340a8f61c1ee38539201a8bb47c5bc88d"
    "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
    "redamon-wcvs:latest"
    # Locally built, like WCVS. It was absent from this list entirely, so a
    # missing baddns image was discovered mid-scan rather than at startup where
    # every other tool's is.
    "redamon-baddns:latest"
)

for IMAGE in "${IMAGES[@]}"; do
    # `docker images -q` matches no repo@digest reference; inspect resolves both forms.
    if docker image inspect "$IMAGE" >/dev/null 2>&1; then
        echo -e "${GREEN}[+] $IMAGE already pulled${NC}"
    elif [[ "$IMAGE" == redamon-* ]]; then
        # Locally-built image (WCVS, BadDNS) — never pull from a registry.
        # The compose SERVICE name is not the image name, so it is looked up
        # rather than derived: `redamon-baddns` builds from `baddns-scanner`.
        case "$IMAGE" in
            redamon-wcvs:*)   SERVICE="wcvs" ;;
            redamon-baddns:*) SERVICE="baddns-scanner" ;;
            *)                SERVICE="${IMAGE#redamon-}"; SERVICE="${SERVICE%%:*}" ;;
        esac
        echo -e "${YELLOW}[!] $IMAGE not found locally — build with: docker compose --profile tools build ${SERVICE}${NC}"
    else
        echo -e "${YELLOW}[*] Pulling $IMAGE...${NC}"
        if [[ "$IMAGE" == sxcurity/gau@* ]] && [[ "$(uname -m)" =~ ^(arm64|aarch64)$ ]]; then
            { docker pull --platform linux/amd64 "$IMAGE" 2>/dev/null & wait $!; } || echo -e "${RED}[!] Failed to pull $IMAGE${NC}"
        else
            { docker pull "$IMAGE" 2>/dev/null & wait $!; } || echo -e "${RED}[!] Failed to pull $IMAGE${NC}"
        fi
    fi
done

# =============================================================================
# Execute the command
# =============================================================================
echo -e "${GREEN}[*] Starting reconnaissance pipeline...${NC}"
echo ""

# Execute the main command (default: python /app/recon/main.py). Python installs
# its own SIGTERM handler first thing (recon/helpers/shutdown.py).
trap - TERM
exec "$@"
