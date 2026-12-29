# RedAmon Agent Dockerfile
# Python-based LangGraph agent with MCP and Neo4j integration

# The installed Core plugins: every one the build record names, or the build fails. Checked in
# a stage of its own, so that a folder the record does not name is in no layer of the image.
# The Core updater gives this name another folder: the plugins as they will be.
FROM scratch AS core_plugins
COPY core-plugins/ /

FROM python:3.11-slim@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93 AS core_plugins_checked
COPY core_hooks/ /check/core_hooks/
COPY --from=core_plugins / /in/
RUN cd /check && python -m core_hooks._runtime.build_check stage /in /out

FROM python:3.11-slim@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93

# Set working directory
WORKDIR /app

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DEBIAN_FRONTEND=noninteractive

# Debian packages come from snapshot.debian.org at a fixed instant, so a rebuild
# installs the same versions as the build that was tested (versions/pins.json).
# The snapshot must be no older than the base image, or an apt install can need a
# version the snapshot does not have yet.
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    ripgrep \
    jq \
    make \
    gcc \
    g++ \
    openssh-client \
    unzip \
    wget \
    file \
    ca-certificates \
    gnupg \
    && rm -rf /var/lib/apt/lists/*

# Retry helper for transient network failures
RUN printf '#!/bin/sh\nmax=5; n=0; until "$@"; do n=$((n+1)); [ $n -ge $max ] && exit 1; echo "Retry $n/$max ..."; sleep $((n*5)); done\n' \
    > /usr/local/bin/retry && chmod +x /usr/local/bin/retry

ARG TARGETARCH

# Node.js 20 LTS + npm (for JS/TS projects), from nodejs.org's release tarball
# checked against its SHASUMS256.txt: NodeSource's apt repo serves only the
# newest 20.x. yarn and pnpm publish with no dependencies, so the exact version
# pins the whole install.
ARG NODE_VERSION=20.20.2
RUN arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "$arch" in \
         amd64) narch=x64;   sha=19e56f0825510207dd904f087fe52faa0a4eb6b2aab5f0ea7a33830d04888b8b ;; \
         arm64) narch=arm64; sha=47ef73d543ecf6eb19435f6c03a0ac4809b3bf0dd6b26c7c571efc2a6572a74d ;; \
         *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
       esac \
    && retry curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o /tmp/node.tgz \
        "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${narch}.tar.gz" \
    && echo "${sha}  /tmp/node.tgz" | sha256sum -c - \
    && tar -xzf /tmp/node.tgz -C /usr/local --strip-components=1 --no-same-owner \
    && rm -f /tmp/node.tgz /usr/local/CHANGELOG.md /usr/local/README.md /usr/local/LICENSE \
    && npm install -g yarn@1.22.22 pnpm@12.26.0 \
    && node --version && yarn --version && pnpm --version

# Install Go 1.22 (for Go projects)
# Download to file first (not piped to tar) so `retry` can cleanly re-run on
# a truncated HTTP/2 stream. curl's own --retry adds a second layer for
# transient errors; sha256 check catches any silently-short download.
# The tarball must match the image architecture: an amd64 Go extracts fine on
# arm64 and only fails when the agent first runs it, so `go version` below
# turns that into a build failure. Hashes are go.dev's published sha256s.
RUN arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "$arch" in \
         amd64) sha=736ce492a19d756a92719a6121226087ccd91b652ed5caec40ad6dbfb2252092 ;; \
         arm64) sha=5213c5e32fde3bd7da65516467b7ffbfe40d2bb5a5f58105e387eef450583eec ;; \
         *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
       esac \
    && retry curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors \
        -o /tmp/go.tgz "https://go.dev/dl/go1.22.10.linux-${arch}.tar.gz" \
    && echo "${sha}  /tmp/go.tgz" | sha256sum -c - \
    && tar -C /usr/local -xzf /tmp/go.tgz \
    && rm /tmp/go.tgz \
    && /usr/local/go/bin/go version
ENV PATH="/usr/local/go/bin:/root/go/bin:${PATH}"

# Install Ruby + Bundler (for Ruby/Rails projects)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ruby ruby-dev \
    && rm -rf /var/lib/apt/lists/* \
    && gem install bundler -v 4.1.1 --no-document

# Install Java 17 JDK + Maven (for Java projects)
RUN apt-get update && apt-get install -y --no-install-recommends \
    default-jdk-headless \
    maven \
    && rm -rf /var/lib/apt/lists/*

# Install PHP + Composer (for PHP projects). The version gate fails the build
# instead of baking in a PHP below the PHP2Shell fix (CVE-2026-109618 /
# CVE-2026-109619). The floor is per branch: a host with an older cached
# python:3.11-slim builds on bookworm, which ships PHP 8.2, not trixie's 8.4.
RUN apt-get update && apt-get install -y --no-install-recommends \
    php-cli php-xml php-mbstring php-curl php-zip \
    && rm -rf /var/lib/apt/lists/* \
    && php -r '$fix = ["8.2" => "8.2.35", "8.3" => "8.3.36", "8.4" => "8.4.27"][PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION] ?? "8.5.12"; if (version_compare(PHP_VERSION, $fix, "<")) { fwrite(STDERR, "PHP " . PHP_VERSION . " predates the PHP2Shell fix ($fix)\n"); exit(1); }' \
    && retry curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors \
        -o /usr/local/bin/composer https://getcomposer.org/download/2.11.3/composer.phar \
    && echo "04f8b003da4e3a2459056591fbfebd02b4dc3e5adeb158616b90cf55a65113ec  /usr/local/bin/composer" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/composer \
    && composer --version

# Install .NET 8 SDK (for C# projects): the SDK tarball at an exact version,
# checked against the sha512 in Microsoft's 8.0 releases.json.
ARG DOTNET_SDK_VERSION=8.0.428
RUN apt-get update && apt-get install -y --no-install-recommends libicu-dev && rm -rf /var/lib/apt/lists/* \
    && arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "$arch" in \
         amd64) rid=x64;   sha=33212bb99a2bf003973d41106c7e8fe94208a12958ff601d4a476be379403c85a7dc9183a6ec64dfb44ded7102965be09f35add1758e68e9251bae7891d7b7bf ;; \
         arm64) rid=arm64; sha=bcc10091e404baaec01d538be8bd7125a33a8338594a6a795b1036128ace747a450d3f1482f16210b6a7ee937b911488676109156ec2c905ce31030badb1b0f2 ;; \
         *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
       esac \
    && retry curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o /tmp/dotnet.tgz \
        "https://builds.dotnet.microsoft.com/dotnet/Sdk/${DOTNET_SDK_VERSION}/dotnet-sdk-${DOTNET_SDK_VERSION}-linux-${rid}.tar.gz" \
    && echo "${sha}  /tmp/dotnet.tgz" | sha512sum -c - \
    && mkdir -p /usr/share/dotnet \
    && tar -xzf /tmp/dotnet.tgz -C /usr/share/dotnet \
    && rm /tmp/dotnet.tgz \
    && ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet \
    && DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet --version
ENV DOTNET_ROOT="/usr/share/dotnet"

# Copy requirements first for better caching.
# NOTE: build context is the project root (./), not ./agentic — see docker-compose.yml
# requirements.lock is the exact, hashed resolution of requirements.txt
# (./versions/lock.py agent); it includes uv, for the stdio Python-ecosystem MCP
# servers (`uvx mcp-...`) users add from the Settings UI without a rebuild.
COPY agentic/requirements.lock ./
COPY agentic/requirements-kb.txt agentic/requirements-kb-cpu.lock agentic/requirements-kb-cu124.lock ./

# Core Python dependencies (always installed)
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

# Build arg: set to "true" to skip heavy KB dependencies (~4.4 GB saved)
# Use ./redamon.sh install --skipkbase to activate
# Declared AFTER core pip install so changing SKIP_KB doesn't bust that cache layer.
ARG SKIP_KB=false

# PyTorch wheel source. Defaults to the CPU-only index (~200 MB). `pip install
# torch` on linux/amd64 otherwise pulls the CUDA wheel, which vendors ~2.5 GB of
# nvidia-* runtime libs this workload never uses (embeddings run on CPU via
# faiss-cpu). A GPU host builds with
#   --build-arg TORCH_INDEX_URL=https://download.pytorch.org/whl/cu124
# which redamon.sh sets from the frozen build decision (`.gpu-enabled` marker).
# Pre-installing torch here means sentence-transformers below finds it already
# satisfied and never reaches for the default CUDA wheel.
ARG TORCH_INDEX_URL=https://download.pytorch.org/whl/cpu

# KB heavy dependencies: torch, sentence-transformers, faiss-cpu
# Skipped when SKIP_KB=true (--skipkbase flag). Each torch variant has its own
# hashed lock, named after the index's last path segment (cpu, cu124). An index
# with no lock (a TORCH_CUDA_INDEX_URL of your own) still builds, unpinned, and
# says so.
RUN if [ "$SKIP_KB" != "true" ]; then \
        lock="requirements-kb-${TORCH_INDEX_URL##*/}.lock"; \
        if [ -f "$lock" ]; then \
            pip install --no-cache-dir --require-hashes -r "$lock" --extra-index-url "$TORCH_INDEX_URL"; \
        else \
            echo "WARNING: no $lock for TORCH_INDEX_URL=$TORCH_INDEX_URL; the KB packages are NOT pinned" >&2 \
            && pip install --no-cache-dir torch --index-url "$TORCH_INDEX_URL" \
            && pip install --no-cache-dir -r requirements-kb.txt; \
        fi \
        && TORCH_INDEX_URL="$TORCH_INDEX_URL" python -c "import torch,os,sys; \
want_cpu='/cpu' in os.environ.get('TORCH_INDEX_URL',''); \
got_cpu=torch.__version__.endswith('+cpu'); \
sys.exit(0) if want_cpu==got_cpu else (print(f'FATAL: TORCH_INDEX_URL asked for {\"cpu\" if want_cpu else \"cuda\"} but torch is {torch.__version__}'), sys.exit(1))"; \
    fi

# Pre-download the embedding model (~1.3 GB) unless KB is skipped.
# Cached at /root/.cache/huggingface/.
# Override at build time with --build-arg KB_EMBEDDING_MODEL=<other-model>.
# Both downloads ask for the revision the runtime loads (MODEL_PINS in
# knowledge_base/curation/pins.py, stdlib-only), so the cached snapshot is the
# one embedder.py and reranker.py open, not whatever the branch head is today.
COPY services/knowledge_base/curation/pins.py /tmp/kb_pins.py
ARG KB_EMBEDDING_MODEL=intfloat/e5-large-v2
ENV KB_EMBEDDING_MODEL=${KB_EMBEDDING_MODEL}
RUN if [ "$SKIP_KB" != "true" ]; then \
        python -c "import importlib.util as u; s=u.spec_from_file_location('kb_pins','/tmp/kb_pins.py'); p=u.module_from_spec(s); s.loader.exec_module(p); \
from sentence_transformers import SentenceTransformer; SentenceTransformer('${KB_EMBEDDING_MODEL}', revision=p.model_revision('${KB_EMBEDDING_MODEL}'))"; \
    fi

# Pre-download the cross-encoder reranker model (~568 MB) unless KB is skipped.
# Override at build time with --build-arg KB_RERANKER_MODEL=<other>.
# Disable the reranker at runtime via KB_RERANK_ENABLED=false.
ARG KB_RERANKER_MODEL=BAAI/bge-reranker-base
ENV KB_RERANKER_MODEL=${KB_RERANKER_MODEL}
RUN if [ "$SKIP_KB" != "true" ]; then \
        python -c "import importlib.util as u; s=u.spec_from_file_location('kb_pins','/tmp/kb_pins.py'); p=u.module_from_spec(s); s.loader.exec_module(p); \
from sentence_transformers import CrossEncoder; CrossEncoder('${KB_RERANKER_MODEL}', revision=p.model_revision('${KB_RERANKER_MODEL}'))"; \
    fi

# CVE Intel (extended) MCP server. Baked in so the "CVE Intel (extended)"
# preset works out of the box and SURVIVES container restarts (issue #165),
# instead of requiring a manual git-clone into an ephemeral /tmp dir. The
# upstream package is `cve_mcp`, exposed as the `cve-mcp` console script
# (stdio by default) — the preset invokes that binary directly, no cwd needed.
# Placed after the heavy KB layers so it never busts their (slow) build cache.
# The `git config` is not incidental: pip shells out to bookworm's git 2.39 for
# this VCS install, and GitHub answers its HTTP/2 git-upload-pack POST with 401
# (surfacing as a credential prompt in a TTY-less build).
# Pinned to a commit; its dependencies are already installed, at their locked
# versions, from requirements.lock (versions/lock.py resolves it with them).
RUN git config --system http.version HTTP/1.1 && \
    pip install --no-cache-dir --no-deps \
        "cve-mcp-server @ git+https://github.com/mukul975/cve-mcp-server.git@d666bac3743574cecc98bcbf524558c2bf0d8e61" \
    && python -c "import cve_mcp"

# Trivy vuln scanner + its MCP plugin, baked in so the "Trivy" preset works
# out of the box (issue #165 audit). Two gotchas handled here: (1) Trivy is
# NOT in the Debian apt repos, so it's installed via the official script;
# (2) `trivy mcp` is a PLUGIN (github.com/aquasecurity/trivy-mcp), not a
# built-in subcommand — so the binary alone is not enough, the plugin must
# be installed too. The plugin lands in /root/.trivy (the runtime HOME) and
# is baked into the image, surviving container restarts. Version pinned for
# reproducible builds.
# The release tarball is checked against the checksums file published with it,
# and the MCP plugin is installed at a fixed tag.
ARG TRIVY_VERSION=0.73.0
RUN arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "$arch" in \
         amd64) tarch=64bit; sha=2edd39da482bb4e9831962487b68f68e3928ec3137794757f54d00383d79547b ;; \
         arm64) tarch=ARM64; sha=13833d97e8a1a5367471c372a173180157f593bece570e20d5d925fef552f5dd ;; \
         *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
       esac \
    && retry curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o /tmp/trivy.tgz \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${tarch}.tar.gz" \
    && echo "${sha}  /tmp/trivy.tgz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy \
    && rm /tmp/trivy.tgz \
    && trivy --version \
    && retry trivy plugin install mcp@v0.0.20

# The account stdio MCP servers run as (mcp_registry.STDIO_UID/STDIO_HOME,
# GHSA-8whg-rvcr-r88r): a root child reads the agent's secrets from
# /proc/1/environ, another uid cannot. Its home gets its own copy of the Trivy
# MCP plugin, which `trivy` looks for under $HOME/.trivy.
RUN groupadd --gid 10001 redamon-mcp \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/redamon-mcp --create-home \
        --shell /usr/sbin/nologin redamon-mcp \
    && cp -a /root/.trivy /var/lib/redamon-mcp/.trivy \
    && chown -R 10001:10001 /var/lib/redamon-mcp \
    && chmod 700 /var/lib/redamon-mcp

# Copy application code
# - graph_db/ : shared Neo4j schema (used by both agent and KB)
# - services/knowledge_base/ : KB package (COPY-baked, imported as `knowledge_base`)
# - agentic/ : the agent itself (orchestrator, tools, prompts, skills, ...)
COPY graph_db/ ./graph_db/    
COPY services/knowledge_base/ ./knowledge_base/
# - recon_settings/ : the recon settings registry (bounds, units, meanings). The
#   agent serves it to describe_recon_settings and reads it to validate a write.
COPY recon_settings/ ./recon_settings/
# - core_hooks/ : the Core plugin contract and its loader
COPY core_hooks/ ./core_hooks/
COPY agentic/ ./

# Make knowledge_base and graph_db importable as top-level packages
ENV PYTHONPATH="/app:${PYTHONPATH}"

# The installed Core plugins, loaded once here: one that does not load fails the build.
COPY --from=core_plugins_checked /out/ /opt/redamon/core-plugins/
RUN python -m core_hooks._runtime.build_check load core_plugins graph_db.core_plugin_mixins

# Ensure KB data + cache directories exist (mounted as a volume at runtime).
# Created BEFORE the chmod -R a-w below so the volume mountpoint exists when
# nothing is mounted (the agent gracefully degrades to no-op KB in that case).
RUN mkdir -p /app/knowledge_base/data/sources /app/knowledge_base/data/cache

# Note: the container currently runs as root (no USER directive), so
# CAP_DAC_OVERRIDE lets the process bypass these permissions at runtime.
# The chmod still provides defense-in-depth against accidental writes
# (typos, buggy code) and surfaces EACCES errors early instead of silent
# corruption. For stronger enforcement, add a non-root USER directive
# and drop CAP_DAC_OVERRIDE via docker-compose.
#
# The `|| true` fallback is scoped to ONLY the __pycache__ chmod via
# parentheses — a failure of the two chmods above is a real build failure,
# not silently swallowed. Previously the ungrouped `|| true` applied to
# the whole `&&` chain and could ship an image with writable source code
# if any chmod in the chain failed. The __pycache__ restore itself is a
# no-op under PYTHONDONTWRITEBYTECODE=1 (set at the top of this file),
# but preserved as a defensive fallback for anyone who unsets that env
# var at runtime.
RUN chmod -R a-w /app/knowledge_base \
    && chmod -R u+w /app/knowledge_base/data \
    && ( chmod -R u+w /app/knowledge_base/__pycache__ 2>/dev/null || true )

# Expose API port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

# Run the API server. Single-worker by design: the fireteam confirmation
# registry uses an in-process dict (orchestrator_helpers/
# fireteam_confirmation_registry.py). The startup guard in api.py refuses
# to start if WORKERS / UVICORN_WORKERS / WEB_CONCURRENCY / GUNICORN_WORKERS
# is > 1. To scale horizontally, first move the registry to a shared store.
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8080"]
