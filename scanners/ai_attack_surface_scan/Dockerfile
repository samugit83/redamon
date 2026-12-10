# =============================================================================
# RedAmon AI Attack Surface Scanner — Python Container
# =============================================================================
# One image, PER-TOOL VIRTUALENVS. The attack tools' dependencies conflict and
# cannot share one environment (garak needs datasets<4.0; pyrit needs >=4.8.0;
# promptfoo is Node.js). So the shared spine (neo4j driver + main/target_loader/
# safety/normalizer) runs in the BASE interpreter, and each tool gets its own
# venv. Each adapter invokes its tool via that venv's interpreter as a subprocess.
# =============================================================================

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

LABEL maintainer="RedAmon Project"
LABEL description="AI Attack Surface deterministic offensive scanner for RedAmon"

WORKDIR /app

# Debian packages come from snapshot.debian.org at a fixed instant, so a rebuild
# installs the same versions as the build that was tested (versions/pins.json).
# The snapshot must be no older than the base image.
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot

ARG TARGETARCH

# Build tools some tool wheels need at install time. (Kept in the image; a future
# optimization could strip build-essential after the venvs are built to slim it.)
RUN apt-get update && apt-get install -y --no-install-recommends git build-essential curl \
    && rm -rf /var/lib/apt/lists/*

# --- Base (shared spine): the Neo4j driver and PyYAML ---
# Every environment below installs a hashed lock (./versions/lock.py ai-attack-*);
# each venv's pip is the one the lock was tested with.
COPY scanners/ai_attack_surface_scan/requirements.lock /tmp/base-requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /tmp/base-requirements.lock

# --- Per-tool venvs (isolated, conflicting deps) ---
# All three tool venvs transitively pull PyTorch (garak & pyrit directly;
# giskard via bert-score in the [llm] extra), and each independently resolves to
# the CUDA wheel by default -> ~2.5 GB of unused nvidia-* runtime PER venv. They
# are pinned to the CPU-only wheel: local torch does ~no heavy compute here
# (garak's default probes use heuristic detectors; pyrit/giskard score via the
# local Ollama judge over HTTP). This scanner is CPU-only by design and is NOT
# parametrized for GPU (unlike the agent's KB).
COPY scanners/ai_attack_surface_scan/adapters/garak/requirements.lock /tmp/garak-requirements.lock
RUN python -m venv /opt/venv-garak \
    && /opt/venv-garak/bin/pip install --no-cache-dir pip==26.3 \
    && /opt/venv-garak/bin/pip install --no-cache-dir --require-hashes -r /tmp/garak-requirements.lock \
        --extra-index-url https://download.pytorch.org/whl/cpu

COPY scanners/ai_attack_surface_scan/adapters/pyrit/requirements.lock /tmp/pyrit-requirements.lock
# pyrit pulls base2048, which ships no arm64/aarch64 wheel and compiles a small
# Rust extension from source. Provide a Rust toolchain ONLY for this build and
# remove it in the same layer so the image stays slim (on amd64 a prebuilt wheel
# exists and the toolchain simply goes unused). rustup-init and the toolchain are
# both fixed versions, rustup-init checked against static.rust-lang.org's sha256.
RUN python -m venv /opt/venv-pyrit \
    && /opt/venv-pyrit/bin/pip install --no-cache-dir pip==26.3 \
    && arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "$arch" in \
         amd64) triple=x86_64-unknown-linux-gnu;  sha=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;; \
         arm64) triple=aarch64-unknown-linux-gnu; sha=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;; \
         *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
       esac \
    && curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/1.29.3/${triple}/rustup-init" \
    && echo "${sha}  /tmp/rustup-init" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --profile minimal --default-toolchain 1.100.1 --no-modify-path \
    && rm /tmp/rustup-init \
    && . "$HOME/.cargo/env" \
    && /opt/venv-pyrit/bin/pip install --no-cache-dir --require-hashes -r /tmp/pyrit-requirements.lock \
        --extra-index-url https://download.pytorch.org/whl/cpu \
    && rustup self uninstall -y

COPY scanners/ai_attack_surface_scan/adapters/giskard/requirements.lock /tmp/giskard-requirements.lock
RUN python -m venv /opt/venv-giskard \
    && /opt/venv-giskard/bin/pip install --no-cache-dir pip==26.3 \
    && /opt/venv-giskard/bin/pip install --no-cache-dir --require-hashes -r /tmp/giskard-requirements.lock \
        --extra-index-url https://download.pytorch.org/whl/cpu

# Guard: fail the BUILD if any venv ended up with a CUDA torch. The locks name
# torch==<v>+cpu, but a re-lock that dropped the CPU index would resolve the
# CUDA wheel from PyPI and silently restore ~2.5 GB per venv. This assertion
# turns that silent size regression into a loud failure. `+cpu` is the CPU
# wheel's build tag; the CUDA wheels carry `+cuXXX` or no local tag.
RUN for v in garak pyrit giskard; do \
        /opt/venv-$v/bin/python -c "import torch,sys; \
v=torch.__version__; \
sys.exit(0) if v.endswith('+cpu') else (print(f'FATAL: venv-$v has non-CPU torch {v}'), sys.exit(1))" \
        || exit 1; \
    done \
    && echo "torch CPU-variant guard: all venvs OK"

# --- promptfoo (Node CLI; NOT a venv) ---
# First non-Python tool. Install Node 22 + the pinned promptfoo. The dataset-based
# red-team plugins (our defaults) pull their payloads from HuggingFace
# (datasets-server) at scan time -- promptfoo does NOT persist that dataset to a
# disk cache, so there is nothing to pre-warm into the image; the scan container
# live-fetches at runtime (it is spawned on the host network and has the egress).
# Grading is forced to the local Ollama, so there is zero egress to OpenAI or
# promptfoo-cloud (see adapters/promptfoo/TOOL_API.md §8).
# Node comes from nodejs.org's release tarball checked against its SHASUMS256.txt
# (NodeSource serves only the newest 22.x), and promptfoo with its whole
# dependency tree from promptfoo/package-lock.json via npm ci.
ENV PROMPTFOO_VERSION=0.121.17
ENV PROMPTFOO_BIN=promptfoo
ENV PROMPTFOO_DISABLE_TELEMETRY=true \
    PROMPTFOO_DISABLE_UPDATE=true \
    PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true
ARG NODE_VERSION=22.23.5
COPY scanners/ai_attack_surface_scan/promptfoo/ /opt/promptfoo/
RUN arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && case "$arch" in \
         amd64) narch=x64;   sha=c54118104acc524633b5abe106bbf44a53126ec8b4e5fa105cb92b5d7de8a1a1 ;; \
         arm64) narch=arm64; sha=8bd3dc69eee8f3f226315a80d7d1d4faccf217a4c8fae500168ac2e38f3bdba3 ;; \
         *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
       esac \
    && curl -fsSL --retry 5 --retry-delay 5 -o /tmp/node.tgz \
        "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${narch}.tar.gz" \
    && echo "${sha}  /tmp/node.tgz" | sha256sum -c - \
    && tar -xzf /tmp/node.tgz -C /usr/local --strip-components=1 --no-same-owner \
    && rm -f /tmp/node.tgz /usr/local/CHANGELOG.md /usr/local/README.md /usr/local/LICENSE \
    && cd /opt/promptfoo && npm ci --omit=dev --no-audit --no-fund \
    && ln -s /opt/promptfoo/node_modules/.bin/promptfoo /usr/local/bin/promptfoo \
    && rm -rf /root/.npm \
    && test "$(promptfoo --version)" = "${PROMPTFOO_VERSION}"

# Copy the scanner (spine + adapters). The runner scripts are invoked by their
# tool's venv; the spine runs in the base interpreter.
COPY scanners/ai_attack_surface_scan/ ./ai_attack_surface_scan/
# The shared hostname rule and guardrail copy (IP-mode target admission,
# target_loader.py): the spawn mounts no recon_settings into this container.
COPY recon_settings/ ./recon_settings/

RUN mkdir -p ai_attack_surface_scan/output

# Per-tool interpreter paths (adapters default to these; overridable for dev).
ENV GARAK_PYTHON=/opt/venv-garak/bin/python
ENV PYRIT_PYTHON=/opt/venv-pyrit/bin/python
ENV GISKARD_PYTHON=/opt/venv-giskard/bin/python
ENV PYTHONPATH=/app/ai_attack_surface_scan:/app
ENV PYTHONUNBUFFERED=1

CMD ["python", "ai_attack_surface_scan/main.py"]
