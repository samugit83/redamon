# RedAmon Reconnaissance Module - Dockerfile
# ============================================
# Fully containerized OSINT reconnaissance framework
# Supports Docker-in-Docker for ProjectDiscovery tools

# Stage 1a: Build jsluice binary (Go-based JS analyzer, requires CGO for tree-sitter)
# Static linking required: Alpine uses musl but the final image uses Debian/glibc
# Source: https://github.com/BishopFox/jsluice (MIT)
FROM golang:1.22-alpine@sha256:1699c10032ca2582ec89a24a1312d986a3f094aed3d5c1147b19880afe40e052 AS jsluice-builder
RUN printf '#!/bin/sh\nmax=5; n=0; until "$@"; do n=$((n+1)); [ $n -ge $max ] && exit 1; echo "Retry $n/$max ..."; sleep $((n*5)); done\n' \
    > /usr/local/bin/retry && chmod +x /usr/local/bin/retry
RUN retry apk add --no-cache gcc musl-dev && \
    CGO_ENABLED=1 retry go install -ldflags='-linkmode external -extldflags "-static"' \
        github.com/BishopFox/jsluice/cmd/jsluice@0ddfab153e060a9eeaded4d8669233f7c071e7e4

# Stage 1b: Build ffuf binary (pure Go, no CGO needed)
FROM golang:1.22-alpine@sha256:1699c10032ca2582ec89a24a1312d986a3f094aed3d5c1147b19880afe40e052 AS ffuf-builder
RUN printf '#!/bin/sh\nmax=5; n=0; until "$@"; do n=$((n+1)); [ $n -ge $max ] && exit 1; echo "Retry $n/$max ..."; sleep $((n*5)); done\n' \
    > /usr/local/bin/retry && chmod +x /usr/local/bin/retry
# T17: pinned to the v2.1.0 release tag (was @latest -> moving pseudo-version).
RUN CGO_ENABLED=0 retry go install github.com/ffuf/ffuf/v2@v2.1.0

# Stage 1d: Build subjack binary (pure Go, DNS takeover scanner)
# Source: https://github.com/haccer/subjack (Apache-2.0)
# Recent subjack tip requires Go >= 1.25, so we use a matching builder.
# Fingerprints are compiled into the binary — no runtime data file required.
FROM golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59 AS subjack-builder
RUN printf '#!/bin/sh\nmax=5; n=0; until "$@"; do n=$((n+1)); [ $n -ge $max ] && exit 1; echo "Retry $n/$max ..."; sleep $((n*5)); done\n' \
    > /usr/local/bin/retry && chmod +x /usr/local/bin/retry
# T17: pinned to a specific commit (subjack publishes no stable release tags).
RUN CGO_ENABLED=0 retry go install github.com/haccer/subjack@b53899ce6230767beb1c4a9f879c6ebba23a98fa

# Stage 1e: Build osv-scanner (Go). Supply-Chain recon (L2) runs it OFFLINE
# against the mounted redamon-osv-db to verdict harvested packages. Needs Go
# >= 1.26.4 (v2.4.0), newer than the other builders, so use golang:1-bookworm.
FROM golang:1-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS osv-builder
RUN GOBIN=/out go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.4.0

# Stage 1c: Build masscan from source (C project, requires libpcap)
FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171 AS masscan-builder
# Debian packages from snapshot.debian.org at a fixed instant (versions/pins.json).
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot
RUN apt-get update && apt-get install -y --no-install-recommends \
    git gcc make libpcap-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    # T17: pinned to a specific commit (was --depth 1 of moving master HEAD).
    # HTTP/1.1: bookworm's git 2.39 + GitHub's edge answer the HTTP/2
    # git-upload-pack POST with 401, which git reports as a credential prompt.
    && git -c http.version=HTTP/1.1 clone https://github.com/robertdavidgraham/masscan.git /masscan \
    && cd /masscan \
    && git -c advice.detachedHead=false checkout 94e118ccd26c2fb263fb2fe731043f7b3240723c \
    && make -j$(nproc)

# Stage 2: Main recon image
# The installed Core plugins: every one the build record names, or the build fails. Checked in
# a stage of its own, so that a folder the record does not name is in no layer of the image.
# The Core updater gives this name another folder: the plugins as they will be.
FROM scratch AS core_plugins
COPY core-plugins/ /

FROM python:3.11-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf AS core_plugins_checked
ARG REDAMON_CORE_RECORD=
COPY core_hooks/ /check/core_hooks/
COPY --from=core_plugins / /in/
RUN cd /check && python -m core_hooks._runtime.build_check stage /in /out --record "$REDAMON_CORE_RECORD"

FROM python:3.11-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf

LABEL maintainer="RedAmon Team"
LABEL description="RedAmon Reconnaissance Module - Automated OSINT Framework"
LABEL version="1.0"

# Prevent interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Set Python environment variables
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

# Set working directory
WORKDIR /app

# Debian packages come from snapshot.debian.org at a fixed instant, so a rebuild
# installs the same versions as the build that was tested (versions/pins.json).
# The snapshot must be no older than the base image.
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot

# Add Docker official APT repository (for up-to-date CLI)
# Retry helper for transient network failures
RUN printf '#!/bin/sh\nmax=5; n=0; until "$@"; do n=$((n+1)); [ $n -ge $max ] && exit 1; echo "Retry $n/$max ..."; sleep $((n*5)); done\n' \
    > /usr/local/bin/retry && chmod +x /usr/local/bin/retry

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && install -m 0755 -d /etc/apt/keyrings \
    && retry curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
    && echo "1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570  /etc/apt/keyrings/docker.asc" | sha256sum -c - \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian \
    $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list \
    && rm -rf /var/lib/apt/lists/*

# Install system dependencies
# - Docker CLI for orchestrating ProjectDiscovery containers. Docker's repo keeps
#   every release, so the exact version pins it; the snapshot pins the rest.
# - DNS utilities for domain resolution
# - Git for installing knock-subdomains
# - Build tools for Python packages
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Docker CLI (to communicate with host Docker daemon)
    docker-ce-cli=5:29.10.1-1~debian.12~bookworm \
    # DNS utilities
    dnsutils \
    bind9-host \
    # Network tools
    curl \
    wget \
    netcat-openbsd \
    iputils-ping \
    # Git for knock-subdomains installation
    git \
    # Build dependencies for Python packages
    build-essential \
    libffi-dev \
    libssl-dev \
    # Runtime dependency for masscan
    libpcap0.8 \
    # Nmap for service version detection (-sV) and NSE vuln scripts (--script vuln)
    nmap \
    # Clean up apt cache
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# Copy masscan binary from builder stage
COPY --from=masscan-builder /masscan/bin/masscan /usr/local/bin/masscan

# Create non-root user for security (but allow Docker access)
RUN groupadd -f docker && \
    groupadd -r redamon && \
    useradd -r -g redamon -G docker redamon && \
    mkdir -p /home/redamon && \
    chown -R redamon:redamon /home/redamon

# Create necessary directories
RUN mkdir -p /app/recon/output \
             /app/utils \
             /data/output \
             /data/.env \
    && chown -R redamon:redamon /app /data

# Copy requirements first (for better Docker layer caching). requirements.lock is
# the exact, hashed resolution of requirements.txt (./versions/lock.py recon).
COPY recon/requirements.lock /app/recon/requirements.lock

# Install Python dependencies. The two `git+https://` requirements cannot carry
# hashes, so the lock holds their dependencies and they install with --no-deps at
# the commits requirements.txt names. The `git config` is not incidental: pip
# shells out to bookworm's git 2.39, whose HTTP/2 git-upload-pack POST GitHub
# answers with 401 (surfacing as a credential prompt in a TTY-less build).
RUN git config --system http.version HTTP/1.1 && \
    pip install --no-cache-dir pip==26.3 && \
    pip install --no-cache-dir --require-hashes -r /app/recon/requirements.lock && \
    pip install --no-cache-dir --no-deps \
        "knock-subdomains @ git+https://github.com/guelfoweb/knock.git@da43fdd2399f9ca5a39229cb8ba3e51249f53e30" \
        "paramspider @ git+https://github.com/devanshbatham/ParamSpider.git@c44bdaae54789b237028e309b603d1aa5ad52e5e"

# Patch an upstream arjun typo (arjun 2.2.7, __main__.py): on an unhealthy URL
# (HTTP 400/413/418/429/503) it prints `request.status_code`, but `request` is
# the request DICT, not the response, so it raises AttributeError instead of the
# warning. `response_1` is the actual response and is in scope on that line. The
# crash is caught per-target (params are still found), but it fouls every scan's
# log against a 4xx/429 host. Guarded by test_arjun_upstream_patch.py.
RUN f="$(python -c 'import arjun,os;print(os.path.join(os.path.dirname(arjun.__file__),"__main__.py"))')" && \
    sed -i "s/% (bad, request.status_code))/% (bad, response_1.status_code))/" "$f" && \
    ! grep -q "% (bad, request.status_code))" "$f"

# Copy Go binaries from build stages
COPY --from=jsluice-builder /go/bin/jsluice /usr/local/bin/jsluice
COPY --from=ffuf-builder /go/bin/ffuf /usr/local/bin/ffuf
COPY --from=subjack-builder /go/bin/subjack /usr/local/bin/subjack
# osv-scanner for Supply-Chain recon (L2); reads the mounted redamon-osv-db.
COPY --from=osv-builder /out/osv-scanner /usr/local/bin/osv-scanner

# Install SecLists wordlists for FFuf directory fuzzing
# T17: pinned to an immutable SecLists commit (was mutable master).
RUN mkdir -p /usr/share/seclists/Discovery/Web-Content && \
    retry curl -sL https://raw.githubusercontent.com/danielmiessler/SecLists/47c02ddb16744a80c79fe19880096868c4c90cee/Discovery/Web-Content/common.txt \
        -o /usr/share/seclists/Discovery/Web-Content/common.txt && \
    retry curl -sL https://raw.githubusercontent.com/danielmiessler/SecLists/47c02ddb16744a80c79fe19880096868c4c90cee/Discovery/Web-Content/raft-medium-directories.txt \
        -o /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt && \
    retry curl -sL https://raw.githubusercontent.com/danielmiessler/SecLists/47c02ddb16744a80c79fe19880096868c4c90cee/Discovery/Web-Content/big.txt \
        -o /usr/share/seclists/Discovery/Web-Content/big.txt

# Download jhaddix all.txt wordlist for Amass brute-force subdomain enumeration
# T17: pinned to an immutable gist revision (was the mutable /raw/ HEAD).
# Not under /app/recon: every recon container bind-mounts the host's recon/ over
# it. run_amass copies this file into the host's recon/wordlists/ on first use,
# because the Amass sibling container mounts the list by host path.
RUN mkdir -p /opt/redamon/wordlists && \
    retry curl -sL "https://gist.githubusercontent.com/jhaddix/86a06c5dc309d08580a018c66354a056/raw/96f4e51d96b2203f19f6381c8c545b278eaa0837/all.txt" \
        -o /opt/redamon/wordlists/jhaddix-all.txt

# Copy the application code
COPY recon/ /app/recon/

# Copy graph_db module (for Neo4j integration)
COPY graph_db/ /app/graph_db/

# The recon settings registry: every parameter's bound, unit and engagement cap.
# A scan REFUSES TO START without it, so it is baked rather than only mounted;
# the orchestrator binds the host copy over this one when it can resolve the
# path, which is what gives a registry edit effect without a rebuild.
COPY recon_settings/ /app/recon_settings/

# The Core plugin contract and its loader
COPY core_hooks/ /app/core_hooks/

# The installed Core plugins, loaded once here. The label says which build record they are of:
# recon has no service to ask, so it is only on an image in which they all loaded.
COPY --from=core_plugins_checked /out/ /opt/redamon/core-plugins/
RUN python -m core_hooks._runtime.build_check load recon.core_plugin_stages graph_db.core_plugin_mixins
ARG REDAMON_CORE_RECORD=
LABEL org.redamon.core-record=$REDAMON_CORE_RECORD

# Note: .env file is mounted via docker-compose volume, not copied here

# Copy entrypoint script
COPY recon/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# The lock the packages above were installed from, where the /app/recon mount
# cannot hide it: a scan compares it, and /app/entrypoint.sh, with the mounted
# checkout's copies and refuses to start on code this image was not built from
# (recon/helpers/image_freshness.py). update and verify read it too.
COPY recon/requirements.lock /app/.image-inputs/requirements.lock

# Create volume mount points (NOT /app/recon/output - that's bind-mounted by the orchestrator)
VOLUME ["/var/run/docker.sock", "/data"]

# Set default environment variables (can be overridden)
ENV SUBDOMAIN_LIST=""
ENV SCAN_MODULES="domain_discovery,port_scan,http_probe,resource_enum,vuln_scan"
ENV USE_BRUTEFORCE_FOR_SUBDOMAINS="false"
ENV UPDATE_GRAPH_DB="false"
ENV USER_ID="default_user"
ENV PROJECT_ID="default_project"

# Use non-root user by default
# Note: May need root for some operations (Naabu SYN scan)
# USER redamon

# Health check - verify Docker socket and Python are working
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import sys; sys.exit(0)" && \
        (test -S /var/run/docker.sock && docker info > /dev/null 2>&1 || true)

# Default command - run the recon pipeline
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["python", "/app/recon/main.py"]
