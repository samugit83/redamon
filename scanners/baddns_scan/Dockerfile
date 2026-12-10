# RedAmon BadDNS sidecar
# ======================================================================
# AGPL-3.0 ISOLATION
# ----------------------------------------------------------------------
# BadDNS (https://github.com/blacklanternsecurity/baddns, AGPL-3.0) runs
# ONLY inside this container. It is invoked as an unmodified upstream
# Python package via `pip install baddns`. RedAmon code never imports
# from this package -- the recon container spawns this image via
# Docker-in-Docker (`docker run --rm redamon-baddns:latest ...`) and
# receives results as NDJSON written to a shared volume.
#
# This process + filesystem boundary is the license-safe integration
# pattern for AGPL tooling. See THIRD-PARTY-LICENSES.md for details.
# ======================================================================

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

LABEL maintainer="RedAmon Team"
LABEL description="Isolated BadDNS sidecar (AGPL-3.0). Invoked by the recon container via Docker-in-Docker. Never linked against RedAmon code."
LABEL upstream="https://github.com/blacklanternsecurity/baddns"
LABEL license="AGPL-3.0"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1


# Retry helper for transient network failures during build
RUN printf '#!/bin/sh\nmax=5; n=0; until "$@"; do n=$((n+1)); [ $n -ge $max ] && exit 1; echo "Retry $n/$max ..."; sleep $((n*3)); done\n' \
    > /usr/local/bin/retry && chmod +x /usr/local/bin/retry

# Debian packages come from snapshot.debian.org at a fixed instant, so a rebuild
# installs the same versions as the build that was tested (versions/pins.json).
# The snapshot must be no older than the base image.
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot

# Minimal runtime deps: ca-certificates for TLS, bash + coreutils for the
# batch loop (coreutils provides `timeout` used to bound per-target runs).
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates bash coreutils \
    && rm -rf /var/lib/apt/lists/* && apt-get clean

# Install baddns from PyPI (unmodified upstream): baddns==2.1.0 and its whole
# tree, hashed in requirements.lock (./versions/lock.py baddns). Upstream bumps
# its Finding schema and CLI flags occasionally; requirements.txt says what to
# check before moving it.
COPY scanners/baddns_scan/requirements.lock /tmp/baddns-requirements.lock
RUN retry pip install --require-hashes -r /tmp/baddns-requirements.lock

# Non-root user for safety
RUN groupadd -r baddns && useradd -r -g baddns -d /work baddns \
    && mkdir -p /work && chown -R baddns:baddns /work

WORKDIR /work

# Batch entrypoint -- reads newline-separated targets from $1, runs baddns
# once per target (baddns does not support batch mode), emits NDJSON to
# stdout. The calling container redirects stdout to a file on a shared
# volume.
COPY scanners/baddns_scan/entrypoint.sh /usr/local/bin/baddns-batch
RUN chmod +x /usr/local/bin/baddns-batch

USER baddns

ENTRYPOINT ["/usr/local/bin/baddns-batch"]
