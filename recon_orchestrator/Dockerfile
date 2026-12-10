FROM python:3.11-slim@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93

WORKDIR /app

ENV DEBIAN_FRONTEND=noninteractive

# Debian packages come from snapshot.debian.org at a fixed instant, so a rebuild
# installs the same versions as the build that was tested (versions/pins.json).
# The snapshot must be no older than the base image.
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot

# Install Docker CLI for container management and curl for healthcheck
RUN apt-get update && apt-get install -y \
    docker.io \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies: the exact, hashed resolution of requirements.txt
# (./versions/lock.py recon-orchestrator)
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

# Pre-create the shared capture-spool mount point, world-writable. This image is
# the first mounter of the `capture_spool` named volume (compose starts the
# orchestrator by default; the capture profile does not), and Docker copies a
# directory's mode onto a still-EMPTY named volume. Without this the volume is
# born root:root 0755 and the non-root capture-proxy / traffic-ingest containers
# cannot create their spool subdirs (issue #159). _ensure_spool_shared() in api.py
# is the runtime backstop that also repairs already-broken volumes.
RUN mkdir -p /spool && chmod 0777 /spool

# Copy application code
COPY *.py ./
COPY log_archive/ ./log_archive/
# Shipped memory profile (per-scan-type envelopes). Compose bind-mounts the source
# dir over /app anyway, but baking it in keeps the image correct on its own; the
# host-specific resource_profile.json is gitignored and layers on top at runtime.
COPY resource_profile.default.json ./

# Run the FastAPI application
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8010"]
