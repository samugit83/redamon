# RedAmon Supply-Chain Scan (L1 CLEAN writer)
# ============================================
# Holds Neo4j creds and writes Package/MalPackageFinding graph nodes. Runs a
# static, no-install, OFFLINE osv-scanner pass over its input (plan S1).
#
# The input is either an operator-uploaded SBOM/lockfile or a GitHub repository
# it clones itself. It still NEVER downloads a tarball or runs a package
# manager: `git clone` writes files without executing repository code (remote
# hooks are not fetched, submodules and LFS smudge are disabled), and every
# step that PARSES untrusted content happens in the dirty analyzer. The clone
# lives here because this is the only side that may hold the GitHub token.
#
# graph_db and supply_chain_common are volume-mounted at spawn time (like
# trufflehog mounts graph_db); the offline OSV DB is mounted read-only at /osv-db.

# osv-scanner v2.4.0 needs Go >= 1.26.4; build it here and COPY the binary.
FROM golang:1-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS osv-builder
RUN GOBIN=/out go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.4.0

FROM python:3.11-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

# Debian packages come from snapshot.debian.org at a fixed instant, so a rebuild
# installs the same versions as the build that was tested (versions/pins.json).
# The snapshot must be no older than the base image.
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot

# git is required by the GitHub repository input (supply_chain_scan/repo_clone.py).
# Without it the clone fails at runtime with "could not run git" and the scan
# reports an error instead of a result.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

COPY --from=osv-builder /out/osv-scanner /usr/local/bin/osv-scanner

# The exact, hashed resolution of requirements.txt (./versions/lock.py supply-chain)
COPY scanners/supply_chain_scan/requirements.lock /app/supply_chain_scan/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /app/supply_chain_scan/requirements.lock

COPY scanners/supply_chain_scan/ /app/supply_chain_scan/

# graph_db + supply_chain_common are bind-mounted at /app/graph_db and
# /app/supply_chain_common by the orchestrator spawn (not baked here).

ENV PROJECT_ID="" USER_ID="" WEBAPP_API_URL=""

CMD ["python", "/app/supply_chain_scan/main.py"]
