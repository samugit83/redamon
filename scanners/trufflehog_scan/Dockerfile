# =============================================================================
# RedAmon TruffleHog Secret Scanner - Container
# =============================================================================
# Runs ONE TruffleHog source per container and writes findings to JSON.
# Holds no Neo4j credentials and makes no call back to the webapp: it is the
# dirty half of the dirty/clean split, so an exploited target image finds only
# the one source credential it was already given.
# =============================================================================

# Pinned to a Debian release and a digest, so the base cannot change under a
# container that parses attacker-controlled bytes.
FROM python:3.12-slim-bookworm@sha256:782412e85d0f0984994c290652577d4018aff08145c85b262bb63dc0c7522254

LABEL maintainer="RedAmon Project"
LABEL description="TruffleHog-based secret scanner for RedAmon"

WORKDIR /app

# Debian packages come from snapshot.debian.org at a fixed instant, so a rebuild
# installs the same versions as the build that was tested (versions/pins.json).
# The snapshot must be no older than the base image.
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot

# The upstream one-liner (curl install.sh | sh) fetches an unpinned script from
# a mutable branch and resolves to whatever release is newest. Pin the version
# and download the release tarball directly, checked against the sha256 recorded
# here from that release's trufflehog_<version>_checksums.txt (a checksums file
# fetched beside the tarball would move with it).
ARG TRUFFLEHOG_VERSION=3.96.0
# Set by BuildKit to the image's architecture (arm64 on Apple Silicon / ARM
# hosts). The checksums file lists every architecture, so a hardcoded amd64
# asset verifies fine on arm64 and only dies at the `--version` smoke test with
# "Exec format error". dpkg covers the legacy builder, which leaves it unset.
ARG TARGETARCH

# git is required by TruffleHog for repo scanning.
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates git && \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}" && \
    case "$arch" in \
      amd64) sha=7105f1cd6577f058a9e39d0578f1a99c8a1e481e4d3512cd8a09acfe22a0fdc0 ;; \
      arm64) sha=50acd4c7a3b8ebfe5083d8350956057030c44be3515dedd55b45263495c490b2 ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac && \
    asset="trufflehog_${TRUFFLEHOG_VERSION}_linux_${arch}.tar.gz" && \
    curl -sSfL -o "/tmp/${asset}" "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/${asset}" && \
    echo "${sha}  /tmp/${asset}" | sha256sum -c - && \
    tar -xzf "/tmp/${asset}" -C /usr/local/bin trufflehog && \
    chmod 0755 /usr/local/bin/trufflehog && \
    rm -f "/tmp/${asset}" && \
    /usr/local/bin/trufflehog --version && \
    apt-get purge -y curl && apt-get autoremove -y && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY scanners/trufflehog_scan/ ./trufflehog_scan/

# The scan runs as a non-root user with a read-only root filesystem; /tmp and
# the run dir are tmpfs mounts supplied at spawn.
RUN mkdir -p trufflehog_scan/output && \
    useradd --uid 10001 --create-home --shell /usr/sbin/nologin trufflehog && \
    chown -R trufflehog:trufflehog /app

ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1
# Pinned so the identity digests in findings.py stay reproducible even if a
# future change reintroduces a builtin hash() anywhere on this path.
ENV PYTHONHASHSEED=0

USER trufflehog

CMD ["python", "trufflehog_scan/main.py"]
