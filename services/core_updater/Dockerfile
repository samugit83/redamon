# The Core updater: installs Core plugins into RedAmon's images. It runs with the Docker
# socket and no network; docker-compose.core-updater.yml says what it can see.
# Build context: the repository root.
FROM python:3.11-slim@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Debian packages come from snapshot.debian.org at a fixed instant (versions/pins.json).
ARG DEBIAN_SNAPSHOT=20261210T000000Z
RUN sed -i -e "s|http://deb.debian.org/debian-security|http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
           -e "s|http://deb.debian.org/debian|http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
        /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99redamon-snapshot

# Docker's own repository keeps every release, so an exact version is a pin.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL --retry 5 https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
    && echo "1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570  /etc/apt/keyrings/docker.asc" | sha256sum -c - \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian \
    $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list \
    && apt-get update && apt-get install -y --no-install-recommends \
        docker-ce-cli=5:29.10.2-1~debian.13~trixie \
        docker-compose-plugin=5.8.1-1~debian.13~trixie \
        docker-buildx-plugin=0.39.1-1~debian.13~trixie \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/core-updater

# The exact, hashed resolution of requirements.txt (./versions/lock.py core-updater)
COPY services/core_updater/requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY core_hooks/ ./core_hooks/
COPY webapp/src/lib/corePlugins/schemas/json/ ./schemas/
COPY services/core_updater/core_keys.json services/core_updater/build.sh ./
COPY services/core_updater/core_updater/ ./core_updater/

# It runs as the owner of the checkout, whose uid is not known here. No setuid or setgid file: the
# service cannot use no-new-privileges (docker-compose.core-updater.yml).
RUN find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && chmod -R a=rX,u+w /opt/core-updater && python -m core_updater verify --self-test
ENV PYTHONPATH=/opt/core-updater HOME=/tmp
# An empty volume takes the owner and mode of the folder it is mounted on. The webapp (uid 1001)
# writes the first; only this container writes the others, as whoever owns the checkout.
RUN mkdir /staging /status /state && chown 1001:1001 /staging && chmod 0777 /status /state

ENTRYPOINT ["python", "-m", "core_updater"]
CMD ["serve"]
