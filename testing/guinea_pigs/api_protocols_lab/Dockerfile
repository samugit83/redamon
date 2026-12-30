# The GraphQL apps. Nothing but the library itself: no build step, no native code.
FROM node:24.24.0-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS graph
WORKDIR /srv
COPY graph/package.json graph/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund && rm -rf /root/.npm
COPY labctl /usr/local/bin/
COPY graph/*.mjs /srv/
USER 10001:10001
CMD ["node", "/srv/server.mjs"]


# One image for the three Python containers: ROLE in docker-compose.yml picks the pages.
FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS tools
COPY srv/requirements.txt /srv/
RUN pip install -q --no-cache-dir --no-deps --no-compile --root-user-action=ignore -r /srv/requirements.txt
COPY labctl /usr/local/bin/
COPY srv/ /srv/
USER 10001:10001
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "/srv/main.py"]
