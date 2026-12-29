FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS orm
COPY orm/requirements.txt /srv/
RUN pip install -q --no-cache-dir --no-deps --no-compile --root-user-action=ignore -r /srv/requirements.txt
COPY labctl /usr/local/bin/
COPY orm/ /srv/
USER 10001:10001
WORKDIR /srv
CMD ["python", "-u", "/srv/server.py"]


FROM node:24.24.0-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node-openssl
# Prisma's query engine is a native library that needs the system's libssl.
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*

FROM node-openssl AS graph-build
WORKDIR /srv
COPY graph/package.json graph/package-lock.json graph/schema.prisma ./
RUN npm ci --ignore-scripts --no-audit --no-fund \
 && npx prisma generate --schema schema.prisma \
 && DATABASE_URL=file:/srv/empty.db npx prisma db push --schema schema.prisma --skip-generate

FROM node-openssl AS graph
# Without the Prisma command line and what it needs: two thirds of node_modules.
COPY --from=graph-build /srv/empty.db /srv/
COPY --from=graph-build /srv/node_modules/.prisma/ /srv/node_modules/.prisma/
COPY --from=graph-build /srv/node_modules/@prisma/client/ /srv/node_modules/@prisma/client/
COPY --from=graph-build /srv/node_modules/graphql/ /srv/node_modules/graphql/
COPY labctl /usr/local/bin/
COPY graph/hitlog.mjs graph/server.mjs /srv/
ENV DATABASE_URL=file:/tmp/lab.db
USER 10001:10001
WORKDIR /srv
CMD ["node", "/srv/server.mjs"]
