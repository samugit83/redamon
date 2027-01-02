# The two Flask sites. PHP stands behind one of them in the same container: Debian's own, which brings SQLite's library.
FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS web
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends php8.4-cli php8.4-sqlite3 > /dev/null \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/log/apt /var/log/dpkg.log
COPY srv/requirements.txt /srv/
RUN pip install -q --no-cache-dir --no-deps --no-compile --root-user-action=ignore -r /srv/requirements.txt
COPY labctl /usr/local/bin/
COPY php/ /srv/php/
COPY srv/ /srv/
USER 10001:10001
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "/srv/main.py"]


FROM node:24.24.0-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS kiosk
WORKDIR /srv
COPY kiosk/package.json kiosk/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund && rm -rf /root/.npm
COPY labctl /usr/local/bin/
COPY kiosk/start.sh kiosk/kiosk.js /srv/
USER 10001:10001
CMD ["sh", "/srv/start.sh"]
