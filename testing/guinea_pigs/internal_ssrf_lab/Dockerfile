# One image for the three containers: ROLE in docker-compose.yml picks what is served.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
# Debian's curl, because Alpine's has no ldap. This version still sends several lines from one gopher address.
RUN apt-get update -qq && apt-get install -qqy --no-install-recommends 'curl=8.14.1-*' && rm -rf /var/lib/apt/lists/*
COPY srv/requirements.txt /srv/
RUN pip install -q --no-cache-dir --no-deps --no-compile --root-user-action=ignore -r /srv/requirements.txt
COPY labctl /usr/local/bin/
COPY srv/ /srv/
USER 10001:10001
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "/srv/main.py"]
