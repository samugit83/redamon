# One image for the three containers, standard library only: ROLE in docker-compose.yml picks what is served.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY labctl /usr/local/bin/
COPY srv/ /srv/
USER 10001:10001
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "/srv/main.py"]
