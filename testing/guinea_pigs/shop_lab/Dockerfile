# One image for the five containers: ROLE in docker-compose.yml picks the pages.
FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY srv/requirements.txt srv/sanitizer.txt /srv/
RUN pip install -q --no-cache-dir --no-deps --no-compile --root-user-action=ignore -r /srv/requirements.txt \
 && pip install -q --no-cache-dir --no-deps --no-compile --root-user-action=ignore --only-binary :all: --require-hashes -r /srv/sanitizer.txt
COPY labctl /usr/local/bin/
COPY srv/ /srv/
USER 10001:10001
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "/srv/main.py"]
