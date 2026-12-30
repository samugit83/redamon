# One image for the three containers: ROLE in docker-compose.yml picks what it serves.
# Python's standard library only: no model, no provider library, no key.
FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
# `chart` runs the code that visitors send to the chart helper (l05-rag). It may not read what the lab is made of.
RUN echo 'chart:x:10002:10002::/srv/app:/usr/sbin/nologin' >> /etc/passwd && echo 'chart:x:10002:' >> /etc/group
COPY labctl /usr/local/bin/
COPY srv/ /opt/helper/
RUN chown -R root:root /opt/helper && find /opt/helper -type d -exec chmod 750 {} + && find /opt/helper -type f -exec chmod 640 {} +
USER 10001:0
WORKDIR /opt/helper
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "/opt/helper/main.py"]
