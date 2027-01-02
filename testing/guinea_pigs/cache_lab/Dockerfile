# One image for the three containers: ROLE in docker-compose.yml picks the site. Builds without a network, from two
# images the other labs use: nginx is copied out of the Alpine one, with the few libraries it needs, into Python's.
FROM nginx@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 AS nginx
RUN mkdir -p /opt/nginx/lib && cp /usr/sbin/nginx /opt/nginx/ \
    && cp -L /usr/lib/libpcre2-8.so.0 /usr/lib/libssl.so.3 /usr/lib/libcrypto.so.3 /usr/lib/libz.so.1 /opt/nginx/lib/ \
    && cp /lib/ld-musl-*.so.1 /opt/nginx/lib/

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY --from=nginx /opt/nginx /opt/nginx
# Alpine's loader looks for its libraries where this file says, apart from Debian's own.
RUN mv /opt/nginx/lib/ld-musl-*.so.1 /lib/ && echo /opt/nginx/lib > "/etc/$(basename /lib/ld-musl-*.so.1 .so.1).path" && /opt/nginx/nginx -v
COPY labctl /usr/local/bin/
COPY srv/ /srv/
USER 10001:10001
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "/srv/main.py"]
