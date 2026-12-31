# Every image is one runtime plus the trap: in the final step each command of the image (sh, id,
# echo, cat, ...) becomes a link to one static program that logs what it was asked and runs
# nothing. That is why no entrypoint, health check or later RUN here can use a shell.

FROM golang:1.26.12-alpine3.25@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS trap
WORKDIR /src
COPY trap/main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /labctl main.go


FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS jinja
COPY jinja/requirements.txt /srv/
RUN pip install -q --no-cache-dir --no-deps --root-user-action=ignore -r /srv/requirements.txt
COPY jinja/hitlog.py jinja/server.py /srv/
COPY --from=trap /labctl /usr/local/bin/labctl
RUN ["labctl", "install", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "python3.12"]
USER 10001:10001
WORKDIR /srv
EXPOSE 8080
CMD ["python3.12", "-u", "/srv/server.py"]


FROM python:3.12.16-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS cli
COPY jinja/requirements.txt /srv/
RUN pip install -q --no-cache-dir --no-deps --root-user-action=ignore -r /srv/requirements.txt
RUN apt-get update -qq && apt-get install -qqy --no-install-recommends 'curl=8.14.1-*' && rm -rf /var/lib/apt/lists/*
COPY jinja/hitlog.py cli/server.py /srv/
COPY --from=trap /labctl /usr/local/bin/labctl
# curl stays real: the pages start it as a list. Every other command is the trap here too, sh first of all.
RUN ["labctl", "install", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "python3.12", "curl"]
USER 10001:10001
WORKDIR /srv
EXPOSE 8080
CMD ["python3.12", "-u", "/srv/server.py"]


FROM composer:2.11.4@sha256:e9b7acaf51666397cca0df2e570b7e1bf01a3bb8154737244025b6e215baaa0e AS php-packages
COPY php/modern/ /srv/modern/
COPY php/smarty4/ /srv/smarty4/
RUN for d in modern smarty4; do \
      composer install -q --no-dev --no-scripts --no-interaction --ignore-platform-reqs -d /srv/$d || exit 1; \
    done

FROM php:8.4.29-cli@sha256:d651ca5519da2540f5c7c90488f6e6296a8a768abe6d379a6f53b73d5c413b89 AS php
COPY --from=php-packages /srv/ /srv/
COPY php/router.php /srv/
COPY --from=trap /labctl /usr/local/bin/labctl
RUN ["labctl", "install", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "php"]
USER 10001:10001
WORKDIR /srv
EXPOSE 8080
ENV PHP_CLI_SERVER_WORKERS=4
ENTRYPOINT []
CMD ["/usr/local/bin/php", "-d", "display_errors=0", "-d", "log_errors=0", "-S", "0.0.0.0:8080", "/srv/router.php"]


FROM node:24.24.0-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node
WORKDIR /srv
COPY node/package.json node/package-lock.json /srv/
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY node/server.mjs node/evaluate.mjs /srv/
COPY --from=trap /labctl /usr/local/bin/labctl
RUN ["labctl", "install", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "node"]
USER 10001:10001
EXPOSE 8080
ENTRYPOINT []
CMD ["/usr/local/bin/node", "/srv/server.mjs"]


FROM maven:3.10.3-eclipse-temurin-21-noble@sha256:83713a22c6ed0e7cc87143f3be0e3d89ee96b7d19b184f0ca504262a2c453743 AS java-build
WORKDIR /src
COPY java/pom.xml .
COPY java/src src
RUN mvn -q -B package -DskipTests

FROM eclipse-temurin:21.0.13.1_2-jre-noble@sha256:24993b031606539deb2743c4623a63285995177fcabbf8f99378a241dddab5f7 AS java
COPY --from=java-build /src/target/app.jar /srv/app.jar
COPY --from=trap /labctl /usr/local/bin/labctl
RUN ["labctl", "install", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"]
USER 10001:10001
WORKDIR /srv
EXPOSE 8080
ENTRYPOINT []
CMD ["/opt/java/openjdk/bin/java", "-Xmx160m", "-XX:MaxMetaspaceSize=128m", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-jar", "/srv/app.jar"]
