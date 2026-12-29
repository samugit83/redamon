# One image for the three containers: ROLE in docker-compose.yml picks what is served.
FROM alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache git git-daemon nodejs
# The portal app runs 0.3.5. 0.3.6 is only for `labctl render`: the self-check compares the two.
ADD --checksum=sha256:c8d15aec95603550e67097fc2118889dcbeb2ad76c40271a966451da2ba84718 https://registry.npmjs.org/marked/-/marked-0.3.5.tgz /tmp/
ADD --checksum=sha256:46f71f8b9cbb5606b166af554958c67f2de6b3346ebe8c8fcc92470252af00c3 https://registry.npmjs.org/marked/-/marked-0.3.6.tgz /tmp/
RUN mkdir -p /srv/node_modules/marked /srv/node_modules/marked-0.3.6 \
 && tar xzf /tmp/marked-0.3.5.tgz -C /srv/node_modules/marked --strip-components 1 \
 && tar xzf /tmp/marked-0.3.6.tgz -C /srv/node_modules/marked-0.3.6 --strip-components 1 \
 && rm /tmp/*.tgz
COPY labctl /usr/local/bin/
COPY repos/ /srv/repos/
COPY srv/ /srv/
USER 10001:10001
WORKDIR /srv
CMD ["node", "main.js"]
