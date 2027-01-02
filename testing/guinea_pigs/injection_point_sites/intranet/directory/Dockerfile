FROM alpine:latest
RUN apk add --no-cache openldap openldap-back-mdb
COPY slapd.conf seed.ldif /srv/directory/
RUN mkdir -p /srv/directory/data \
 && slapadd -f /srv/directory/slapd.conf -l /srv/directory/seed.ldif \
 && chown -R ldap:ldap /srv/directory
USER ldap
EXPOSE 389
LABEL project=practice-sites
CMD ["slapd", "-d", "0", "-f", "/srv/directory/slapd.conf", "-h", "ldap://0.0.0.0:389"]
