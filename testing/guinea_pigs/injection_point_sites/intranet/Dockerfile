FROM composer:2.11.4 AS vendor
WORKDIR /build
RUN composer require --no-interaction --no-progress --ignore-platform-reqs smarty/smarty:^5.5

FROM alpine:latest
RUN apk add --no-cache apache2 php84 php84-apache2 php84-mysqli php84-ldap php84-curl php84-mbstring php84-ctype \
      php84-tokenizer php84-iconv \
 && mkdir -p /srv/portal/public
COPY httpd.conf /etc/apache2/portal.conf
COPY --from=vendor /build/vendor /srv/portal/vendor
COPY app/ /srv/portal/app/
COPY web/ /srv/portal/public/
USER apache
EXPOSE 80
LABEL project=practice-sites
CMD ["sh", "-c", "php84 -r 'require \"/srv/portal/app/hitlog.php\"; count_call(null);' && exec httpd -f /etc/apache2/portal.conf -DFOREGROUND"]
