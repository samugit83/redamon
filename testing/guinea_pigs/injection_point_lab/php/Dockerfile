FROM php:8.3-cli
RUN docker-php-ext-install -j2 pdo_mysql >/dev/null
COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends unzip >/dev/null && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY composer.json /srv/
RUN composer install --no-dev --no-interaction --quiet
COPY index.php /srv/
# The built-in server answers one request per worker.
ENV PHP_CLI_SERVER_WORKERS=8
EXPOSE 80
CMD ["php", "-d", "display_errors=0", "-S", "0.0.0.0:80", "/srv/index.php"]
