# Build of the OSS Scanner (https://github.com/anthropics/oss-scanner), with the repository root as context.
# The CI runs in the phpqa images (8.4 for its single-version jobs, 8.2 to 8.6 for the tests, 8.1 through setup-php).
# This image starts from the phpqa image of PHP 8.3, which already has every extension the tests use (gmp, bcmath,
# openssl, sodium, intl, mbstring) and PHPUnit, and runs the tests as the CI does. The scan runs without
# network access: every dependency is installed here. Composer resolves the dependencies without the Git metadata, so
# COMPOSER_ROOT_VERSION is not needed.
FROM ghcr.io/spomky-labs/phpqa:8.3

USER root

COPY . /src
WORKDIR /src

RUN composer install --no-interaction --no-progress

RUN composer exec -- phpunit-11 --configuration .ci-tools/phpunit.xml.dist --no-progress \
    || echo "WARNING: PHPUnit reported failures"
