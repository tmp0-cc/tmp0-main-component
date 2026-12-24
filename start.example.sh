#!/bin/bash
# Example start script. The first run writes .env with fresh secrets; fill in the empty values
# and run it again. Back up .env: without ENCRYPTION_KEY stored files cannot be decrypted.
#
# Every start deletes all files and pastes, and everything below S3_PREFIX in the bucket.
set -e
cd "$(dirname "$0")"

if [ ! -f .env ]; then
    (
        umask 077
        cat > .env <<EOF
DB_HOST=localhost
DB_PORT=5432
DB_NAME=tmp0
DB_USER=tmp0
DB_PASSWORD=
S3_BUCKET=
S3_ENDPOINT=
S3_REGION=us-east-1
S3_PREFIX=uploads/
S3_ACCESS_KEY=
S3_SECRET_KEY=
ENCRYPTION_KEY=$(openssl rand -base64 32)
TRANSPARENCY_SIGNING_KEY=$(openssl rand -base64 32)
RATE_LIMITER_HMAC_SECRET=$(openssl rand -base64 32)
SIGNED_URL_SECRET=$(openssl rand -base64 32)
DISCORD_HMAC_SECRET=$(openssl rand -base64 32)
# Optional Discord login; empty = disabled
DISCORD_CLIENT_ID=
DISCORD_CLIENT_SECRET=
# Factor on the bot detection thresholds, above 1 = more lenient; keep yours private
DETECTION_TOLERANCE=1.0
CLAMAV_ENABLED=false
# DNS leak test; empty = off, needs two DNS records and UDP port 53, see application.yml
DNS_TEST_ZONE=
DNS_TEST_NAMESERVER=
# true only behind a reverse proxy or CDN, see application.yml
TRUST_PROXY_HEADERS=false
EOF
    )
    echo "Created .env - fill in the empty values, then start again."
    exit 0
fi

set -a
. ./.env
set +a
exec java -jar build/libs/tmp0-file-uploader-1.0.0.jar
