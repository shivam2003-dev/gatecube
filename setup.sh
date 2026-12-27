#!/bin/sh
# Creates .env with random secrets, builds the images and starts Gatecube.
set -eu
cd "$(dirname "$0")"
command -v docker >/dev/null || { echo "Install Docker first: https://docs.docker.com/get-docker/"; exit 1; }
rand() { openssl rand -hex "$1"; }
if [ ! -f .env ]; then
  umask 077
  sed -e "s/^ADMIN_PASSWORD=.*/ADMIN_PASSWORD=$(rand 10)/" -e "s/^SECRET_KEY=.*/SECRET_KEY=$(rand 32)/" \
      -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(rand 16)/" .env.example > .env
  echo "Created .env"
fi
docker compose --profile build build
docker compose up -d --wait
echo
echo "Gatecube is running at $(sed -n 's/^PUBLIC_URL=//p' .env)"
echo "The password is ADMIN_PASSWORD in .env"
