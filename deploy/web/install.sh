#!/usr/bin/env bash
# Install (or rebuild) the Strix web UI with Docker, in one command:
#
#   bash deploy/web/install.sh
#
# First run: writes deploy/web/.env with a random password and a data
# directory, builds the image, starts the container and waits until it
# answers. Later runs keep .env as it is and only rebuild and restart, so
# this is also how to apply local changes by hand.
#
# First-run settings can be given as environment variables:
#   STRIX_DATA_DIR   where runs, logs and settings live  (default ~/strix-web-data)
#   STRIX_WEB_PORT   port on the host                     (default 8420)
#   STRIX_WEB_HOST   127.0.0.1 (private, default) or 0.0.0.0 (every interface)
#   STRIX_WEB_USERNAME                                     (default admin)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
env_file="$here/.env"

say() { printf '\033[1m%s\033[0m\n' "$*"; }
fail() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# -- requirements ---------------------------------------------------------------
command -v docker >/dev/null 2>&1 || fail "Docker is not installed: https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 || fail "Docker is installed but not reachable (is it running? is this user in the docker group?)"
docker compose version >/dev/null 2>&1 || fail "The Docker Compose plugin is missing (docker compose version)."

# -- settings (first run only) ----------------------------------------------------
created=0
password=""
if [ ! -f "$env_file" ]; then
  data_dir="${STRIX_DATA_DIR:-$HOME/strix-web-data}"
  case "$data_dir" in /*) ;; *) fail "STRIX_DATA_DIR must be an absolute path." ;; esac
  if command -v openssl >/dev/null 2>&1; then
    password="$(openssl rand -base64 33 | tr -dc 'A-Za-z0-9' | cut -c1-32)"
  else
    password="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)"
  fi
  # Rewrite the example's required lines; everything else stays commented.
  umask 077
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      STRIX_DATA_DIR=*) echo "STRIX_DATA_DIR=$data_dir" ;;
      STRIX_WEB_PASSWORD=*) echo "STRIX_WEB_PASSWORD=$password" ;;
      STRIX_WEB_USERNAME=*) echo "STRIX_WEB_USERNAME=${STRIX_WEB_USERNAME:-admin}" ;;
      STRIX_WEB_HOST=*) echo "STRIX_WEB_HOST=${STRIX_WEB_HOST:-127.0.0.1}" ;;
      STRIX_WEB_PORT=*) echo "STRIX_WEB_PORT=${STRIX_WEB_PORT:-8420}" ;;
      *) echo "$line" ;;
    esac
  done <"$here/.env.example" >"$env_file"
  chmod 600 "$env_file"
  created=1
  say "Wrote $env_file (mode 600)."
fi

value() { sed -n "s/^$1=//p" "$env_file" | tail -n 1; }
data_dir="$(value STRIX_DATA_DIR)"
port="$(value STRIX_WEB_PORT)"; port="${port:-8420}"
host="$(value STRIX_WEB_HOST)"; host="${host:-127.0.0.1}"
user="$(value STRIX_WEB_USERNAME)"; user="${user:-admin}"
[ -n "$data_dir" ] || fail "Set STRIX_DATA_DIR in $env_file."
mkdir -p "$data_dir"

# -- build and start ----------------------------------------------------------------
say "Building and starting strix-web (the first build takes a few minutes)..."
commit="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
repo="$(git -C "$root" remote get-url origin 2>/dev/null || true)"
STRIX_WEB_COMMIT="$commit" STRIX_WEB_REPO="$repo" \
  docker compose -f "$here/docker-compose.yml" up -d --build

# -- wait until it answers --------------------------------------------------------------
probe="$host"; [ "$probe" = "0.0.0.0" ] && probe="127.0.0.1"
url="http://$probe:$port"
printf 'Waiting for %s ' "$url"
for _ in $(seq 1 90); do
  if curl -fsS -o /dev/null "$url/" 2>/dev/null; then
    echo
    say "Strix web is up: $url"
    if [ "$created" = 1 ]; then
      echo "  user:     $user"
      echo "  password: $password   (also in $env_file)"
    else
      echo "  sign in with the user and password in $env_file"
    fi
    echo "  data:     $data_dir"
    echo "Next: Settings -> General to set the model and API key, then New scan or Research lab."
    [ "$host" = "127.0.0.1" ] && echo "From another machine: ssh -L $port:127.0.0.1:$port <this-host>, then open http://127.0.0.1:$port"
    exit 0
  fi
  printf '.'
  sleep 2
done
echo
fail "No answer from $url after 3 minutes. See: docker logs strix-web"
