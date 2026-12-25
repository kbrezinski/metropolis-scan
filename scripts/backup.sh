#!/usr/bin/env bash
# Backup the ARTEX database (and optionally the data directory) with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--with-keys] [--with-skills] [--keep N] [--output-dir DIR]
#
#   --with-data    archive deployed /app/data, including named-volume data
#   --with-keys    also archive /app/keys; required to recover encrypted secrets
#   --with-skills  also archive deployed /app/skills
#   --keep N       number of db dumps to keep (default 14; data archives rotate
#                  to the same count)
#   --output-dir   where to write (default backups/, relative to the repo root)
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host. Restore into an empty database:
#   gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
#     sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,16p' "$0" | sed -E 's/^# ?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
WITH_KEYS=0
WITH_SKILLS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    --with-keys) WITH_KEYS=1; shift ;;
    --with-skills) WITH_SKILLS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# 0* rejects 0, which would make prune delete the dump this run just wrote, and
# leading zeros, which $((KEEP + 1)) would read as octal.
case "$KEEP" in (*[!0-9]*|''|0*) echo "--keep must be a positive integer" >&2; exit 2 ;; esac

# Compose parses .env as configuration, never executable shell code.
mkdir -p "$OUTPUT_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz"
if [ -e "$DB_OUT" ]; then
  echo "refusing to overwrite $DB_OUT" >&2
  exit 1
fi

COMPOSE_CMD=()
detect_compose() {
  local ver
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
    return 0
  elif command -v docker-compose >/dev/null 2>&1; then
    ver="$(docker-compose --version 2>/dev/null || true)"
    if [[ "$ver" =~ version[[:space:]]+v?([2-9]|[1-9][0-9]+)\. ]]; then
      COMPOSE_CMD=(docker-compose)
      return 0
    fi
  fi
  return 1
}
detect_compose || { echo "Compose v2 ('docker compose' or standalone 'docker-compose' v2) not found" >&2; exit 1; }

if ! "${COMPOSE_CMD[@]}" exec -T postgres sh -c 'exec pg_dump -U "${POSTGRES_USER:-artex}" "${POSTGRES_DB:-artex}"' | gzip > "$DB_OUT"; then
  rm -f "$DB_OUT"
  echo "pg_dump failed (is the stack running?)" >&2
  exit 1
fi
gzip -t "$DB_OUT"
echo "wrote $DB_OUT ($(du -h "$DB_OUT" | cut -f1))"

archive_service_path() {
  local name="$1" path="$2" output="$OUTPUT_DIR/artex-$1-$TS.tar.gz"
  # A one-shot service container uses the real deployment mounts even when the
  # application is stopped for a consistent backup (named volumes or binds).
  if [ "$name" = keys ]; then
    archive_command=(sh -c 'set -eu; temp=$(mktemp -d); mkdir "$temp/keys"; cp -a /app/keys/. "$temp/keys/"; if [ -n "${ARTEX_SECRET_KEY:-}" ]; then printf "%s\n" "$ARTEX_SECRET_KEY" > "$temp/keys/secret.key"; chmod 600 "$temp/keys/secret.key"; fi; tar -C "$temp" -czf - keys')
  else
    archive_command=(tar -C /app -czf - "$path")
  fi
  if ! "${COMPOSE_CMD[@]}" run --rm -T --no-deps --entrypoint "${archive_command[0]}" artex "${archive_command[@]:1}" > "$output"; then
    rm -f "$output"
    echo "$name archive failed" >&2
    exit 1
  fi
  gzip -t "$output"
  echo "wrote $output ($(du -h "$output" | cut -f1))"
}
[ "$WITH_DATA" -eq 0 ] || archive_service_path data data
[ "$WITH_KEYS" -eq 0 ] || archive_service_path keys keys
[ "$WITH_SKILLS" -eq 0 ] || archive_service_path skills skills

prune() {
  ls -1t "$OUTPUT_DIR"/$1 2>/dev/null | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "pruning $old"
    rm -f "$old"
  done
}
prune 'artex-db-*.sql.gz'
[ "$WITH_DATA" -eq 0 ] || prune 'artex-data-*.tar.gz'
[ "$WITH_KEYS" -eq 0 ] || prune 'artex-keys-*.tar.gz'
[ "$WITH_SKILLS" -eq 0 ] || prune 'artex-skills-*.tar.gz'
echo "backup complete ($KEEP newest kept)"
