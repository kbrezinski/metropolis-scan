#!/bin/sh
# Prefer the templates kept current by catalog-updater; fall back to the baked set.
# An operator's own NUCLEI_TEMPLATES_DIR is left alone.
live=/app/skills/.catalogs/nuclei-templates
if [ "${NUCLEI_TEMPLATES_DIR:-/opt/nuclei-templates}" = /opt/nuclei-templates ] && [ -r "$live/current" ]; then
  read -r version < "$live/current" || true
  if [ -n "$version" ] && [ -r "$live/$version/templates-checksum.txt" ]; then
    export NUCLEI_TEMPLATES_DIR="$live/$version"
  fi
fi
exec /usr/local/libexec/artex/nuclei "$@"
