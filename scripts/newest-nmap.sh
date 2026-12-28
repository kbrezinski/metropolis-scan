# Sourced by install.sh and update.sh; uses their set_env, info, ok, warn and COMPOSE_CMD.
# Builds the newest Nmap release. The build itself refuses a release that is not signed by the
# Nmap project or that breaks the OT device checks; the version used before is then kept.
build_newest_nmap(){
  local current newest
  current="$(sed -n 's/^ARTEX_NMAP_VERSION=\([0-9.]*\).*/\1/p' .env | tail -n1)"
  [ -n "$current" ] || current="$(sed -n 's/^ARG NMAP_VERSION=//p' Dockerfile.nmap | tr -d '\r')"
  newest="$(curl -fsS -m 20 https://nmap.org/dist/ 2>/dev/null | grep -oE 'href="nmap-[0-9]+\.[0-9]+\.tar\.bz2"' | grep -oE '[0-9]+\.[0-9]+' | sort -g | tail -n1 || true)"
  if [ -z "$newest" ]; then
    warn "could not check nmap.org for a newer Nmap; building ${current}"
  elif [ "$(printf '%s\n%s\n' "$current" "$newest" | sort -g | tail -n1)" != "$current" ]; then
    info "Nmap ${newest} is out (this checkout uses ${current}); building it..."
    set_env ARTEX_NMAP_VERSION "$newest"
    if "${COMPOSE_CMD[@]}" --profile build-only build artex-nmap; then
      ok "Nmap ${newest}"
      return 0
    fi
    warn "Nmap ${newest} did not pass its checks; keeping ${current}"
    set_env ARTEX_NMAP_VERSION "$current"
  fi
  "${COMPOSE_CMD[@]}" --profile build-only build artex-nmap
}
