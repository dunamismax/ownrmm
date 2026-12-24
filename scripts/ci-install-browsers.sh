#!/usr/bin/env bash
set -euo pipefail

# Installs Playwright's browsers and the system packages they need, on CI's
# Linux runners.
#
#   scripts/ci-install-browsers.sh web|site
#
# The browsers come from CI's cache. Their fonts and libraries are Ubuntu
# packages, and the runner's first mirror sometimes sends them at 60 kB/s: the
# download then took longer than the job had, twice on 2026-12-22 and 2026-12-23.
# So the packages are kept in ~/.cache/ownrmm-apt, which the workflow caches,
# and only a new version is downloaded. A download that takes too long is
# stopped, and made once more from the runner's other mirrors. apt checks every
# package against the archive's signed index, whichever way it arrived.
#
# Playwright still does the installing, so what is installed is its choice. This
# only puts the files where apt looks first. It writes `new-packages=true` to
# GITHUB_OUTPUT if the kept packages are no longer what the cache held.
#
# scripts/test-ci-install-browsers.sh proves it offline; only that test sets
# OWNRMM_APT_ETC. On a developer's machine, `pnpm exec playwright install` is enough.

UPDATE_SECONDS=60
DOWNLOAD_SECONDS=180

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ETC="${OWNRMM_APT_ETC:-/etc/apt}"
KEPT="$HOME/.cache/ownrmm-apt"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

[[ $# -eq 1 && ("$1" == web || "$1" == site) ]] || fail "usage: $0 web|site"
cd "$ROOT/$1"

kept() {
  find "$KEPT" -maxdepth 1 -name '*.deb' | sort
}

# Downloads what Playwright says is missing, and installs nothing.
download() {
  local listed line missing=()
  sudo timeout -k 10 "$UPDATE_SECONDS" apt-get update || return 1
  # This ends with status 1 when packages are missing and when it cannot tell, so its words decide.
  listed="$(pnpm exec playwright install-deps --dry-run 2>&1)" || true
  if grep -q '^All system dependencies are installed' <<< "$listed"; then
    return 0
  fi
  while IFS= read -r line; do
    [[ "$line" =~ ^\ \ ([a-z0-9][a-z0-9.+:-]*)$ ]] && missing+=("${BASH_REMATCH[1]}")
  done <<< "$listed"
  if ! grep -qF "Missing system dependencies (${#missing[@]}):" <<< "$listed" || [[ ${#missing[@]} -eq 0 ]]; then
    echo "$listed" >&2
    fail "Playwright did not say which system packages are missing"
  fi
  sudo timeout -k 10 "$DOWNLOAD_SECONDS" \
    apt-get install -y --download-only --no-install-recommends "${missing[@]}" || return 1
}

mkdir -p "$KEPT/partial"
before="$(kept)"
printf 'Dir::Cache::archives "%s/";\nAPT::Keep-Downloaded-Packages "true";\n' "$KEPT" \
  | sudo tee "$ETC/apt.conf.d/99ownrmm-ci" > /dev/null

if ! download; then
  # The runner's list has one mirror on each line, `URL<tab>priority:N`, the preferred one with 1.
  others="$(grep -v 'priority:1$' "$ETC/apt-mirrors.txt" || true)"
  [[ -n "$others" ]] || fail "the system packages did not arrive, and this runner has no other mirror"
  echo "The first mirror was too slow or failed. Trying the others:"
  echo "$others"
  sudo tee "$ETC/apt-mirrors.txt" <<< "$others" > /dev/null
  download || fail "the system packages did not arrive from the other mirrors either"
fi

pnpm exec playwright install --with-deps

# Leave only the packages that are still current, as files this account can read.
sudo apt-get autoclean > /dev/null
sudo chown -R "$(id -u):$(id -g)" "$KEPT"
rm -rf "$KEPT/partial" "$KEPT/lock"
if [[ "$(kept)" != "$before" ]]; then
  echo "new-packages=true" >> "${GITHUB_OUTPUT:-/dev/stdout}"
fi
