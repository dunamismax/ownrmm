#!/usr/bin/env bash
# shellcheck disable=SC2016 # The stand-ins' own scripts are written in single quotes.
set -euo pipefail

# Proves scripts/ci-install-browsers.sh offline, with stand-ins for sudo,
# timeout, apt-get and pnpm: it installs from the kept packages, turns to the
# other mirrors once when the first is slow, and fails when the packages do not
# arrive or Playwright does not say what it needs.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-browsers.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

BIN="$SCRATCH/bin"
mkdir -p "$BIN"
stub() {
  printf '#!/usr/bin/env bash\n%s\n' "$2" > "$BIN/$1"
  chmod +x "$BIN/$1"
}
stub sudo 'exec "$@"'
# Drops `-k 10 SECONDS`, and says that the time ran out when the case is about that.
stub timeout 'shift 3
if [[ "$*" == *--download-only* ]] && grep -q "$SLOW" "$OWNRMM_APT_ETC/apt-mirrors.txt"; then exit 124; fi
exec "$@"'
stub apt-get 'echo "apt-get $*" >> "$TRACE"
if [[ "$*" == *--download-only* && ! -f "$HOME/.cache/ownrmm-apt/fonts_1.deb" ]]; then touch "$HOME/.cache/ownrmm-apt/fonts_1.deb"; fi
exit 0'
stub pnpm 'echo "pnpm $*" >> "$TRACE"
[[ "$*" == *--dry-run* ]] || exit 0
printf "%b" "$SAYS"
exit 1'

cases=0
failures=0
# Expects exit status $2, the line $3 in the trace of commands (or its absence, after `!`), and $4 as the output for the
# workflow. $5 is what the slow mirror is called, $6 what Playwright says, $7 a package that was kept.
expect() {
  local label="$1" want="$2" traced="$3" output="$4" slow="$5" says="$6" kept="${7:-}" status=0 seen=yes
  cases=$((cases + 1))
  rm -rf "$SCRATCH/case"
  mkdir -p "$SCRATCH/case/home/.cache/ownrmm-apt" "$SCRATCH/case/etc/apt.conf.d"
  printf 'http://first/\tpriority:1\nhttps://second/\tpriority:2\n' > "$SCRATCH/case/etc/apt-mirrors.txt"
  [[ -z "$kept" ]] || touch "$SCRATCH/case/home/.cache/ownrmm-apt/$kept"
  : > "$SCRATCH/case/trace"
  : > "$SCRATCH/case/output"
  PATH="$BIN:$PATH" HOME="$SCRATCH/case/home" TRACE="$SCRATCH/case/trace" OWNRMM_APT_ETC="$SCRATCH/case/etc" \
    GITHUB_OUTPUT="$SCRATCH/case/output" SLOW="$slow" SAYS="$says" \
    "$ROOT/scripts/ci-install-browsers.sh" web > "$SCRATCH/case/said" 2>&1 || status=$?
  if [[ "$traced" == '!'* ]]; then
    ! grep -qF -- "${traced#!}" "$SCRATCH/case/trace" || seen=no
  else
    grep -qF -- "$traced" "$SCRATCH/case/trace" || seen=no
  fi
  if [[ "$status" -eq "$want" && "$seen" == yes && "$(cat "$SCRATCH/case/output")" == "$output" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label (exit status $status, output '$(cat "$SCRATCH/case/output")')"
    sed 's/^/      /' "$SCRATCH/case/trace" "$SCRATCH/case/said"
  fi
}

missing='Missing system dependencies (2):\n  fonts\n  libva2\n'
install='pnpm exec playwright install --with-deps'
expect "a new package is downloaded and kept" 0 "--download-only --no-install-recommends fonts libva2" "new-packages=true" none "$missing"
expect "packages that were kept are not saved again" 0 "$install" "" none "$missing" fonts_1.deb
expect "nothing missing: no download, and Playwright still installs" 0 "$install" "" none 'All system dependencies are installed.\n'
expect "nothing missing: apt is asked for no package" 0 "!--download-only" "" none 'All system dependencies are installed.\n'
expect "a slow first mirror: the others are used" 0 "$install" "new-packages=true" first "$missing"
grep -q first "$SCRATCH/case/etc/apt-mirrors.txt" && { failures=$((failures + 1)); echo "FAIL  the slow mirror is still in the list"; }
expect "every mirror slow: it fails and installs nothing" 1 "!$install" "" // "$missing"
expect "Playwright cannot say what is missing: it fails" 1 "!$install" "" none 'Failed to run apt-get\n'
expect "a list that does not match its count: it fails" 1 "!$install" "" none 'Missing system dependencies (3):\n  fonts\n  libva2\n'

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
