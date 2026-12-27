#!/usr/bin/env bash
# Offline regression checks. No case may reach a real host.
set -euo pipefail

cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH" LAB_TRACE="$tmp/trace"
for tool in ssh scp gh; do
  cat > "$tmp/$tool" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$LAB_TRACE"
exit 12
STUB
  chmod +x "$tmp/$tool"
done
bash -n scripts/lab-windows.sh
./scripts/lab-windows.sh --help > /dev/null
touch "$tmp/test.exe"
reject() {
  : > "$LAB_TRACE"
  if ./scripts/lab-windows.sh "$@" > /dev/null 2>&1 || [[ -s "$LAB_TRACE" ]]; then
    echo "FAIL: expected local refusal for $*" >&2
    exit 1
  fi
}
reject reset host 'Windows *' snapshot guest
reject reset host guest 'SSH ?' guest
reject reset host guest snapshot guest extra
reject fetch --run 1/../../dir
reject fetch --artifact 'bad"name'
reject push guest "$tmp/test.exe" 'C:/temp/a.exe & echo bad'
reject push guest "$tmp/test.exe" 'C:/temp/../a.exe'
reject check-clean '-oProxyCommand=bad'
reject test
reject test '-oProxyCommand=bad'
reject reset host guest snapshot guest --no-wait
reject reset --no-wait host guest 'SSH ?' guest
reject wait-quiet
reject wait-quiet '-oProxyCommand=bad'
reject wait-quiet guest extra
OWNRMM_LAB_QUIET_TIMEOUT_S=0 reject wait-quiet guest
OWNRMM_LAB_QUIET_HOLD_S=long reject wait-quiet guest
# A broken parser or a blanket refusal must not pass the negative cases.
reach_stub() {
  local rc=0
  : > "$LAB_TRACE"
  ./scripts/lab-windows.sh "$@" > /dev/null 2>&1 || rc=$?
  [[ $rc == 12 && -s "$LAB_TRACE" ]] || { echo "FAIL: expected stub call for $1" >&2; exit 1; }
}
reach_stub reset host 'Example VM' 'Clean checkpoint' guest
reach_stub push guest "$tmp/test.exe" 'C:/temp/test.exe'
reach_stub check-clean guest
reach_stub fetch --run 42 --out "$tmp/reach-fetch"

# The wait. This stub knows the look at the VM by the installer's mutex in it,
# and answers each look with the next line of a plan; the last line repeats.
cat > "$tmp/ssh" <<'STUB'
#!/usr/bin/env bash
last="${!#}"
sent="$(printf '%s' "${last##* }" | base64 -d 2>/dev/null | iconv -f UTF-16LE -t UTF-8 2>/dev/null || true)"
if [[ "$sent" != *_MSIExecute* ]]; then
  echo other >> "$LAB_TRACE"
  exit 0
fi
[[ "$sent" != *CLIENT_TIME* ]] || exit 9
echo look >> "$LAB_TRACE"
line="$(head -n 1 "$LAB_PLAN")"
if [[ "$(wc -l < "$LAB_PLAN")" -gt 1 ]]; then
  tail -n +2 "$LAB_PLAN" > "$LAB_PLAN.next"
  mv "$LAB_PLAN.next" "$LAB_PLAN"
fi
case "$line" in
  late|boundary)
    echo "$$" > "$LAB_PLAN.pid"
    delay=3
    [[ "$line" != boundary ]] || delay=1
    sleep "$delay" &
    nap=$!
    trap 'kill "$nap" 2>/dev/null || true; wait "$nap" || true; exit 143' TERM
    wait "$nap"
    trap - TERM
    line='quiet processor 1%'
    ;;
  stall)
    echo "$$" > "$LAB_PLAN.pid"
    exec sleep 7
    ;;
  stubborn)
    echo "$$" > "$LAB_PLAN.pid"
    trap '' TERM
    exec sleep 7
    ;;
  slow-busy)
    echo "$$" > "$LAB_PLAN.pid"
    LC_NUMERIC=C sleep 0.6 &
    nap=$!
    trap 'kill "$nap" 2>/dev/null || true; wait "$nap" || true; exit 143' TERM
    wait "$nap"
    trap - TERM
    line='busy: setup.exe'
    ;;
esac
[[ "$line" != fail ]] || exit 255
printf '%s\r\n' "$line"
STUB
chmod +x "$tmp/ssh"
export LAB_PLAN="$tmp/plan"
quiet_tmp="$tmp/quiet-tmp"
mkdir -p "$quiet_tmp"
assert_quiet_tmp_empty() {
  local label="$1" leftover
  leftover="$(find "$quiet_tmp" -mindepth 1 -print)"
  if [[ -n "$leftover" ]]; then
    echo "FAIL: lingering temporary file after ${label}: ${leftover}" >&2
    exit 1
  fi
}
# wait_case <expected exit code> <text expected in the output> <arguments...>
wait_case() {
  local want="$1" text="$2" rc=0
  shift 2
  : > "$LAB_TRACE"
  TMPDIR="$quiet_tmp" ./scripts/lab-windows.sh "$@" > "$tmp/out" 2>&1 || rc=$?
  if [[ $rc != "$want" ]] || ! grep -qF -- "$text" "$tmp/out"; then
    echo "FAIL: expected exit $want and '$text' for: $*" >&2
    cat "$tmp/out" >&2
    exit 1
  fi
  assert_quiet_tmp_empty "$*"
}
export OWNRMM_LAB_QUIET_HOLD_S=2 OWNRMM_LAB_QUIET_TIMEOUT_S=20
printf '%s\n' 'busy: TiWorker.exe' 'quiet processor 1%' > "$LAB_PLAN"
wait_case 0 'busy: TiWorker.exe' wait-quiet guest
grep -q '^Quiet after' "$tmp/out"
# One quiet look is not enough: the wait starts again after each non-quiet one.
printf '%s\n' 'quiet processor 1%' 'busy: MpCmdRun.exe' 'quiet processor 2%' > "$LAB_PLAN"
wait_case 0 'Quiet after' wait-quiet guest
[[ "$(grep -c look "$LAB_TRACE")" -ge 4 ]] || { echo "FAIL: a busy look did not restart the hold" >&2; exit 1; }
printf '%s\n' 'quiet processor 1%' 'fail' 'quiet processor 2%' > "$LAB_PLAN"
wait_case 0 'Quiet after' wait-quiet guest
[[ "$(grep -c look "$LAB_TRACE")" -ge 4 ]] || { echo "FAIL: a failed SSH look did not restart the hold" >&2; exit 1; }
# Only a clear answer counts. It names what is still busy when time is up.
export OWNRMM_LAB_QUIET_HOLD_S=1 OWNRMM_LAB_QUIET_TIMEOUT_S=1
for line in 'busy: setup.exe, processor 40%' fail '' 'quiet' 'not quiet at all'; do
  printf '%s\n' "$line" > "$LAB_PLAN"
  case "$line" in
    busy*)
      wait_case 1 'last seen: busy: setup.exe' wait-quiet guest
      [[ "$(grep -c look "$LAB_TRACE")" -eq 1 ]] || { echo "FAIL: extra probe started after expiry" >&2; exit 1; }
      ;;
    fail)
      wait_case 1 'last seen: busy: no answer over SSH' wait-quiet guest
      ! grep -qF 'probe timed out' "$tmp/out" || { echo "FAIL: prompt SSH failure reported as timeout" >&2; exit 1; }
      ;;
    *)
      wait_case 1 'last seen: busy: no usable answer' wait-quiet guest
      ! grep -qF 'probe timed out' "$tmp/out" || { echo "FAIL: malformed reply reported as timeout" >&2; exit 1; }
      ;;
  esac
done
# A quick reply still works with no hold. A late reply cannot satisfy a hold,
# even one of zero. Give silent stubs a finite life if the timeout breaks.
printf '%s\n' 'quiet processor 1%' > "$LAB_PLAN"
OWNRMM_LAB_QUIET_HOLD_S=0 OWNRMM_LAB_QUIET_TIMEOUT_S=10 wait_case 0 'Quiet after' wait-quiet guest
deadline_case() {
  local reply="$1" hold="$2" start=$SECONDS elapsed rc=0
  printf '%s\n' "$reply" > "$LAB_PLAN"
  : > "$LAB_TRACE"
  : > "$LAB_PLAN.pid"
  TMPDIR="$quiet_tmp" OWNRMM_LAB_QUIET_HOLD_S="$hold" OWNRMM_LAB_QUIET_TIMEOUT_S=1 \
    ./scripts/lab-windows.sh wait-quiet guest > "$tmp/out" 2>&1 || rc=$?
  elapsed=$((SECONDS - start))
  # Leave several seconds for scheduling. The exit and output checks are strict.
  if [[ $rc != 1 || $elapsed -ge 5 || "$(cat "$LAB_TRACE")" != look || ! -s "$LAB_PLAN.pid" ]] ||
     kill -0 "$(cat "$LAB_PLAN.pid")" 2>/dev/null ||
     ! grep -qF 'was not quiet' "$tmp/out" ||
     ! grep -qF 'probe timed out' "$tmp/out" ||
     grep -Eq '^Quiet after|no answer over SSH|no usable answer' "$tmp/out"; then
    echo "FAIL: expected a timeout for $reply with a ${hold}s hold, got exit $rc after ${elapsed}s" >&2
    cat "$tmp/out" >&2
    exit 1
  fi
  assert_quiet_tmp_empty "deadline_case $reply $hold"
}
deadline_case late 2
deadline_case late 0
deadline_case boundary 0
deadline_case stall 0
deadline_case stubborn 0

# Busy followed by a stalled probe keeps the last useful busy explanation.
start=$SECONDS
printf '%s\n' 'busy: TiWorker.exe' 'stall' > "$LAB_PLAN"
: > "$LAB_TRACE"
: > "$LAB_PLAN.pid"
rc=0
TMPDIR="$quiet_tmp" OWNRMM_LAB_QUIET_HOLD_S=1 OWNRMM_LAB_QUIET_TIMEOUT_S=2 \
  ./scripts/lab-windows.sh wait-quiet guest > "$tmp/out" 2>&1 || rc=$?
elapsed=$((SECONDS - start))
if [[ $rc != 1 || $elapsed -ge 6 || "$(grep -c look "$LAB_TRACE")" -ne 2 || ! -s "$LAB_PLAN.pid" ]] ||
   kill -0 "$(cat "$LAB_PLAN.pid")" 2>/dev/null ||
   ! grep -qF 'last seen: busy: TiWorker.exe' "$tmp/out" ||
   ! grep -qF 'probe timed out' "$tmp/out" ||
   grep -Eq '^Quiet after|no answer over SSH|no usable answer' "$tmp/out"; then
  echo "FAIL: busy-then-stall did not preserve busy detail and bound timeout (rc=$rc, elapsed=${elapsed}s)" >&2
  cat "$tmp/out" >&2
  exit 1
fi
assert_quiet_tmp_empty "busy-then-stall"

# Repeated slow probes share one overall budget and do not launch after expiry.
start=$SECONDS
printf '%s\n' 'slow-busy' > "$LAB_PLAN"
: > "$LAB_TRACE"
: > "$LAB_PLAN.pid"
rc=0
TMPDIR="$quiet_tmp" OWNRMM_LAB_QUIET_HOLD_S=1 OWNRMM_LAB_QUIET_TIMEOUT_S=2 \
  ./scripts/lab-windows.sh wait-quiet guest > "$tmp/out" 2>&1 || rc=$?
elapsed=$((SECONDS - start))
if [[ $rc != 1 || $elapsed -ge 6 || "$(grep -c look "$LAB_TRACE")" -gt 2 || ! -s "$LAB_PLAN.pid" ]] ||
   kill -0 "$(cat "$LAB_PLAN.pid")" 2>/dev/null ||
   ! grep -qF 'last seen: busy: setup.exe' "$tmp/out" ||
   grep -q '^Quiet after' "$tmp/out"; then
  echo "FAIL: repeated probes exceeded shared budget (rc=$rc, elapsed=${elapsed}s, looks=$(grep -c look "$LAB_TRACE"))" >&2
  cat "$tmp/out" >&2
  exit 1
fi
assert_quiet_tmp_empty "repeated-probes"

# Interrupting wait-quiet stops the active probe and cleans its temporary file.
printf '%s\n' 'stall' > "$LAB_PLAN"
: > "$LAB_TRACE"
: > "$LAB_PLAN.pid"
TMPDIR="$quiet_tmp" OWNRMM_LAB_QUIET_HOLD_S=1 OWNRMM_LAB_QUIET_TIMEOUT_S=20 \
  ./scripts/lab-windows.sh wait-quiet guest > "$tmp/out" 2>&1 &
wait_pid=$!
tries=0
while [[ ! -s "$LAB_PLAN.pid" ]] && (( tries < 100 )); do
  LC_NUMERIC=C sleep 0.05
  tries=$((tries + 1))
done
[[ -s "$LAB_PLAN.pid" ]] || { kill -KILL "$wait_pid" 2>/dev/null || true; echo "FAIL: stalled probe did not start" >&2; exit 1; }
kill -TERM "$wait_pid" 2>/dev/null || true
rc=0
wait "$wait_pid" || rc=$?
if [[ $rc -eq 0 ]] || kill -0 "$(cat "$LAB_PLAN.pid")" 2>/dev/null; then
  echo "FAIL: interrupted wait-quiet left probe running or exited 0 (rc=$rc)" >&2
  exit 1
fi
assert_quiet_tmp_empty "interrupted wait-quiet"

# A reset waits, and fails with the wait. --no-wait never looks.
printf '%s\n' 'quiet processor 0%' > "$LAB_PLAN"
OWNRMM_LAB_QUIET_TIMEOUT_S=20 wait_case 0 'Quiet after' reset host 'Example VM' 'Clean checkpoint' guest
printf '%s\n' 'busy: TiWorker.exe' > "$LAB_PLAN"
wait_case 1 'was not quiet' reset host 'Example VM' 'Clean checkpoint' guest
wait_case 0 'Not waiting' reset --no-wait host 'Example VM' 'Clean checkpoint' guest
if [[ "$(cat "$LAB_TRACE")" != $'other\nother\nother' ]]; then
  echo "FAIL: --no-wait looked at the VM, or skipped a step" >&2
  exit 1
fi

# Fetch staging, sentinel preservation, and exact reporting.
cat > "$tmp/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$LAB_TRACE"
dir=""
args=("$@")
i=0
while (( i < ${#args[@]} )); do
  if [[ "${args[$i]}" == "--dir" ]]; then
    dir="${args[$((i + 1))]}"
    break
  fi
  i=$((i + 1))
done
case "${LAB_GH_MODE:-fail}" in
  fail)
    [[ -z "$dir" ]] || printf 'partial-bytes' > "$dir/partial.exe"
    exit 12
    ;;
  empty)
    exit 0
    ;;
  subdir-only)
    mkdir -p "$dir/nested"
    printf 'nested-only' > "$dir/nested/file.txt"
    exit 0
    ;;
  missing-exe)
    printf 'unrelated-download' > "$dir/other.bin"
    exit 0
    ;;
  default-ok)
    printf 'fresh-agent' > "$dir/ownrmm-agent.exe"
    exit 0
    ;;
  msi-ok)
    printf 'new-msi-bytes' > "$dir/ownrmm-agent-x64.msi"
    printf 'new-install-ps1' > "$dir/install-agent.ps1"
    exit 0
    ;;
  stall)
    echo "$$" > "$LAB_GH_PID_FILE"
    [[ -z "$dir" ]] || printf 'in-flight' > "$dir/in-flight.exe"
    exec sleep 7
    ;;
  *)
    echo "unexpected LAB_GH_MODE=${LAB_GH_MODE:-}" >&2
    exit 99
    ;;
esac
STUB
chmod +x "$tmp/gh"

assert_file_content() {
  local path="$1" expected="$2" label="$3"
  if [[ ! -f "$path" ]]; then
    echo "FAIL: missing file $path ($label)" >&2
    exit 1
  fi
  local actual
  actual="$(cat "$path")"
  if [[ "$actual" != "$expected" ]]; then
    echo "FAIL: unexpected content in $path ($label): got '$actual', want '$expected'" >&2
    exit 1
  fi
}

assert_no_fetch_staging() {
  local dir="$1" label="$2" leftover
  leftover="$(find "$dir" -maxdepth 1 -name '.fetch.*' -print)"
  if [[ -n "$leftover" ]]; then
    echo "FAIL: lingering .fetch.* staging directory after ${label}: ${leftover}" >&2
    exit 1
  fi
}

test_sha256() {
  local file="$1"
  if command -v shasum > /dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    sha256sum "$file" | awk '{print $1}'
  fi
}

: > "$LAB_TRACE"
./scripts/lab-windows.sh fetch --help > /dev/null
[[ ! -s "$LAB_TRACE" ]] || { echo "FAIL: fetch --help invoked gh" >&2; exit 1; }

fetch_out="$tmp/fetch-out"
default_dest="$fetch_out/run-42"
mkdir -p "$default_dest"
printf 'prior-agent' > "$default_dest/ownrmm-agent.exe"
printf 'other-exe'   > "$default_dest/other.exe"
printf 'extra-msi'   > "$default_dest/extra.msi"
printf 'notes-ps1'   > "$default_dest/notes.ps1"
printf 'tool-cs'     > "$default_dest/tool.cs"
printf 'keep-me'     > "$default_dest/readme.txt"

assert_default_sentinels_intact() {
  local label="$1" expected_agent="$2"
  assert_file_content "$default_dest/ownrmm-agent.exe" "$expected_agent" "$label"
  assert_file_content "$default_dest/other.exe"        'other-exe'       "$label"
  assert_file_content "$default_dest/extra.msi"        'extra-msi'       "$label"
  assert_file_content "$default_dest/notes.ps1"        'notes-ps1'       "$label"
  assert_file_content "$default_dest/tool.cs"          'tool-cs'         "$label"
  assert_file_content "$default_dest/readme.txt"       'keep-me'         "$label"
  assert_no_fetch_staging "$default_dest" "$label"
}

# 1. Failed gh download preserves existing matching and unrelated sentinels and leaves no staging dir.
rc=0
LAB_GH_MODE=fail ./scripts/lab-windows.sh fetch --run 42 --out "$fetch_out" > "$tmp/out" 2>&1 || rc=$?
if [[ $rc != 12 ]]; then
  echo "FAIL: expected exit 12 on failed gh download, got $rc" >&2
  cat "$tmp/out" >&2
  exit 1
fi
[[ ! -e "$default_dest/partial.exe" ]] || { echo "FAIL: partial file leaked into dest on failed fetch" >&2; exit 1; }
assert_default_sentinels_intact "failed gh download" "prior-agent"

# 2. Empty and invalid default-artifact downloads preserve sentinels and leave no staging dir.
for mode in empty missing-exe; do
  rc=0
  LAB_GH_MODE="$mode" ./scripts/lab-windows.sh fetch --run 42 --out "$fetch_out" > "$tmp/out" 2>&1 || rc=$?
  if [[ $rc != 1 ]] || ! grep -qF 'expected executable not found' "$tmp/out"; then
    echo "FAIL: expected exit 1 and missing-executable error for mode=$mode, got $rc" >&2
    cat "$tmp/out" >&2
    exit 1
  fi
  [[ ! -e "$default_dest/other.bin" ]] || { echo "FAIL: unvalidated file leaked into dest ($mode)" >&2; exit 1; }
  assert_default_sentinels_intact "invalid default download ($mode)" "prior-agent"
done

# 3. Successful default-artifact download replaces only fetched file and reports only it.
rc=0
LAB_GH_MODE=default-ok ./scripts/lab-windows.sh fetch --run 42 --out "$fetch_out" > "$tmp/out" 2>&1 || rc=$?
if [[ $rc != 0 ]]; then
  echo "FAIL: expected exit 0 on default-ok fetch, got $rc" >&2
  cat "$tmp/out" >&2
  exit 1
fi
assert_default_sentinels_intact "default-ok fetch" "fresh-agent"
agent_sha="$(test_sha256 "$default_dest/ownrmm-agent.exe")"
grep -qxF 'run_id=42' "$tmp/out" || { echo "FAIL: missing run_id in fetch output" >&2; cat "$tmp/out" >&2; exit 1; }
grep -qxF 'artifact=ownrmm-agent-x86_64-pc-windows-msvc-windows-latest' "$tmp/out" || { echo "FAIL: missing artifact in fetch output" >&2; cat "$tmp/out" >&2; exit 1; }
grep -qxF "path=${default_dest}/ownrmm-agent.exe" "$tmp/out" || { echo "FAIL: missing fetched agent path in output" >&2; cat "$tmp/out" >&2; exit 1; }
grep -qxF 'size_bytes=11' "$tmp/out" || { echo "FAIL: wrong size_bytes in default-ok output" >&2; cat "$tmp/out" >&2; exit 1; }
grep -qxF "sha256=${agent_sha}" "$tmp/out" || { echo "FAIL: wrong sha256 in default-ok output" >&2; cat "$tmp/out" >&2; exit 1; }
[[ "$(grep -c '^path=' "$tmp/out")" -eq 1 ]] || { echo "FAIL: expected exactly 1 path= line in default-ok output" >&2; cat "$tmp/out" >&2; exit 1; }
for sentinel in other.exe extra.msi notes.ps1 tool.cs readme.txt; do
  if grep -qF "$sentinel" "$tmp/out"; then
    echo "FAIL: unrelated sentinel $sentinel reported in default-ok fetch output" >&2
    cat "$tmp/out" >&2
    exit 1
  fi
done

# 4. Named --artifact empty/subdir-only download preserves sentinels and fails cleanly.
msi_artifact="ownrmm-agent-msi-x86_64-pc-windows-msvc"
msi_dest="$fetch_out/run-42/$msi_artifact"
mkdir -p "$msi_dest"
printf 'old-msi'        > "$msi_dest/ownrmm-agent-x64.msi"
printf 'local-script'   > "$msi_dest/local.ps1"
printf 'keep-unrelated' > "$msi_dest/unrelated.txt"

for mode in empty subdir-only; do
  rc=0
  LAB_GH_MODE="$mode" ./scripts/lab-windows.sh fetch --run 42 --out "$fetch_out" --artifact "$msi_artifact" > "$tmp/out" 2>&1 || rc=$?
  if [[ $rc != 1 ]] || ! grep -qF "the artifact holds no file: ${msi_artifact}" "$tmp/out"; then
    echo "FAIL: expected exit 1 and no-file error for named artifact ($mode), got $rc" >&2
    cat "$tmp/out" >&2
    exit 1
  fi
  assert_file_content "$msi_dest/ownrmm-agent-x64.msi" 'old-msi'        "named empty ($mode)"
  assert_file_content "$msi_dest/local.ps1"            'local-script'   "named empty ($mode)"
  assert_file_content "$msi_dest/unrelated.txt"        'keep-unrelated' "named empty ($mode)"
  assert_no_fetch_staging "$msi_dest" "named empty ($mode)"
done

# 5. Successful named --artifact bundle replaces matching file, keeps sentinels, reports only fetched files.
rc=0
LAB_GH_MODE=msi-ok ./scripts/lab-windows.sh fetch --run 42 --out "$fetch_out" --artifact "$msi_artifact" > "$tmp/out" 2>&1 || rc=$?
if [[ $rc != 0 ]]; then
  echo "FAIL: expected exit 0 on msi-ok fetch, got $rc" >&2
  cat "$tmp/out" >&2
  exit 1
fi
assert_file_content "$msi_dest/ownrmm-agent-x64.msi" 'new-msi-bytes'   "msi-ok"
assert_file_content "$msi_dest/install-agent.ps1"    'new-install-ps1' "msi-ok"
assert_file_content "$msi_dest/local.ps1"            'local-script'    "msi-ok"
assert_file_content "$msi_dest/unrelated.txt"        'keep-unrelated'  "msi-ok"
assert_no_fetch_staging "$msi_dest" "msi-ok"
msi_sha="$(test_sha256 "$msi_dest/ownrmm-agent-x64.msi")"
ps1_sha="$(test_sha256 "$msi_dest/install-agent.ps1")"
grep -qxF "artifact=${msi_artifact}" "$tmp/out" || { echo "FAIL: missing artifact name in msi-ok output" >&2; cat "$tmp/out" >&2; exit 1; }
grep -qxF "path=${msi_dest}/ownrmm-agent-x64.msi" "$tmp/out" || { echo "FAIL: missing msi path in output" >&2; cat "$tmp/out" >&2; exit 1; }
grep -qxF "sha256=${msi_sha}" "$tmp/out" || { echo "FAIL: missing msi sha256 in output" >&2; cat "$tmp/out" >&2; exit 1; }
grep -qxF "path=${msi_dest}/install-agent.ps1" "$tmp/out" || { echo "FAIL: missing ps1 path in output" >&2; cat "$tmp/out" >&2; exit 1; }
grep -qxF "sha256=${ps1_sha}" "$tmp/out" || { echo "FAIL: missing ps1 sha256 in output" >&2; cat "$tmp/out" >&2; exit 1; }
[[ "$(grep -c '^path=' "$tmp/out")" -eq 2 ]] || { echo "FAIL: expected exactly 2 path= lines in msi-ok output" >&2; cat "$tmp/out" >&2; exit 1; }
for sentinel in local.ps1 unrelated.txt; do
  if grep -qF "$sentinel" "$tmp/out"; then
    echo "FAIL: unrelated sentinel $sentinel reported in msi-ok fetch output" >&2
    cat "$tmp/out" >&2
    exit 1
  fi
done

# 6. Interrupting fetch stops gh, preserves sentinels, and removes the staging directory.
export LAB_GH_PID_FILE="$tmp/gh.pid"
: > "$LAB_GH_PID_FILE"
LAB_GH_MODE=stall ./scripts/lab-windows.sh fetch --run 42 --out "$fetch_out" > "$tmp/out" 2>&1 &
fetch_pid=$!
tries=0
while [[ ! -s "$LAB_GH_PID_FILE" ]] && (( tries < 100 )); do
  LC_NUMERIC=C sleep 0.05
  tries=$((tries + 1))
done
[[ -s "$LAB_GH_PID_FILE" ]] || { kill -KILL "$fetch_pid" 2>/dev/null || true; echo "FAIL: stalled gh stub did not start" >&2; exit 1; }
kill -TERM "$fetch_pid" 2>/dev/null || true
rc=0
wait "$fetch_pid" || rc=$?
if [[ $rc -eq 0 ]] || kill -0 "$(cat "$LAB_GH_PID_FILE")" 2>/dev/null; then
  echo "FAIL: interrupted fetch left gh running or exited 0 (rc=$rc)" >&2
  exit 1
fi
[[ ! -e "$default_dest/in-flight.exe" ]] || { echo "FAIL: in-flight file leaked into dest on signal" >&2; exit 1; }
assert_default_sentinels_intact "interrupted fetch" "fresh-agent"

echo "Lab argument, fetch and wait checks passed."
