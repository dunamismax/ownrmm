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
[[ "$line" != fail ]] || exit 255
printf '%s\r\n' "$line"
STUB
export LAB_PLAN="$tmp/plan"
# wait_case <expected exit code> <text expected in the output> <arguments...>
wait_case() {
  local want="$1" text="$2" rc=0
  shift 2
  : > "$LAB_TRACE"
  ./scripts/lab-windows.sh "$@" > "$tmp/out" 2>&1 || rc=$?
  if [[ $rc != "$want" ]] || ! grep -qF -- "$text" "$tmp/out"; then
    echo "FAIL: expected exit $want and '$text' for: $*" >&2
    cat "$tmp/out" >&2
    exit 1
  fi
}
export OWNRMM_LAB_QUIET_HOLD_S=2 OWNRMM_LAB_QUIET_TIMEOUT_S=20
printf '%s\n' 'busy: TiWorker.exe' 'quiet processor 1%' > "$LAB_PLAN"
wait_case 0 'busy: TiWorker.exe' wait-quiet guest
grep -q '^Quiet after' "$tmp/out"
# One quiet look is not enough: the wait starts again after each busy one.
printf '%s\n' 'quiet processor 1%' 'busy: MpCmdRun.exe' 'quiet processor 2%' > "$LAB_PLAN"
wait_case 0 'Quiet after' wait-quiet guest
[[ "$(grep -c look "$LAB_TRACE")" -ge 4 ]] || { echo "FAIL: a busy look did not restart the hold" >&2; exit 1; }
# Only a clear answer counts. It names what is still busy when time is up.
export OWNRMM_LAB_QUIET_HOLD_S=1 OWNRMM_LAB_QUIET_TIMEOUT_S=1
for line in 'busy: setup.exe, processor 40%' fail '' 'quiet' 'not quiet at all'; do
  printf '%s\n' "$line" > "$LAB_PLAN"
  case "$line" in
    busy*) wait_case 1 'last seen: busy: setup.exe' wait-quiet guest ;;
    fail) wait_case 1 'last seen: busy: no answer over SSH' wait-quiet guest ;;
    *) wait_case 1 'last seen: busy: no usable answer' wait-quiet guest ;;
  esac
done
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
echo "Lab argument and wait checks passed."
