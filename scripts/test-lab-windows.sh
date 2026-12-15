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
echo "Lab argument checks passed."
