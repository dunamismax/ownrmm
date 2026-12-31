#!/usr/bin/env bash
# Offline: proves that compare-release.sh passes a release that is what the
# source gives, and refuses each one that is not (TM-46, PK-39, PK-46). The hosts of the
# source are two folders, and gh, ssh and scp are stand-ins.
set -euo pipefail

cd "$(dirname "$0")/.."
here="$PWD"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export WORLD="$tmp/world" PATH="$tmp/bin:$PATH"
mkdir -p "$tmp/bin" "$WORLD/ci" "$WORLD/pc" "$tmp/repo/scripts"
A=1111111111111111 B=2222222222222222
files=(ownrmm-agent.exe ownrmm-agent.THIRD-PARTY-NOTICES.txt ownrmm-agent-x64.msi install-agent.ps1 write-input.ps1 make-transform.ps1 Msi.cs ownrmm-cli.exe ownrmm-cli.THIRD-PARTY-NOTICES.txt)
NOTICE="$(sed -n 's/^NOTICE="\(.*\)"$/\1/p' scripts/agent-trusts-no-dev-key.sh)"
[[ -n "$NOTICE" ]]

cat > "$tmp/bin/gh" << 'STUB'
#!/usr/bin/env bash
if [[ "$1 $2" == "run list" ]]; then cat "$WORLD/run"; exit 0; fi
if [[ "$1" == api ]]; then
  # Run 41 built only the package.
  echo ownrmm-agent-msi-x86_64-pc-windows-msvc
  if [[ "$2" == *"/runs/42/"* ]]; then
    echo ownrmm-agent-x86_64-pc-windows-msvc-windows-latest
    echo ownrmm-cli-x86_64-pc-windows-msvc
  fi
  exit 0
fi
[[ ! -e "$WORLD/download-fails" ]] || exit 4
while [[ $# -gt 0 ]]; do
  case "$1" in --name) name="$2"; shift ;; --dir) dir="$2"; shift ;; esac
  shift
done
[[ "$name" == *-msi-* ]] && files=(ownrmm-agent-x64.msi install-agent.ps1 write-input.ps1 make-transform.ps1 Msi.cs)
[[ "$name" == ownrmm-agent-x86_64-pc-windows-msvc-windows-latest ]] && files=(ownrmm-agent.exe ownrmm-agent.THIRD-PARTY-NOTICES.txt)
[[ "$name" == ownrmm-cli-* ]] && files=(ownrmm-cli.exe ownrmm-cli.THIRD-PARTY-NOTICES.txt)
for file in "${files[@]}"; do
  # A successful download can still lack a required file.
  [[ -e "$WORLD/ci/$file" || -L "$WORLD/ci/$file" ]] || continue
  if [[ -L "$WORLD/ci/$file" ]]; then
    cp -P "$WORLD/ci/$file" "$dir/$file"
  else
    cp "$WORLD/ci/$file" "$dir/$file"
  fi
done
if [[ "$name" == *-msi-* && -e "$WORLD/extra" ]]; then cp "$WORLD/extra" "$dir/.unexpected"; fi
STUB
cat > "$tmp/bin/ssh" << 'STUB'
#!/usr/bin/env bash
last="${!#}"
sent="$(printf '%s' "${last##* }" | base64 -d | iconv -f UTF-16LE -t UTF-8)"
if [[ "$sent" == *build-release.ps1* ]]; then
  [[ ! -e "$WORLD/build-fails" ]] || exit 1
  (cd "$WORLD/pc" && for file in *; do echo "release file $(shasum -a 256 "$file" | cut -d' ' -f1)  $file"; done)
  cat "$WORLD/said"
fi
STUB
cat > "$tmp/bin/scp" << 'STUB'
#!/usr/bin/env bash
from="${*: -2:1}" to="${*: -1}"
[[ "$to" != *:* ]] || exit 0
[[ ! -e "$WORLD/copy-fails" ]] || exit 3
cp "$WORLD/pc/${from##*/}" "$to" || exit 1
if [[ -e "$WORLD/changes-on-the-way" ]]; then echo x >> "$to"; fi
STUB
chmod +x "$tmp/bin/"*

for helper in scripts/{ci-agent-build,ci-cli-build,compare-release}.sh scripts/{agent-build,build-release}.ps1; do
  if grep -iq -- '-ExecutionPolicy' "$helper"; then
    echo "FAIL: $helper must respect PowerShell policy" >&2
    exit 1
  fi
done
cp scripts/compare-release.sh scripts/agent-trusts-no-dev-key.sh scripts/check-binary-hygiene.sh "$tmp/repo/scripts/"
g() { git -C "$tmp/repo" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false "$@"; }
g init -q -b main
main="$tmp/repo/crates/ownrmm-agent/src/main.rs"
mkdir -p "$(dirname "$main")"
echo 'const AGENT_VERSION: Version = Version::new(1, 4, 0);' > "$main"
echo artifacts > "$tmp/repo/.gitignore"
g add . && g commit -qm one
for host in one two; do git clone -q --bare "$tmp/repo" "$tmp/$host.git"; done
g remote add origin "$tmp/one.git"
g remote set-url --add --push origin "$tmp/one.git"
g remote set-url --add --push origin "$tmp/two.git"
commit="$(g rev-parse HEAD)"
# Only the named commit counts, even with a different working copy.
echo 'const AGENT_VERSION: Version = Version::new(2, 0, 0);' > "$main"

fresh() {
  local file
  rm -rf "$tmp/repo/artifacts" "$WORLD"
  mkdir -p "$WORLD/ci" "$WORLD/pc"
  for file in "${files[@]}"; do
    echo "what the source gives for $file" | tee "$WORLD/ci/$file" > "$WORLD/pc/$file"
  done
  printf '41\n42\n' > "$WORLD/run"
  printf 'release version 1.4.0\nrelease trusted release keys: 2 %s %s\n' "$A" "$B" > "$WORLD/said"
}
run() { (cd "$tmp/repo" && ./scripts/compare-release.sh "$@") > "$tmp/out" 2>&1; }
passes() {
  local words="$1"
  shift
  if ! run "$@" || ! grep -qF -- "$words" "$tmp/out"; then
    cat "$tmp/out"
    echo "FAIL: refused, or without '$words'" >&2
    exit 1
  fi
  echo "ok    $words"
}
refuses() {
  local words="$1"
  shift
  local code=0
  run "$@" || code=$?
  if [[ "$code" != 1 ]]; then cat "$tmp/out"; echo "FAIL: ended with $code, and should say '$words'" >&2; exit 1; fi
  if ! grep -qF -- "$words" "$tmp/out" || ! grep -qx "SIGN NOTHING." "$tmp/out" || grep -q "ALL THE SAME" "$tmp/out"; then
    cat "$tmp/out"
    echo "FAIL: refused without '$words'" >&2
    exit 1
  fi
  echo "ok    refused: $words"
}

fresh
passes "ALL THE SAME, and the program trusts your keys" --keys "$B,$A" "$commit" pc
# The sum of the list is the one of what the tool will sign.
{
  echo "# OwnRMM 1.4.0"
  cd "$WORLD/pc"
  shasum -a 256 install-agent.ps1 make-transform.ps1 Msi.cs ownrmm-agent-x64.msi ownrmm-agent.exe ownrmm-agent.THIRD-PARTY-NOTICES.txt ownrmm-cli.exe ownrmm-cli.THIRD-PARTY-NOTICES.txt write-input.ps1
  cd "$here"
} > "$tmp/list"
grep -qF "SHA-256 of the list     $(shasum -a 256 "$tmp/list" | cut -d' ' -f1)" "$tmp/out"
refuses "is there already" --keys "$A,$B" "$commit" pc
fresh
passes "REHEARSAL" --rehearsal "$commit" pc

# Command substitution drops trailing newlines, even from empty duplicate fields.
fresh
printf 'release version %s\n' '' >> "$WORLD/said"
refuses "not a single X.Y.Z line" --keys "$A,$B" "$commit" pc
fresh
printf 'release trusted release keys: %s\n' '' >> "$WORLD/said"
refuses "multiple trusted release key lines" --keys "$A,$B" "$commit" pc
fresh
printf 'release version 2.0.0\nrelease trusted release keys: 2 %s %s\n' "$A" "$B" > "$WORLD/said"
refuses "version differs from the reviewed commit" --keys "$A,$B" "$commit" pc
fresh
echo "extra" > "$WORLD/extra"
refuses "unexpected CI file" --keys "$A,$B" "$commit" pc
fresh
echo "extra" > "$WORLD/pc/unexpected"
refuses "independent build inventory" --keys "$A,$B" "$commit" pc

for file in "${files[@]}"; do
  echo "Checking changed and missing copies of $file"
  fresh
  echo "one more line" >> "$WORLD/ci/$file"
  refuses "CI's files are not what the source gives" --keys "$A,$B" "$commit" pc
  grep -q "^DIFFERENT .* $file$" "$tmp/out"
  fresh
  echo "one more line" >> "$WORLD/ci/$file"
  refuses "CI's files are not what the source gives" --rehearsal "$commit" pc
  fresh
  rm "$WORLD/ci/$file"
  refuses "$file is missing" --keys "$A,$B" "$commit" pc
  fresh
  rm "$WORLD/pc/$file"
  refuses "cannot retrieve $file" --keys "$A,$B" "$commit" pc
done
fresh
touch "$WORLD/changes-on-the-way"
refuses "changed on its way" --keys "$A,$B" "$commit" pc

for said in "0" "1 $A" "2 $A 3333333333333333" "3 $A $B 3333333333333333" "1 $A $B" "2 $A $B unknown"; do
  fresh
  printf 'release version 1.4.0\nrelease trusted release keys: %s\n' "$said" > "$WORLD/said"
  refuses "exactly the keys of your paper" --keys "$A,$B" "$commit" pc
done
fresh
echo "release version 1.4.0" > "$WORLD/said"
refuses "does not say its version and its keys" --keys "$A,$B" "$commit" pc
fresh
echo "$NOTICE" | tee -a "$WORLD/ci/ownrmm-agent.exe" >> "$WORLD/pc/ownrmm-agent.exe"
refuses "for a lab" --keys "$A,$B" "$commit" pc

# SR-041 & SR-001: symlinked CI artifact, malformed/multi-line version, and binary-hygiene violation.
fresh
mv "$WORLD/ci/ownrmm-agent.exe" "$WORLD/ci/ownrmm-agent.real"
ln -s "$WORLD/ci/ownrmm-agent.real" "$WORLD/ci/ownrmm-agent.exe"
refuses "missing or not a regular file" --keys "$A,$B" "$commit" pc

fresh
printf 'release version 1.4.0\nrelease version 1.4.1\nrelease trusted release keys: 2 %s %s\n' "$A" "$B" > "$WORLD/said"
refuses "not a single X.Y.Z line" --keys "$A,$B" "$commit" pc

fresh
printf 'release version 1.4.0-rc1\nrelease trusted release keys: 2 %s %s\n' "$A" "$B" > "$WORLD/said"
refuses "not a single X.Y.Z line" --keys "$A,$B" "$commit" pc

fresh
printf 'ownrmm-enroll-v1.%s\n' "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop0" | tee -a "$WORLD/ci/ownrmm-agent.exe" >> "$WORLD/pc/ownrmm-agent.exe"
refuses "ownrmm-agent.exe failed binary hygiene scan" --keys "$A,$B" "$commit" pc

fresh
printf 'ownrmm-enroll-v1.%s\n' "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop0" | tee -a "$WORLD/ci/ownrmm-cli.exe" >> "$WORLD/pc/ownrmm-cli.exe"
refuses "ownrmm-cli.exe failed binary hygiene scan" --keys "$A,$B" "$commit" pc

fresh
: > "$WORLD/run"
refuses "no run of this commit that passed" --keys "$A,$B" "$commit" pc
fresh
echo 41 > "$WORLD/run"
refuses "no run of this commit has all the files" --keys "$A,$B" "$commit" pc
for trouble in download-fails copy-fails; do
  fresh
  touch "$WORLD/$trouble"
  refuses "" --keys "$A,$B" "$commit" pc
done
fresh
touch "$WORLD/build-fails"
refuses "the build on pc failed" --keys "$A,$B" "$commit" pc
fresh
refuses "--keys takes" --keys "" "$commit" pc
refuses "--keys takes" --keys "$A,xyz" "$commit" pc
refuses "a key is named twice" --keys "$A,$A" "$commit" pc
fresh
refuses "whole identifier" --keys "$A" HEAD pc
refuses "no SSH alias" --keys "$A" "$commit" -oProxyCommand=bad
refuses "does not have" --keys "$A" "${commit//[0-9]/0}" pc
refuses "usage" "$commit" pc

# A commit that only this checkout has, and one that only one host has.
echo two > "$tmp/repo/two" && g add two && g commit -qm two
later="$(g rev-parse HEAD)"
refuses "is not on main" --keys "$A,$B" "$later" pc
g push -q "$tmp/two.git" main
refuses "different commits on main" --keys "$A,$B" "$commit" pc
echo 'const AGENT_VERSION: Version = Version::new(1, 4, 0);' >> "$main"
g add crates && g commit -qm ambiguous
for host in one two; do g push -q "$tmp/$host.git" main; done
fresh
refuses "one agent version" --keys "$A,$B" "$(g rev-parse HEAD)" pc
# One host alone, also when it is named twice.
g remote set-url --delete --push origin "$tmp/two.git"
refuses "pushes to 1 address" --keys "$A,$B" "$commit" pc
g remote set-url --add --push origin "$tmp/one.git"
refuses "pushes to 1 address" --keys "$A,$B" "$commit" pc
g config --unset-all remote.origin.pushurl
g remote set-url --add --push origin "$tmp/one.git"
g remote set-url --add --push origin "$tmp/gone.git"
refuses "" --keys "$A,$B" "$commit" pc
cd "$here"
echo "compare-release.sh: every case holds"
