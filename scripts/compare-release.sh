#!/usr/bin/env bash
set -euo pipefail

# Says whether what CI built is what the source says, before the owner signs it
# (TM-46; docs/release-signing.md). It builds the same commit a second time, on
# a Windows PC of the owner's, and compares every file of the release byte by
# byte.
#
#   scripts/compare-release.sh --keys ID,ID COMMIT SSH-ALIAS
#   scripts/compare-release.sh --rehearsal COMMIT SSH-ALIAS
#
# --keys has the identifiers of the release keys, from the owner's paper: the
# program has to trust exactly those. --rehearsal is for a build that trusts no
# key yet. It never says that anything may be signed.
#
# COMMIT is the whole identifier of a commit that somebody has reviewed in this
# checkout. SSH-ALIAS is a PC with PowerShell and the tools of
# scripts/agent-build.ps1.
#
# The files land in artifacts/release-COMMIT/own (that PC's) and .../ci (CI's).
# It exits 0 if all are the same, and 1 for everything else, and then its last
# words are SIGN NOTHING.
#
# It cannot protect from the computer that it runs on: that one hands out the
# source and says the result. So the guide has the owner look at CI's sums on
# another device as well.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
REPO="${OWNRMM_RELEASE_REPO:-dunamismax/ownrmm}"
agent_files=(ownrmm-agent.exe ownrmm-agent.THIRD-PARTY-NOTICES.txt)
msi_files=(ownrmm-agent-x64.msi install-agent.ps1 write-input.ps1 make-transform.ps1 Msi.cs)
cli_files=(ownrmm-cli.exe ownrmm-cli.THIRD-PARTY-NOTICES.txt)
FILES=("${agent_files[@]}" "${msi_files[@]}" "${cli_files[@]}")

fail() {
  echo "ERROR: $*" >&2
  exit 1
}
good=no
ended() {
  [[ "$good" == yes ]] && exit 0
  echo "SIGN NOTHING." >&2
  exit 1
}
trap ended EXIT
usage() { fail "usage: $0 --keys ID,ID COMMIT SSH-ALIAS, or $0 --rehearsal COMMIT SSH-ALIAS"; }

keys="" rehearsal=no
case "${1:-}" in
  --keys)
    keys="${2:-}"
    [[ "$keys" =~ ^[0-9a-f]{16}(,[0-9a-f]{16}){0,2}$ ]] || fail "--keys takes one to three identifiers of 16 characters from 0-9 and a-f, with commas"
    [[ -z "$(tr ',' '\n' <<< "$keys" | sort | uniq -d)" ]] || fail "a key is named twice"
    shift 2
    ;;
  --rehearsal) rehearsal=yes; shift ;;
  *) usage ;;
esac
[[ $# -eq 2 ]] || usage
commit="$1" pc="$2"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "COMMIT has to be the whole identifier, 40 characters: git rev-parse HEAD"
[[ "$pc" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail "$pc is no SSH alias"
git cat-file -e "$commit^{commit}" 2> /dev/null || fail "this checkout does not have $commit"

# Whoever takes over one of the two hosts of the source can put a commit there.
# So both have to have this one, and the same newest one.
heads="" hosts=0
urls="$(git remote get-url --push --all origin | sort -u)"
while read -r url; do
  head="$(git ls-remote "$url" refs/heads/main | cut -f1)"
  [[ "$head" =~ ^[0-9a-f]{40}$ ]] || fail "$url does not say what its main is"
  [[ -z "$heads" || "$heads" == "$head" ]] || fail "the two hosts of the source have different commits on main: $heads and $head"
  heads="$head"
  hosts=$((hosts + 1))
done <<< "$urls"
[[ "$hosts" -ge 2 ]] || fail "origin pushes to $hosts address, and the source has to be at two hosts that agree"
git cat-file -e "$heads^{commit}" 2> /dev/null || fail "this checkout does not have the newest commit of main: git fetch origin"
git merge-base --is-ancestor "$commit" "$heads" || fail "$commit is not on main"
echo "The source: $commit, on main at $hosts hosts, which agree."

# PK-46. Use the same declaration as CI's upgrade fixture, at the reviewed
# revision even if the checkout has moved on. Refuse a changed format.
source_version="$(git show "$commit:crates/ownrmm-agent/src/main.rs" |
  sed -En '/const[[:space:]]+AGENT_VERSION[[:space:]]*:/ {
    s/^const AGENT_VERSION: Version = Version::new\(([0-9]+), ([0-9]+), ([0-9]+)\);$/\1.\2.\3/
    p
  }')"
[[ "$source_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "expected one agent version in the reviewed commit"

out="artifacts/release-$commit"
[[ ! -e "$out" ]] || fail "$out is there already: move it away"
mkdir -p "$out/own" "$out/ci"

# A run that a commit began builds only what the commit can have changed. One
# that somebody starts by hand builds everything.
artifacts=(ownrmm-agent-x86_64-pc-windows-msvc-windows-latest ownrmm-agent-msi-x86_64-pc-windows-msvc ownrmm-cli-x86_64-pc-windows-msvc)
again="start one with: gh workflow run ci.yml --ref main"
# The whole list, and the choice here: GitHub's own list by status can lag (Q-80).
runs="$(gh run list --repo "$REPO" --workflow ci.yml --commit "$commit" --json databaseId,conclusion --jq '.[] | select(.conclusion == "success") | .databaseId')"
[[ "$runs" =~ ^[0-9]+ ]] || fail "CI has no run of this commit that passed. If this is the newest commit, $again"
run=""
for one in $runs; do
  names="$(gh api "repos/$REPO/actions/runs/$one/artifacts?per_page=100" --jq '.artifacts[] | select(.expired | not) | .name')"
  all=yes
  for name in "${artifacts[@]}"; do grep -qxF "$name" <<< "$names" || all=no; done
  if [[ "$all" == yes ]]; then run="$one"; break; fi
done
[[ -n "$run" ]] || fail "no run of this commit has all the files. It did not build them, or they are older than 7 days. If this is the newest commit, $again"
# Keep downloads separate until checked. One archive must never supply a
# missing file from another. Match the spelling even on case-insensitive disks.
download() {
  local artifact="$1" dir="$out/download" entry file
  shift
  mkdir "$dir"
  gh run download "$run" --repo "$REPO" --name "$artifact" --dir "$dir" || fail "CI run $run does not give $artifact"
  shopt -s dotglob nullglob
  for entry in "$dir"/*; do
    for file in "$@"; do
      if [[ "$entry" == "$dir/$file" ]]; then
        [[ -f "$entry" && ! -L "$entry" && -s "$entry" ]] || fail "$file is missing or not a regular file in CI"
        mv "$entry" "$out/ci/$file"
        continue 2
      fi
    done
    fail "unexpected CI file in $artifact"
  done
  shopt -u dotglob nullglob
  for file in "$@"; do [[ -f "$out/ci/$file" ]] || fail "$file is missing from $artifact"; done
  rmdir "$dir"
}
download "${artifacts[0]}" "${agent_files[@]}"
download "${artifacts[1]}" "${msi_files[@]}"
download "${artifacts[2]}" "${cli_files[@]}"
echo "CI's files: run $run."

# The PC gets the source from this checkout, not from the hosts.
git archive --format=tar.gz -o "$out/source.tar.gz" "$commit"
there="OwnRMMRelease-${commit:0:12}-$(date +%Y%m%d%H%M%S)"
on_pc() {
  local encoded
  encoded="$(printf '%s' "\$ProgressPreference='SilentlyContinue'; \$ErrorActionPreference='Stop'; $1" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"
  ssh -n -o BatchMode=yes "$pc" "powershell -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand $encoded" | tr -d '\r'
}
on_pc "if (Test-Path -LiteralPath \"\$HOME\\$there\") { throw 'That folder is there already: $there' }; \$null = mkdir \"\$HOME\\$there\\source\"" \
  || fail "$pc cannot begin"
scp -q -O "$out/source.tar.gz" "$pc:$there/source.tar.gz"
echo "Building the same source on $pc. That takes about 10 minutes."
on_pc "Set-Location \"\$HOME\\$there\"; tar.exe -xzf source.tar.gz -C source; if (\$LASTEXITCODE) { throw 'The source cannot be unpacked.' }; powershell -NoProfile -File source\\scripts\\build-release.ps1 -Out \"\$HOME\\$there\\out\"; if (\$LASTEXITCODE) { throw 'The build failed.' }" \
  > "$out/build.log" 2>&1 || { tail -n 20 "$out/build.log" >&2; fail "the build on $pc failed"; }
for file in "${FILES[@]}"; do
  scp -q -O "$pc:$there/out/$file" "$out/own/$file" || fail "cannot retrieve $file from $pc"
done
[[ "$(grep -c '^release file ' "$out/build.log")" == "${#FILES[@]}" ]] || fail "unexpected independent build inventory"

different=no
for file in "${FILES[@]}"; do
  [[ -f "$out/own/$file" && ! -L "$out/own/$file" && -s "$out/own/$file" \
    && -f "$out/ci/$file" && ! -L "$out/ci/$file" && -s "$out/ci/$file" ]] \
    || fail "$file is missing or not a regular file on one side"
  sum="$(shasum -a 256 "$out/own/$file" | cut -d' ' -f1)"
  # What arrived is what the PC says it built.
  grep -qxF "release file $sum  $file" "$out/build.log" || fail "$file changed on its way from $pc"
  if cmp -s "$out/own/$file" "$out/ci/$file"; then
    echo "same       $sum  $file"
  else
    different=yes
    echo "DIFFERENT  $sum  $file"
    echo "           $(shasum -a 256 "$out/ci/$file" | cut -d' ' -f1)  the same file from CI"
  fi
done

version="$(sed -n 's/^release version //p' "$out/build.log")"
said="$(sed -n 's/^release trusted release keys: //p' "$out/build.log")"
echo "Version: $version. Release keys in the program: ${said:-not said}."
[[ -n "$version" && -n "$said" ]] || fail "the program does not say its version and its keys"
[[ "$(grep -c '^release version ' "$out/build.log")" == 1 && "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "the program's version is not a single X.Y.Z line"
[[ "$version" == "$source_version" ]] || fail "the program's version differs from the reviewed commit"
[[ "$(grep -c '^release trusted release keys: ' "$out/build.log")" == 1 ]] || fail "the program reported multiple trusted release key lines"
[[ "$different" == no ]] || fail "CI's files are not what the source gives. $out/build.log has the sums of the tools, and CI's log has them too"
./scripts/agent-trusts-no-dev-key.sh "$out/own/ownrmm-agent.exe" || fail "the program is for a lab"
./scripts/check-binary-hygiene.sh --program agent "$out/own/ownrmm-agent.exe" || fail "ownrmm-agent.exe failed binary hygiene scan"
./scripts/check-binary-hygiene.sh --program cli "$out/own/ownrmm-cli.exe" || fail "ownrmm-cli.exe failed binary hygiene scan"

on_pc "Remove-Item -LiteralPath \"\$HOME\\$there\" -Recurse -Force" || echo "$there is left over on $pc: delete it." >&2

if [[ "$rehearsal" == yes ]]; then
  echo "REHEARSAL: all files are the same. Nothing here says that they may be signed."
  good=yes
  exit 0
fi
wanted="$(tr ',' '\n' <<< "$keys" | sort)"
[[ "$said" =~ ^[1-3](\ [0-9a-f]{16}){1,3}$ && "${said%% *}" == "$(wc -l <<< "$wanted" | tr -d ' ')" ]] \
  || fail "the program does not trust exactly the keys of your paper"
found="$(tr ' ' '\n' <<< "${said#* }" | sort)"
[[ "$found" == "$wanted" ]] || fail "the program does not trust exactly the keys of your paper"
# The list as 'release sign-files' will show it (UP-42): the names in the order
# of their small letters. Its one sum stands for every file.
list="$(
  echo "# OwnRMM $version"
  for file in "${FILES[@]}"; do
    printf '%s\t%s  %s\n' "$(tr '[:upper:]' '[:lower:]' <<< "$file")" "$(shasum -a 256 "$out/own/$file" | cut -d' ' -f1)" "$file"
  done | LC_ALL=C sort | cut -f2
)"
echo
echo "ALL THE SAME, and the program trusts your keys and no other."
echo "Write these three down:"
echo "  Version                 $version"
echo "  SHA-256 of the program  $(shasum -a 256 "$out/own/ownrmm-agent.exe" | cut -d' ' -f1)"
echo "  SHA-256 of the list     $(printf '%s\n' "$list" | shasum -a 256 | cut -d' ' -f1)"
good=yes
