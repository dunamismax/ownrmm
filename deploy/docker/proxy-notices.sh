#!/usr/bin/env bash
# TM-61. Run under the same module lock, target and CGO setting as the proxy build.
set -euo pipefail
export LC_ALL=C
modules=$(mktemp)
trap 'rm -f "$modules"' EXIT
go list -mod=readonly -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}} {{.Dir}}{{end}}{{end}}' . |
  sort -u > "$modules"
[[ -s "$modules" ]]
go version
cat "$(go env GOROOT)/LICENSE"
shopt -s nocaseglob nocasematch nullglob
while read -r module directory; do
  printf '\n\n%s\n' "$module"
  found=false
  for file in "$directory"/{LICENSE*,COPYING*,NOTICE*}; do
    [[ -f $file && -s $file ]] || continue
    case "${file##*/}" in
      LICENSE*|COPYING*) found=true ;;
    esac
    printf '\n%s\n' "${file##*/}"
    cat "$file"
  done
  "$found" || { echo "Missing license for $module" >&2; exit 1; }
done < "$modules"
