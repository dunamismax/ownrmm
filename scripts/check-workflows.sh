#!/usr/bin/env bash
set -euo pipefail

# Checks the rules the GitHub Actions workflows keep (AGENTS.md section 11:
# CI is part of the attack surface), which actionlint does not check:
#
#   1. Every action is pinned to a full commit id, with its release named in a
#      comment on the same line. A tag or a branch can be moved; a commit cannot.
#   2. The workflow's token is read-only: the top-level `permissions` is exactly
#      `contents: read`, and no job grants itself a write permission.
#   3. No secret is used, and no trigger that would hand one to code from
#      outside the repository. (The job that signs releases, at P4.4, will be
#      the one exception, and this check is where it is written down.)
#   4. No toolchain version is repeated. Rust comes from rust-toolchain.toml,
#      Node from web/.node-version and pnpm from packageManager in
#      web/package.json, so a workflow names none of them.
#   5. Every checkout leaves no credential behind in the working copy.
#   6. Every container image is pinned by the digest of its content, with the
#      version it runs in a comment on the same line: a service's image and a
#      job's container. A tag, exact or not, can be moved to another image; a
#      digest cannot. No step starts a container for itself, where no line
#      would say which image it got. (The check reads the workflows: a script
#      that started one would not be seen here, and none does.)
#
# The checks read the files as text, line by line, so the workflows keep to
# plain block-style YAML. scripts/test-check-workflows.sh proves each check
# fails when it should. OWNRMM_WORKSPACE_ROOT points this script at another
# copy of the repository; only that test sets it.

ROOT="${OWNRMM_WORKSPACE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$ROOT"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

shopt -s nullglob
workflows=(.github/workflows/*.yml .github/workflows/*.yaml)
shopt -u nullglob
[[ ${#workflows[@]} -gt 0 ]] || fail "no workflow under .github/workflows/"

# Prints a file without its comments: whole-line comments, and anything from
# ` #` to the end of a line.
without_comments() {
  sed -e '/^[[:space:]]*#/d' -e 's/[[:space:]]#.*$//' "$1"
}

rust_pin="$(sed -n 's/^channel = "\([0-9][0-9.]*\)"$/\1/p' rust-toolchain.toml)"
node_pin="$(tr -d '[:space:]' < web/.node-version)"
pnpm_pin="$(sed -n 's/.*"packageManager": *"pnpm@\([^"+]*\).*/\1/p' web/package.json)"
[[ -n "$rust_pin" ]] || fail "rust-toolchain.toml names no exact channel"
[[ -n "$node_pin" ]] || fail "web/.node-version is empty"
[[ -n "$pnpm_pin" ]] || fail "web/package.json names no pnpm in packageManager"

# The patterns of check 6, kept in variables so that every bash reads the
# quotes in them the same way. A key may be quoted or sit in a flow mapping.
image_key='(^|[[:space:]{,])["'\'']?image["'\'']?[[:space:]]*:([[:space:]]|$)'
container_word='(^|[[:space:]{,])["'\'']?container["'\'']?[[:space:]]*:[[:space:]]*[^[:space:]]'
image_pinned='^[[:space:]]*image:[[:space:]]+[a-z0-9]([a-z0-9._/-]*[a-z0-9])?@sha256:[0-9a-f]{64}[[:space:]]+#[[:space:]]+[0-9][0-9A-Za-z.+-]*$'

for workflow in "${workflows[@]}"; do
  echo "Checking $workflow..."

  # 1. Pinned actions.
  while IFS= read -r line; do
    ref="$(sed -E 's/^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*//' <<< "$line")"
    case "$ref" in
      ./*) continue ;;
    esac
    if [[ ! "$ref" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}[[:space:]]+#[[:space:]]+v[0-9][0-9A-Za-z.-]*$ ]]; then
      fail "$workflow: every action is pinned as 'owner/name@<40-character commit id> # v1.2.3', found: uses: $ref"
    fi
  done < <(grep -E '^[[:space:]]*(-[[:space:]]+)?uses:' "$workflow" || true)

  # 2. A read-only token.
  top="$(awk '
    /^permissions:[[:space:]]*$/ { inside = 1; next }
    inside && /^[^[:space:]#]/ { inside = 0 }
    inside && NF && $1 !~ /^#/ { sub(/^[[:space:]]+/, ""); print }
  ' "$workflow")"
  if [[ "$top" != "contents: read" ]]; then
    fail "$workflow: the top-level 'permissions' must be exactly 'contents: read', found: '${top//$'\n'/, }'"
  fi
  bad="$(without_comments "$workflow" | grep -nE '^[[:space:]]*permissions:[[:space:]]*[^[:space:]]' || true)"
  [[ -z "$bad" ]] || fail "$workflow: 'permissions' is written as a block of named scopes, never as one word, found: $bad"
  bad="$(without_comments "$workflow" | grep -nE '^[[:space:]]*[a-z-]+:[[:space:]]*write[[:space:]]*$' || true)"
  [[ -z "$bad" ]] || fail "$workflow: no job has a write permission, found: $bad"

  # 3. No secret, and no trigger that hands one to outside code.
  bad="$(without_comments "$workflow" | grep -nE 'secrets[[:space:]]*[.:[]' || true)"
  [[ -z "$bad" ]] || fail "$workflow: no workflow uses a secret yet, found: $bad"
  bad="$(without_comments "$workflow" | grep -nE 'pull_request_target|workflow_run' || true)"
  [[ -z "$bad" ]] || fail "$workflow: a trigger that runs with this repository's token on outside code is refused, found: $bad"

  # 4. No toolchain version.
  for pin in "Rust $rust_pin (rust-toolchain.toml)" "Node $node_pin (web/.node-version)" "pnpm $pnpm_pin (packageManager in web/package.json)"; do
    read -r _ version _ <<< "$pin"
    bad="$(grep -nF -- "$version" "$workflow" || true)"
    [[ -z "$bad" ]] || fail "$workflow: a toolchain version is read from its file, never repeated in a workflow; found $pin at: $bad"
  done
  bad="$(without_comments "$workflow" | grep -nE '^[[:space:]]*node-version:|rustup[[:space:]]+(default|override)|cargo[[:space:]]+\+' || true)"
  [[ -z "$bad" ]] || fail "$workflow: a toolchain is chosen by its pin file (node-version-file, rust-toolchain.toml), found: $bad"

  # 5. Checkouts that keep no credential.
  checkouts="$(grep -cE '^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*actions/checkout@' "$workflow" || true)"
  kept_out="$(without_comments "$workflow" | grep -cE '^[[:space:]]*persist-credentials:[[:space:]]*false[[:space:]]*$' || true)"
  if [[ "$checkouts" != "$kept_out" ]]; then
    fail "$workflow: every actions/checkout step sets 'persist-credentials: false' ($checkouts checkouts, $kept_out with it)"
  fi

  # 6. Images pinned by digest. A line is found by its key, read without its
  # comment, and then judged whole, because the version is in the comment.
  bad="$(without_comments "$workflow" | grep -nE -- "$container_word" || true)"
  [[ -z "$bad" ]] || fail "$workflow: a job's container is written as a block with an 'image:' line, never in one word, found: $bad"
  while IFS= read -r line; do
    [[ "${line%%[[:space:]]#*}" =~ $image_key ]] || continue
    if [[ ! "$line" =~ $image_pinned ]]; then
      fail "$workflow: every image is pinned as 'image: name@sha256:<64-character digest> # 1.2.3', on one line, found: ${line#"${line%%[![:space:]]*}"}"
    fi
  done < <(grep -vE '^[[:space:]]*#' "$workflow" || true)
  bad="$(without_comments "$workflow" | grep -nE '(^|[^A-Za-z0-9_./-])(docker|podman|nerdctl)[[:space:]]+(run|pull|create|build|buildx|compose|container|image|load|import)([[:space:]]|$)' || true)"
  [[ -z "$bad" ]] || fail "$workflow: no step starts a container itself; an image is named under 'services' or 'container', where it is pinned, found: $bad"
done

echo "Workflow rules hold."
