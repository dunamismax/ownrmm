#!/usr/bin/env bash
# Put a prepared release of ownrmm.com live (steps 2 to 6 of the deploy flow;
# README.md). Run as root under the shared lock, in one process:
#
#   /usr/local/sbin/with-deploy-lock CANDIDATE/src/deploy/site/cutover.sh CANDIDATE
#
# Writes only /srv/www/ownrmm.com and, if it changed, the site's Caddy fragment,
# through caddy-apply. Fix forward only: a failure stops at that step and says
# which. Before the switch (steps 2 and 3) nothing a reader sees has changed;
# after it, fix the cause in a new commit and deploy that.
set -Eeuo pipefail
# shellcheck source=deploy/site/common.sh
source "$(dirname "$0")/common.sh"
require_lock
candidate=${1:?usage: cutover.sh CANDIDATE_DIRECTORY}
[[ ! -L "$candidate" && -d "$candidate" && ! -L "$candidate/$RELEASE_DIR" && -d "$candidate/$RELEASE_DIR" ]] \
  || die 'candidate directory or release path is missing or a symbolic link'
[[ ! -L "$candidate/COMMIT" && -f "$candidate/COMMIT" && ! -L "$candidate/release.sha256" && -f "$candidate/release.sha256" ]] \
  || die 'run deploy/site/prepare.sh first'
commit=$(cat "$candidate/COMMIT")
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die 'COMMIT is not a commit id'
[[ $(cat "$candidate/$RELEASE_DIR/REVISION") == "$commit" ]] || die 'the prepared REVISION does not match COMMIT'
smoke=$candidate/src/site/scripts/smoke.js
[[ -f $smoke ]] || die "no smoke check at $smoke"
current_step=start
on_exit() {
  local status=$?
  ((status == 0)) || echo "cutover stopped at step: $current_step (live release: $(readlink "$SRV/current" 2> /dev/null || echo none)); fix forward" >&2
}
trap on_exit EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
others_before=$(preserved)

# --- 2. Stage the immutable release. ----------------------------------------
current_step='2 stage'
step "$current_step"
release=$SRV/releases/$commit
install -d -m 0755 -o root -g root "$SRV" "$SRV/releases"
if [[ -d $release ]]; then
  [[ ! -L "$release" ]] || die "$release must not be a symbolic link"
  [[ -z "$(find "$release" -type l -print)" ]] || die "$release contains a symbolic link"
  (cd "$release" && sha256sum --quiet -c "$candidate/release.sha256") || die "$release exists with different content"
  [[ $(cd "$release" && find . -type f | wc -l) == $(wc -l < "$candidate/release.sha256") ]] || die "$release exists with extra files"
else
  [[ ! -L "$release" ]] || die "$release must not be a symbolic link"
  rm -rf "$release.staging"
  cp -a "$candidate/$RELEASE_DIR" "$release.staging"
  # Reject symlinks BEFORE root chown/chmod/sha256sum (`TM-47`, `TM-56`, `SR-041`).
  if [[ -L "$release.staging" || -n "$(find "$release.staging" -type l -print)" ]]; then
    rm -rf "$release.staging"
    die 'the staged release must hold no symbolic link'
  fi
  chown -R root:root "$release.staging"
  chmod -R u=rwX,go=rX "$release.staging"
  (cd "$release.staging" && sha256sum --quiet -c "$candidate/release.sha256") || die 'the staged release does not match the prepared checksums'
  mv -T "$release.staging" "$release"
fi
[[ -f $release/build/index.html ]] || die 'the release has no build/index.html'
[[ $(cat "$release/build/version.txt") == "$commit" ]] || die 'the release'\''s version.txt does not name the commit'
[[ -z $(scripts_in "$release/build") ]] || die 'the release holds a script'
[[ -z $(find "$release" \( -type f -o -type d \) \( ! -user root -o -perm /022 \) -print) ]] || die 'the release'\''s ownership or permissions are wrong'
# Caddy reads the files as its own user.
runuser -u caddy -- test -r "$release/build/index.html" || die 'caddy cannot read the release'

# --- 3. Check the fragment as Caddy would load it, before anything changes. ---
current_step='3 check'
step "$current_step"
fragment=$release/deploy/$FRAGMENT.caddy
[[ -f $fragment ]] || die "the release has no $FRAGMENT.caddy"
grep -qF "root * $SRV/current/build" "$fragment" || die "the fragment does not serve $SRV/current/build"
if cmp -s "$fragment" "$SITE"; then
  echo 'fragment unchanged'
else
  /usr/local/sbin/caddy-apply --check "$FRAGMENT" "$fragment"
fi

# --- 4. Switch. --------------------------------------------------------------
current_step='4 switch'
step "$current_step"
ln -sfn "$release" "$SRV/current.next"
mv -Tf "$SRV/current.next" "$SRV/current"
echo "current -> $(readlink "$SRV/current")"

# --- 5. Caddy, only if the site's fragment changed. ---------------------------
current_step='5 caddy'
step "$current_step"
if cmp -s "$fragment" "$SITE"; then
  echo 'fragment unchanged'
else
  /usr/local/sbin/caddy-apply "$FRAGMENT" "$fragment"
fi

# --- 6. Check what the public sees, through this host's Caddy. -----------------
current_step='6 public check'
step "$current_step"
# The real names and certificates, connected to this host directly. On a first
# deploy Caddy is still getting the certificates, hence the wait.
"$NODE" "$smoke" "https://$HOST" --connect 127.0.0.1 --revision "$commit" --public --wait 180
[[ $(preserved) == "$others_before" ]] || die 'another site, a unit or a shared Caddy file changed during the cutover'
logger -t web-deploy "$HOST $commit live"
trap - EXIT
printf '\nDeployed %s: %s\n' "$commit" "$release"
