# Deploying ownrmm.com

The project site in `site/` is static files with no JavaScript (D-8). On `ubuntu-vm` Caddy serves them straight from the live release: there is no unit, no port, no database and no settings file. The deploy follows the host's web platform contract (`docs/web-platform.md` in the owner's `ubuntu-vm-backup` repository, which wins where this file differs): build and test outside the host-wide lock, then stage, check, switch and verify inside it, and fix forward only.

| What | Where |
| --- | --- |
| Releases | `/srv/www/ownrmm.com/releases/<commit>`, the live one at `current` (`REVISION`, `build/`, `deploy/`) |
| Caddy site | `/etc/caddy/sites/ownrmm.com.caddy`, from [`ownrmm.com.caddy`](ownrmm.com.caddy), changed only through `caddy-apply` |
| Build work | `/home/sawyer/web-work/ownrmm.com-<commit>/`, as `sawyer` |
| Backup | The `ownrmm.com` entry in the host's `config/applications.json` (kind `site`, no entry point) |
| What is live | `readlink /srv/www/ownrmm.com/current`, and `https://ownrmm.com/version.txt` |

DNS for `ownrmm.com` and `www.ownrmm.com` points straight at the host (Cloudflare "DNS only", no `AAAA`), so Caddy gets and renews both certificates itself. Changing DNS is the owner's (Q-7), and so is the host's `cloudflare-ddns` list, which keeps fixed records pointing at the host's changing address.

The headers every answer carries are [`site/scripts/lib/security-headers.js`](../../site/scripts/lib/security-headers.js), written out in the fragment. [`site/scripts/smoke.js`](../../site/scripts/smoke.js) compares each answer with that file, so a header that drifts fails the deploy rather than going live unnoticed.

## Before changing the fragment

Try it on the Mac with a local Caddy (the host runs 2.11.9) against a fresh build:

```sh
(cd site && pnpm build) && deploy/site/try-fragment.sh
```

## First time only

As `sawyer` on the host, check out the repository:

```sh
git clone https://github.com/dunamismax/ownrmm.git ~/github/ownrmm
```

## Every deploy

1. Push the commit to `main`.
2. As `sawyer` on the host, build and test it in a fresh work directory. Nothing live changes:

   ```sh
   cd ~/github/ownrmm && git pull --ff-only && deploy/site/prepare.sh
   ```

   It refuses a checkout with changes or a commit that is not `origin/main`, exports the commit with `git archive`, and in `site/` runs `pnpm install --frozen-lockfile`, `check`, `lint`, `test`, `build`, the browser tests in Chromium (CI runs all five browser projects on every push), and the smoke check against the build with its `version.txt`. It then assembles the release and prints the cutover command.

3. As root, run the command `prepare.sh` printed:

   ```sh
   /usr/local/sbin/with-deploy-lock /home/sawyer/web-work/ownrmm.com-<commit>/src/deploy/site/cutover.sh /home/sawyer/web-work/ownrmm.com-<commit>
   ```

The cutover runs in one locked process and stops at the first failure, naming the step. Its steps are numbered from 2, because `prepare.sh` was step 1:

2. **Stage** the release as `releases/<commit>`, root-owned and read-only to everyone else, checked against the prepared checksums, with no script in it.
3. **Check** the fragment with `caddy-apply --check`, as the `caddy` user would load it, if it differs from the installed one. Nothing a reader sees has changed yet.
4. **Switch** `current` to the release, atomically. From here the new files are live.
5. **Caddy**, only if the fragment changed: `caddy-apply ownrmm.com <fragment>`, which validates, installs, reloads and confirms.
6. **Public check** over HTTPS through this host's Caddy, with the real names and certificates: the smoke check with `--public` and `--revision` (every file the home page loads, the headers on `200`, `304`, `404` and `405`, types and caching, `robots.txt`, the commit in `/version.txt`, and the redirects from `http://` and `www` to the apex). It then confirms that no other site, unit or shared Caddy file changed, and logs `web-deploy` to the journal.

## After a Playwright update

A Playwright version works with one exact Chromium build. When `site/` moves to a version that needs a newer one, `prepare.sh` fails in the browser tests until the build account has that build. Install it as `sawyer` on the host, from the checkout:

```sh
cd ~/github/ownrmm && git pull --ff-only && cd site && node-26 pnpm install --frozen-lockfile
node-26 pnpm exec playwright install --dry-run chromium       # what it would fetch, and where
node-26 pnpm exec playwright install --no-remove chromium
```

- **Always pass `--no-remove`.** Other sites' builds share `~/.cache/ms-playwright`, and without it Playwright deletes builds it thinks nobody uses.
- **Install from the checkout, not from a work directory,** and leave its `node_modules` in place. Playwright records which folder uses a build, and a later install for another site may delete a build whose folder is gone.
- **Never pass `--with-deps`.** It installs system packages, and the host is shared. If Chromium lacks a system library, stop and ask the owner.

## If a deploy fails

Up to and including cutover step 3 the previous release is still serving and nothing needs cleaning up. If cutover step 5 or 6 fails, the new release is live: read the cutover's output and `journalctl -u caddy`, fix the cause in a new commit, and deploy that. Never point `current` back at an older release. If the check missed something, extend `site/scripts/smoke.js` in the same commit.

## Checks

```sh
node site/scripts/smoke.js https://ownrmm.com --public     # from anywhere, after a deploy
curl -s https://ownrmm.com/version.txt                       # the live commit
curl -sI https://www.ownrmm.com/ | grep -iE '^HTTP|^location'  # 301 to https://ownrmm.com/
```
