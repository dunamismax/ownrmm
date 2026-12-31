# Deploying the static site

Caddy serves the public project site from the absolute current link under its existing release directory. There is no application service, account credential, runtime package or database in this release. Keep the existing DNS, backup registration and proxy configuration. The host web platform contract and privilege manual govern deployment (`docs/web-platform.md` and `docs/PRIVILEGES.md` in the host backup repository). See [TM-75–78](../../docs/spec/site-deploy.md). This procedure updates an existing site only. A missing incumbent or changed fragment requires separate review.

## Before deployment

Use one exclusive session. Read the host contract and privilege manual, confirm the site’s existing backup registration, review the exact commit and control files on the trusted workstation, and verify green CI and both mirror tips. Confirm current, both revision files, the external version and installed fragment agree with the incumbent. Check free space, the candidate port, toolchain, isolated builder, protected directories and the host tools. The candidate and release parents must share a filesystem. Stop if another build or deployment is active. Never run the checkout or builder output as root.

Run the [site and operations gates](../../AGENTS.md#4-git), including these local checks, in order. Use the pinned tools and the unprivileged workstation account.

```sh
python3 -B deploy/site/test-release.py -b
(cd site && pnpm check && pnpm lint && pnpm test && pnpm build && pnpm e2e --project chromium)
deploy/site/try-fragment.sh
```

## Prepare, inspect and activate

From the clean main checkout on the trusted workstation, set REVIEWED_SHA to the full independently reviewed commit and ROOT_DESTINATION to the approved root SSH destination from the host manual. Use a previously verified SSH host key. Run the first command alone.

```sh
python3 -I deploy/site/publish.py build "$REVIEWED_SHA" "$ROOT_DESTINATION"
```

Both public main tips must match the pin. The workstation exports the exact deployment controls, smoke imports and static asset hashes from Git. The receiver checks the transfer digest, uses a fresh protected directory in the host review parent and verifies the driver before each step. Before the driver starts and again when it enters each phase, the private root-owned review directory must be 0700. Sync expects only `release.py`. Build also requires `start`. Activation also requires `ready`. Every file must be root-owned, 0600, regular, nonempty and single-linked, at most 8 MiB. Any unexpected entry stops the operation. The public smoke modules are installed separately under the protected candidate parent so an unprivileged process can read them.

The host takes its deploy lock to fast-forward the clean checkout as its owner and run unprivileged conformance on the complete site export. That export contains the site, site deployment directory and the five guide sources. The static export excludes the separate [Docker kit](../../docs/docker-kit.md). At `69c16dd` the repository-wide check reported three unrelated findings in that kit, one `container-runtime` for the Node build stage and two `own-postgres` for database image declarations. The static check uses the unmodified checker on every file in its export. Passing it establishes conformance only for that export.

A checker refusal reports only the total and fixed category counts. Unknown categories appear as `other`. The protected review parent retains one safe category per finding in a 0600 sibling file named after the review directory with the suffix `.conformance`. A checker execution error, malformed summary or excessive output stops the deployment without relying on partial counts. Both outcomes require investigation before another attempt. Reproduce findings privately on the same export. Never paste raw checker output into a log or message.

Outside the lock the checkout owner streams the same commit’s Git archive to the isolated build account. Only the per-commit work directory is writable in the build tree. The pinned wrapper runs frozen install, check, lint, tests, build, Chromium and local revision smoke. The locked Playwright installer runs with `--only-shell --no-remove chromium` in the private browser path under that work directory. It can also fetch its matching FFmpeg. Stop on any browser or system library failure. Never install system packages, use an administrator cache or skip the browser check.

The installed promotion tool copies only the revision and built files once. The helper checks the protected copy, adds the reviewed fragment as `deploy/Caddyfile` and a full `SHA256SUMS` beside `REVISION`, checks the unchanged fragment through `caddy-apply --check` and runs `static-probe` in candidate mode. The helper reports phase success. Use separate verification for detailed test and probe counts. Confirm the build step passed, the controls digest matches, the incumbent still serves, and the candidate and recorded inventory agree. Only then run the second command with the same inputs.

```sh
python3 -I deploy/site/publish.py activate "$REVIEWED_SHA" "$ROOT_DESTINATION"
```

Activation verifies the tips and controls again and holds the inherited host lock. It rechecks the checkout, protected inventory, incumbent, unrelated links, units and shared proxy files. It renames the same candidate into the absent immutable destination, verifies every checksum as the serving account, and atomically replaces the absolute current link. It never applies a fragment or reloads Caddy. It requires `static-probe` in live mode and runs the reviewed public revision smoke over local HTTPS as an unprivileged account. Check the deployment journal event, the actual link and revisions and unchanged unrelated state.

## Public verification and cleanup

Run the public smoke independently on the workstation using the same revision.

```sh
node site/scripts/smoke.js https://ownrmm.com --public --revision "$REVIEWED_SHA"
```

Verify all seven pages and assets, canonical addresses, cached responses, security headers, redirects with path and query, 404, 405 and version. With a fresh browser visit the home page, index and five guides. Compare headings, code blocks, navigation and anchors against the committed Markdown. Verify both synthetic captions, platform and release distinctions, and review disclosures. Record counts of requests, third-party origins, scripts, tracking and errors. Require zero for the last four. Do not file a report or invite anyone.

Only after all checks pass, confirm the transient unit has exited and the release is independent of the work directory. As the isolated builder, inspect and remove only its exact `/var/lib/web-build/work/ownrmm.com-<full-reviewed-commit>` directory, including its private home and browsers. Validate the full commit, owner and real path first. Refuse linked work paths, unexpected mounts, active work and wildcard cleanup. Do not follow links inside the workspace. Leave the parent, other builds, protected controls, evidence and immutable releases alone.

## Failure

Stop and preserve failed work, candidate, controls and evidence. Check the actual link, HTTPS bytes, active proxy configuration and unrelated state. Before the switch the incumbent stays live. After a switch leave the observed release in place and fix forward from a new reviewed commit. Never overwrite an existing destination, reuse an unverified candidate or repoint current to an older release. Investigate a missing dependency or changed fragment separately.
