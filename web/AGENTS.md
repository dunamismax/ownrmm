# Working on `web/` (and `site/`)

Scoped manual for `web/` (the static SvelteKit 3 + Svelte 5 console) and `site/` (the prerendered, zero-JavaScript public site at https://ownrmm.com). Read the root [AGENTS.md](../AGENTS.md) first.

## Commands

From `web/`, and the same from `site/`, with the Node version in `.node-version` and the pnpm version in `packageManager`:

```sh
pnpm install --frozen-lockfile
pnpm check && pnpm lint && pnpm test && pnpm build
pnpm exec playwright install      # the browsers, once per machine
pnpm e2e                          # every browser project; run pnpm build first
pnpm e2e e2e/<file> --project chromium   # the fast inner-loop tier
pnpm format                       # fixes what the Prettier half of pnpm lint reports
pnpm preview                      # serves build/ with the security headers on http://localhost:4197; /style is the design kit
OWNRMM_CONSOLE_TLS=1 pnpm preview # the same on https://localhost:4197, with a certificate made for the run and trusted by nothing
pnpm stack                        # a throwaway database, a real ownrmm-server and the built console in front of it; Ctrl-C drops it all
pnpm e2e:server                   # pnpm e2e with that stack behind the origin: the tests that sign in run too
```

- `pnpm build` is `vite build`, then `scripts/externalize-boot.js` (moves SvelteKit's one inline script into a file), then `scripts/check-csp.js` (fails on any inline script or style, or anything loaded from another origin).
- `pnpm test` is Vitest over `src/**/*.spec.ts` and `scripts/**/*.spec.ts`.
- `pnpm e2e` runs five projects (`chromium`, `chromium-phone`, `firefox`, `webkit`, `webkit-phone`) against the production build, served by `scripts/serve-build.js` on `https://localhost:4197`. `E2E_PORT` changes the port. That script sends the security headers locally. Caddy serves the production console (`P1.9`).
- **The browser tests' origin is served over TLS on `localhost`** (`P1.8a`; switched to `localhost` in `P1.8b` so `ownrmm-server` resolves WebAuthn RP ID `localhost`, `OA-3`). WebKit does not keep the `Secure`, `__Host-` session cookie over plain HTTP, so one scheme for five projects has to be `https`. The certificate is made in memory when the server starts (`scripts/lib/dev-certificate.js`), names `localhost`, `127.0.0.1` and `::1`, and is accepted by the test contexts alone (`ignoreHTTPSErrors`). It is never added to a keychain or a trust store, and no key is written to disk (Q-68).
- **`pnpm stack` and `pnpm e2e:server` need `OWNRMM_TEST_DATABASE_URL`, `cargo`, `psql` and sqlx-cli.** `scripts/serve-stack.js` builds `ownrmm-server` and `ownrmm-cli`, with the feature `dev-release-key` so that a test can sign a release (`e2e/lib/releases.ts`, PR-98), makes a database with `scripts/sqlx-prepare.sh --keep`, migrates it, bootstraps the first operator, starts the server on two free loopback ports and serves the console in front. Every secret is made for the run and lives in the process environment. By hand it prints the operator's password and TOTP secret once, as bootstrap does: never paste them anywhere. For the tests it writes them to `artifacts/web-e2e/stack-<port>.json` instead, readable by this account alone, and removes the file as it stops. On SIGINT or SIGTERM it stops the server and drops the database and its roles.
- **Without `OWNRMM_E2E_STACK=1`, which `pnpm e2e:server` sets, the tests that need a server are skipped by name.** CI's job "Console in the browser" runs `pnpm e2e` and so skips them; CI's job "Console against a real server" runs them (`P1.8e`). Both share the browser projects out between runners with `OWNRMM_E2E_PROJECTS`.
- **A test that needs a server carries the tag `@server`** (`SERVER_TAG` in `web/e2e/lib/stack.ts`) beside its skip: `test.describe(title, { tag: SERVER_TAG }, ...)`. A skipped test is a pass to Playwright, so `OWNRMM_E2E_STACK_REQUIRED=1`, which that job sets, makes a tagged test that did not run and pass, in any of the five projects, a failure (`web/e2e/lib/server-reporter.ts`, judged by `web/scripts/lib/server-tests.js`). With it set, a run of one file or one project fails by design. Every run without a server fails if it skipped an untagged test for want of one. A run with a server ends with one line for each tagged test in each project.
- **A test never waits for a schedule's time** (`P2.7`). `IsolatedStack.makeScheduleDue(ruleId)` moves the rule's next slot back a day in that test's own database. One slot is one run for ever, so a second run needs another time of day. To show that a disabled rule did not run, set off a second rule made after it and wait for that one.
- `scripts/serve-build.js` forwards `/api/*` and `/healthz` to a server you started yourself when `OWNRMM_OPERATOR_UPSTREAM` (a loopback address and a port) and `OWNRMM_OPERATOR_PROXY_SECRET` are set, and answers `502` for them when they are not. Start that server with `OWNRMM_OPERATOR_ORIGIN` set to exactly the address the script prints.
- **In `site/` three things differ** (`P0.7`). `pnpm build` is `vite build`, then `scripts/strip-scripts.js` (removes any script file from `build/`), `scripts/check-csp.js`, and `scripts/check-static.js` (fails on a script file, or a page that holds, loads or could run one). The browser tests use port `4198`, to avoid a port clash. Keep the runs sequential (`AGENTS.md`, section 5). And there is no `200.html`: a path with no file is a `404`.
- **Public guides (`P5.5a`).** Edit the single sources in `docs/` named by [the site gate](../AGENTS.md#4-git). The build renders them under `/docs` with the pinned Markdown parser and escaped Svelte text. It rejects unsupported markup and removes the unused client data files. Keep [the guide list](../site/src/lib/guides.js), [the path filter](../scripts/ci-filter.sh) and their tests in sync.
- **`site/scripts/smoke.js`** checks the home page, documentation index, every guide and their assets against `scripts/lib/security-headers.js`. It verifies each canonical address and, in public mode, each page’s conditional response. From `site/`, run `node scripts/smoke.js https://ownrmm.com --public`. Add `--revision <commit>` to check `/version.txt` and `--connect 127.0.0.1` on the host. The browser tests run it against `scripts/serve-build.js`.

### The public site's deploy

[deploy/site/README.md](../deploy/site/README.md) is the runbook and says what each step checks.

```sh
(cd site && pnpm build) && deploy/site/try-fragment.sh   # on the Mac, after changing ownrmm.com.caddy: needs caddy

# On ubuntu-vm, after the commit is on origin/main. First, as sawyer; nothing live changes:
cd ~/github/ownrmm && git pull --ff-only && deploy/site/prepare.sh
# Then as root, the command prepare.sh printed:
/usr/local/sbin/with-deploy-lock /home/sawyer/web-work/ownrmm.com-<commit>/src/deploy/site/cutover.sh /home/sawyer/web-work/ownrmm.com-<commit>

node site/scripts/smoke.js https://ownrmm.com --public --revision <commit>   # from anywhere, afterwards
```

## Web invariants

- **Strict Content-Security-Policy: no inline script or style.** The build fails on any (`web/scripts/check-csp.js`), and on a `style:` directive or an `{@html}` tag in a component. Dynamic sizes and colours are SVG attributes or generated classes, never `style="..."`. The headers themselves are listed once, in `web/scripts/lib/security-headers.js`; the server's and Caddy's must match it.
- **SvelteKit writes two things the policy refuses, and the build removes both:** its inline start-up script (moved to a file by `web/scripts/externalize-boot.js`, which needs `paths.relative: false`) and the `style` attribute on its route announcer (removed by `web/scripts/announcer-style.ts`, with the same rules in `web/src/app.css`). Each fails the build if a SvelteKit upgrade changes what it expects.
- **No request leaves the console's own origin.** No CDN, no third-party font, no analytics.
- **A colour is a token.** `web/src/lib/design/tokens.css` is the one place a colour is written, each token on one line as `light-dark(#light, #dark)`. Tailwind's own palette is switched off. A component uses a token, in a pairing that `contrast.ts` lists, and never a `dark:` variant ([docs/design.md](../docs/design.md)). A new token goes into `tokens.css`, `contrast.ts`, `classes.ts`, `app.css` and both tables of `docs/design.md` in one commit; `pnpm test` fails until they agree. A new component goes into `kit.css`, `/style` and `docs/design.md` together.
- **The local origin is the reverse proxy's contract in small** (`docs/security.md`, section 9). `web/scripts/lib/forward.js` replaces the two proxy headers and rewrites nothing else: never `Set-Cookie`, never `Origin`. It forwards only to a loopback address, and exactly `/api/*` and `/healthz`. The session cookie is never weakened to make a browser accept it: the origin is served over TLS instead.
- **The public site ships no JavaScript** (D-8). `site/src/routes/+layout.ts` turns the client off, the build removes any script file and fails if one is left or a page refers to one, and the site's own policy (`site/scripts/lib/security-headers.js`) is `default-src 'none'` with only its own styles, images and fonts let back in. A page there never gets a `<script>`, a form, or anything that needs one: what it says is in the HTML. Its theme follows the reader's colour-scheme setting, because a switch would need a script.
- **`site/` pins exactly what `web/` pins:** the same `.node-version`, `packageManager`, `pnpm-workspace.yaml` and `devDependencies`, in files of its own. CI compares them. Change a version in both directories in one commit, and regenerate both lockfiles.
- **The site says only what is true today.** Its status paragraph is updated in the commit that changes what is built, as the README is.
- **SvelteKit 3 and Svelte 5 as the owner's other repositories use them:** SvelteKit's options live in `vite.config.ts`, components use runes only (`{const x = $derived(...)}` in markup, never `{@const}` or `class:`; `pnpm check` fails on any warning), and Tailwind CSS 4 is configured in CSS with theme tokens. Look the current API up before writing against it (`AGENTS.md`, section 15).
- **pnpm only, and packages at their latest release,** recorded as exact versions (`AGENTS.md`, section 14). `pnpm outdated` lists what is behind. No `npm`, `npx`, `yarn` or `bun` anywhere.
- **A page whose address names a tenant opens it through `AddressedTenant`** (`P1.13`, `web/src/lib/console/addressed-tenant.svelte.ts`), and loads only once that is done. The tenants the console knows may leave the address's one out: a super administrator's list arrives later and holds the first 100. An effect that switches the tenant never reads the selected one, or it undoes the operator's next choice.
- **Accessible by construction.** Every control is reachable and operable by keyboard, contrast is verified in tests in both themes, and motion respects `prefers-reduced-motion`. Counts, times and versions use tabular numerals so columns do not jitter.
- **Never edit generated files by hand.** Change the generator (`crates/ownrmm-proto`) and commit both.

## Testing pitfalls

- **A test process serves the console's origin itself, so it must not block** (`P4.6s1`). `spawnSync` of a program that asks that origin waits until its time is up. `web/e2e/lib/signing-tool.ts` runs the signing tool with `spawn`, in a terminal made by `terminal.py` (Python's standard library; the tool refuses to run without one).
- **Close sockets and streams in tests.** A WebSocket or event stream left open hangs Chromium and WebKit at teardown.
- **Assert on browser console errors.** A Content-Security-Policy refusal is only a console message: the page still looks right.
- **Playwright file arguments come before `--project`.**
- **Caddy and cached responses.** Security headers must be identical on `200` and `304` responses; check a hard reload and a cached reload.
- **WebKit does not keep a `Secure` cookie from `http://127.0.0.1` or `http://localhost`;** Chromium and Firefox do (measured 2026-12-13, Playwright 1.65.1). A browser test that needs the session cookie runs over TLS.
- **WebKit's Tab key stops only at text fields,** as Safari's does. A test reaches a link, a button or a radio button with `Alt+Tab` there. And WebKit does not call a radio button `:focus-visible` when an arrow key moved the focus to it: draw that ring with `:focus-within`.
- **A navigation right after a click can cut off a request the pointer started.** A button that goes away can leave a link under the pointer; SvelteKit preloads it, `page.goto` aborts the preload, and Firefox or WebKit logs an error. `watch(page)` in `web/e2e/lib/watch.ts` waits for quiet before `goto` and `reload`; a test with listeners of its own calls `settleBeforeNavigating(page)`.
- **Do not make a `fieldset` one more grid inside nested grids.** WebKit measures nested grids again at every level, and a fieldset with `.section-grid` cost it 240 to 380 ms per keystroke where Chromium took 1 ms (`P2.6`, WebKit of Playwright 1.66.1). Use a block with margins. A browser test that is slow only in WebKit can be a slow page: measure the page before raising the limit.
- **`Page crashed` in an axe scan was the browser, not the page.** Firefox 159 dies when `ariaLabelledByElements` is read from two worlds, as a role locator and axe do (Mozilla bug 2090055). Playwright 1.66.1 ships a Firefox without it. For a new crash, read the browser's own report and check for a newer Playwright before changing a test.
- **A `401` or a `502` answered to a page's own `fetch` is a console error in the browser.** A test that asserts no console error asks for an expected refusal with Playwright's `request`, outside the page.
- **Every browser project signs in as the one operator bootstrap made,** a TOTP code is accepted once, and sign-in is limited to 10 attempts in 5 minutes for an address. `withFreshCode` in `web/e2e/lib/stack.ts` makes the sign-ins of a run take turns for a code; keep a run to one sign-in for each project unless the test creates its own operator.
- **A client that closes its side after writing a request gets no answer to a forwarded one.** The local origin, like hyper, drops a request whose client went away. A hand-written test client writes and waits for the answer to close the connection.
- **`web/`'s Prettier pads Markdown tables.** Do not run it over `docs/`: `tokens.spec.ts` reads `docs/design.md`'s rows as the rest of the repository writes them, with one space each side of a cell.
- **A server started with `&` inside one command outlives it,** and the next run finds its port taken. Check `lsof -nP -iTCP:4197 -sTCP:LISTEN` before a run. `serve-stack.js` refuses a taken port before it makes a database.
- **A Playwright reporter changes the run's result only from a promise.** `onEnd` must be `async` to return `{ status: 'failed' }`: the type refuses a plain return (`P1.8e`).
- **A server started for a test offers no agent update in its first five minutes** (UP-29, `P4.5d3`). `sendUpdateStatus` of the simulated agent reports an outcome without an offer, which counts all the same (UP-34).
- **A mocked test that opens a PC's page needs an answer to `GET .../devices/*/agent-update`** (`P4.5d3`): `seedSignedMode` gives it, or `NOTHING_KNOWN` from `e2e/lib/rollouts-mock.ts`.
- **`config.projects` in a reporter lists every project of the configuration, also under `--project`.** The tests of a project that was filtered out are simply absent from the suite, which is how `web/e2e/lib/server-reporter.ts` sees that a project did not run.
- **A mocked page answers every request itself** (`P4.3`). What a mock leaves open is a `502` in `pnpm e2e`, and goes on to a real server in `pnpm e2e:server`, which answers `401` and signs the operator out. Put a route for `**/api/v1/**` first, and the others after it.
- **A Playwright run that is ended from outside leaves its web server behind,** and the next run says that the port is used, or that its server could not start. Look with `lsof -nP -iTCP:4197 -sTCP:LISTEN`, end that process by its number, and use `E2E_PORT` when two sessions test at once. Never end processes by a pattern that another session's command could match.
- **An element that gets `disabled` loses the focus** before a script can move it, and a screen reader begins again at the top of the page (`P4.3`). Move the focus first, or use `readonly` and `tabindex="-1"`.
- **White space between two elements is a line of its own where a parent has `white-space: pre`.**
