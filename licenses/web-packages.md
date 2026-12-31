# Web packages

Every npm package the console in [web/](../web/) is built and tested with, at its exact version, with its license. Versions are pinned exactly in [web/package.json](../web/package.json) and `web/pnpm-lock.yaml` (`saveExact`, `engineStrict`, Node `26.13.1`, pnpm `12.18.0`). Packages move to the latest release ([AGENTS.md](../AGENTS.md#14-toolchain)); the exact version records what was tested.

OwnRMM is MIT licensed ([LICENSE](../LICENSE)); every package here must be compatible with that.

**The public site in [site/](../site/) is built and tested with exactly these packages, at these versions** (`P0.7`): its `devDependencies` and `pnpm-lock.yaml` are the console's, in files of its own, and CI fails if the two lists differ. `@xterm/headless` is the console's alone: it is a `dependency` there, and the site has none. Nothing in this ledger reaches a visitor's browser from the site as script, because the site ships none; Tailwind CSS generates its stylesheet at build time.

## Named in `web/package.json` (`dependencies` and `devDependencies`)

Nothing runs on Node in production, and what reaches the browser is compiled into static files at build time. The one `dependency` is a library that the page itself uses: `@xterm/headless` `6.0.0`, the latest release on 2026-12-26 (`P4.3`). It reads the output of a terminal; [terminal.md](../docs/spec/terminal.md), RT-60, says why this package and not `@xterm/xterm`. Its package holds no license file: its `package.json` and the head of its program name MIT, as the `LICENSE` of the project does. All 22 `devDependencies` were at the latest release on 2026-12-21 except `typescript`: `7.1.2` is out, and `typescript-eslint` `8.76.0` accepts only versions below `6.1.0`. Licenses read with `pnpm licenses list` on 2026-12-21.

| Package | Pinned version | License | Shipped to the browser |
| --- | --- | --- | --- |
| `@axe-core/playwright` | `4.14.1` | MPL-2.0 | No (tests only) |
| `@eslint/js` | `10.0.1` | MIT | No |
| `@playwright/test` | `1.66.1` | Apache-2.0 | No (tests only) |
| `@sveltejs/adapter-static` | `4.0.1` | MIT | No (writes the static files) |
| `@sveltejs/kit` | `3.5.3` | MIT | Yes (its client runtime) |
| `@sveltejs/vite-plugin-svelte` | `7.3.3` | MIT | No |
| `@tailwindcss/vite` | `4.3.5` | MIT | No |
| `@types/node` | `26.6.12` | MIT | No |
| `@xterm/headless` | `6.0.0` | MIT | Yes (the page of a terminal) |
| `eslint` | `10.17.0` | MIT | No |
| `eslint-config-prettier` | `10.2.0` | MIT | No |
| `eslint-plugin-svelte` | `3.24.1` | MIT | No |
| `globals` | `17.15.0` | MIT | No |
| `prettier` | `3.10.3` | MIT | No |
| `prettier-plugin-svelte` | `4.2.0` | MIT | No |
| `prettier-plugin-tailwindcss` | `0.8.1` | MIT | No |
| `svelte` | `5.63.0` | MIT | Yes (its client runtime) |
| `svelte-check` | `4.8.1` | MIT | No |
| `tailwindcss` | `4.3.5` | MIT | Yes (the generated stylesheet) |
| `typescript` | `6.0.3` | Apache-2.0 | No |
| `typescript-eslint` | `8.76.0` | MIT | No |
| `vite` | `8.4.4` | MIT | No |
| `vitest` | `5.1.2` | MIT | No (tests only) |

`@axe-core/playwright` (and `axe-core`, which it brings in) is under the MPL-2.0, a file-level copyleft license. It runs only in the browser tests and no file of it is shipped or changed. `lightningcss`, which Tailwind CSS and Vite use to process stylesheets at build time, is also MPL-2.0; it is a build tool, and none of its code is in the output.

## Shipped to the browser

The built console contains code from four of the packages above and from one package they import. All five are MIT. The list was read from the bundle's source maps (`pnpm exec vite build --sourcemap`, then the `sources` of each `.map` file) on 2026-12-21:

| Package | Version | License | What is shipped |
| --- | --- | --- | --- |
| `svelte` | `5.63.0` | MIT | The client runtime compiled into each component |
| `@sveltejs/kit` | `3.5.3` | MIT | The client router and start-up code |
| `tailwindcss` | `4.3.5` | MIT | The generated stylesheet, including its base styles |
| `devalue` | `6.0.4` | MIT | The serialiser SvelteKit's client runtime imports |
| `@xterm/headless` | `6.0.0` | MIT | The emulator that reads a terminal's output, in a file that only the page of a terminal loads (`P4.3`, 2026-12-26) |

The build compares this table with the bundle and fails if they differ (`web/scripts/third-party-notices.js`). It also writes `third-party-notices.txt`, with the license text of each, because MIT asks that the text goes with every copy and a browser that opens the console gets one. The page **Account** links to it. `@xterm/headless` has no license file in its package; the text is the one of `@xterm/xterm` `6.0.0`, which is the same project and version (`web/scripts/lib/license-texts/`). The public site contains only the base styles of `tailwindcss`, and has such a file and a link of its own.

## Everything installed

The full tree behind those 23 packages: every package pnpm installed, with the versions present and the license each declares. Generated on 2026-12-21 on macOS arm64 from `web/pnpm-lock.yaml`, with the command below; the rows for platform-specific binaries (`*-darwin-arm64`) differ by machine, and the lockfile names the variant for every platform.

```sh
cd web && pnpm licenses list --json
```

By license: MIT 150, Apache-2.0 21, BSD-2-Clause 8, ISC 7, MPL-2.0 4, BlueOak-1.0.0 3, BSD-3-Clause 2. Total: 195 packages under 186 names, because some are there in two versions (re-verified on 2026-12-30 after updating transitive `minimatch` to `11.0.31` and `@isaacs/nonrecursive-glob-match` to `1.1.14`; the table agrees with the command, row for row).

| Package | Version | License |
| --- | --- | --- |
| `@axe-core/playwright` | `4.14.1` | MPL-2.0 |
| `@cacheable/memory` | `2.2.2` | MIT |
| `@cacheable/utils` | `2.5.2` | MIT |
| `@eslint-community/eslint-utils` | `4.10.1` | MIT |
| `@eslint-community/regexpp` | `4.12.4` | MIT |
| `@eslint/config-array` | `0.23.7` | Apache-2.0 |
| `@eslint/config-helpers` | `0.7.0` | Apache-2.0 |
| `@eslint/core` | `1.2.1` | Apache-2.0 |
| `@eslint/js` | `10.0.1` | MIT |
| `@eslint/object-schema` | `3.0.5` | Apache-2.0 |
| `@eslint/plugin-kit` | `0.7.3` | Apache-2.0 |
| `@humanfs/core` | `0.19.2` | Apache-2.0 |
| `@humanfs/node` | `0.16.8` | Apache-2.0 |
| `@humanfs/types` | `0.15.0` | Apache-2.0 |
| `@humanwhocodes/module-importer` | `1.0.1` | Apache-2.0 |
| `@humanwhocodes/retry` | `0.4.3` | Apache-2.0 |
| `@isaacs/nonrecursive-glob-match` | `1.1.14` | BlueOak-1.0.0 |
| `@jridgewell/gen-mapping` | `0.3.13` | MIT |
| `@jridgewell/remapping` | `2.3.5` | MIT |
| `@jridgewell/resolve-uri` | `3.1.3` | MIT |
| `@jridgewell/sourcemap-codec` | `1.6.0` | MIT |
| `@jridgewell/trace-mapping` | `0.3.31` | MIT |
| `@keyv/bigmap` | `1.3.1` | MIT |
| `@keyv/serialize` | `1.1.1` | MIT |
| `@oxc-project/types` | `0.163.0` | MIT |
| `@playwright/test` | `1.66.1` | Apache-2.0 |
| `@polka/url` | `1.0.0-next.29` | MIT |
| `@rolldown/binding-darwin-arm64` | `1.5.1` | MIT |
| `@rolldown/pluginutils` | `1.1.2` | MIT |
| `@standard-schema/spec` | `1.1.0` | MIT |
| `@sveltejs/acorn-typescript` | `1.0.13` | MIT |
| `@sveltejs/adapter-static` | `4.0.1` | MIT |
| `@sveltejs/kit` | `3.5.3` | MIT |
| `@sveltejs/load-config` | `0.2.4` | MIT |
| `@sveltejs/vite-plugin-svelte` | `7.3.3` | MIT |
| `@tailwindcss/node` | `4.3.5` | MIT |
| `@tailwindcss/oxide` | `4.3.5` | MIT |
| `@tailwindcss/oxide-darwin-arm64` | `4.3.5` | MIT |
| `@tailwindcss/oxide-wasm32-wasi` | `4.3.5` | MIT |
| `@tailwindcss/vite` | `4.3.5` | MIT |
| `@types/chai` | `5.2.3` | MIT |
| `@types/deep-eql` | `4.0.2` | MIT |
| `@types/estree` | `1.0.11` | MIT |
| `@types/json-schema` | `7.0.15` | MIT |
| `@types/node` | `26.6.12` | MIT |
| `@typescript-eslint/eslint-plugin` | `8.76.0` | MIT |
| `@typescript-eslint/parser` | `8.76.0` | MIT |
| `@typescript-eslint/project-service` | `8.76.0` | MIT |
| `@typescript-eslint/scope-manager` | `8.76.0` | MIT |
| `@typescript-eslint/tsconfig-utils` | `8.76.0` | MIT |
| `@typescript-eslint/type-utils` | `8.76.0` | MIT |
| `@typescript-eslint/types` | `8.76.0` | MIT |
| `@typescript-eslint/typescript-estree` | `8.76.0` | MIT |
| `@typescript-eslint/utils` | `8.76.0` | MIT |
| `@typescript-eslint/visitor-keys` | `8.76.0` | MIT |
| `@vitest/mocker` | `5.1.2` | MIT |
| `@vitest/spy` | `5.1.2` | MIT |
| `@xterm/headless` | `6.0.0` | MIT |
| `acorn` | `8.19.2` | MIT |
| `acorn-jsx` | `5.3.2` | MIT |
| `ajv` | `6.15.0` | MIT |
| `aria-query` | `5.3.1` | Apache-2.0 |
| `assertion-error` | `2.0.1` | MIT |
| `axe-core` | `4.14.1` | MPL-2.0 |
| `axobject-query` | `4.1.0` | Apache-2.0 |
| `balanced-match` | `4.0.4` | MIT |
| `brace-expansion` | `5.1.6` | MIT |
| `cacheable` | `2.6.0` | MIT |
| `chai` | `6.3.0` | MIT |
| `chokidar` | `4.0.3` | MIT |
| `cookie` | `2.0.2` | MIT |
| `cross-spawn` | `7.1.2` | MIT |
| `debug` | `4.4.3` | MIT |
| `deep-is` | `0.1.4` | MIT |
| `detect-libc` | `2.1.2` | Apache-2.0 |
| `devalue` | `6.0.4` | MIT |
| `enhanced-resolve` | `5.27.3` | MIT |
| `es-module-lexer` | `2.3.2` | MIT |
| `escape-string-regexp` | `4.0.0` | MIT |
| `eslint` | `10.17.0` | MIT |
| `eslint-config-prettier` | `10.2.0` | MIT |
| `eslint-plugin-svelte` | `3.24.1` | MIT |
| `eslint-scope` | `8.4.0` | BSD-2-Clause |
| `eslint-scope` | `9.1.3` | BSD-2-Clause |
| `eslint-visitor-keys` | `3.4.3` | Apache-2.0 |
| `eslint-visitor-keys` | `4.2.1` | Apache-2.0 |
| `eslint-visitor-keys` | `5.0.1` | Apache-2.0 |
| `esm-env` | `1.2.2` | MIT |
| `espree` | `10.4.0` | BSD-2-Clause |
| `espree` | `11.2.0` | BSD-2-Clause |
| `esquery` | `1.7.0` | BSD-3-Clause |
| `esrap` | `2.4.2` | MIT |
| `esrecurse` | `4.3.0` | BSD-2-Clause |
| `estraverse` | `5.3.0` | BSD-2-Clause |
| `estree-walker` | `3.0.3` | MIT |
| `esutils` | `2.0.3` | BSD-2-Clause |
| `expect-type` | `1.4.0` | Apache-2.0 |
| `fast-deep-equal` | `3.1.3` | MIT |
| `fast-json-stable-stringify` | `2.1.0` | MIT |
| `fast-levenshtein` | `2.0.6` | MIT |
| `fdir` | `6.5.0` | MIT |
| `file-entry-cache` | `11.1.7` | MIT |
| `find-up` | `5.0.0` | MIT |
| `flat-cache` | `6.1.25` | MIT |
| `flatted` | `3.6.1` | ISC |
| `fsevents` | `2.3.3` | MIT |
| `glob-parent` | `6.0.2` | ISC |
| `globals` | `16.5.0` | MIT |
| `globals` | `17.15.0` | MIT |
| `graceful-fs` | `4.2.12` | BlueOak-1.0.0 |
| `hashery` | `1.5.1` | MIT |
| `hashery` | `3.0.6` | MIT |
| `hookified` | `1.15.1` | MIT |
| `hookified` | `3.3.0` | MIT |
| `ignore` | `5.3.2` | MIT |
| `ignore` | `7.0.18` | MIT |
| `imurmurhash` | `0.1.4` | MIT |
| `is-extglob` | `2.1.1` | MIT |
| `is-glob` | `4.0.3` | MIT |
| `is-reference` | `3.0.3` | MIT |
| `isexe` | `2.0.0` | ISC |
| `jiti` | `2.7.0` | MIT |
| `json-schema-traverse` | `0.4.1` | MIT |
| `json-stable-stringify-without-jsonify` | `1.0.1` | MIT |
| `keyv` | `5.6.0` | MIT |
| `known-css-properties` | `0.37.0` | MIT |
| `levn` | `0.4.1` | MIT |
| `lightningcss` | `1.33.0` | MPL-2.0 |
| `lightningcss-darwin-arm64` | `1.33.0` | MPL-2.0 |
| `lilconfig` | `2.1.0` | MIT |
| `locate-character` | `3.0.0` | MIT |
| `locate-path` | `6.0.0` | MIT |
| `magic-string` | `0.30.21` | MIT |
| `magic-string` | `1.5.1` | MIT |
| `minimatch` | `11.0.31` | BlueOak-1.0.0 |
| `mri` | `1.2.0` | MIT |
| `mrmime` | `2.0.1` | MIT |
| `ms` | `2.1.3` | MIT |
| `nanoid` | `3.3.20` | MIT |
| `natural-compare` | `1.4.0` | MIT |
| `obug` | `3.0.0` | MIT |
| `optionator` | `0.9.4` | MIT |
| `p-limit` | `3.1.0` | MIT |
| `p-locate` | `5.0.0` | MIT |
| `path-exists` | `4.0.0` | MIT |
| `path-key` | `3.1.1` | MIT |
| `picocolors` | `1.1.1` | ISC |
| `picomatch` | `4.0.7` | MIT |
| `playwright` | `1.66.1` | Apache-2.0 |
| `playwright-core` | `1.66.1` | Apache-2.0 |
| `postcss` | `8.5.35` | MIT |
| `postcss-load-config` | `3.1.4` | MIT |
| `postcss-safe-parser` | `7.1.0` | MIT |
| `postcss-scss` | `4.0.9` | MIT |
| `postcss-selector-parser` | `7.2.1` | MIT |
| `prelude-ls` | `1.2.1` | MIT |
| `prettier` | `3.10.3` | MIT |
| `prettier-plugin-svelte` | `4.2.0` | MIT |
| `prettier-plugin-tailwindcss` | `0.8.1` | MIT |
| `punycode` | `2.3.1` | MIT |
| `qified` | `0.13.4` | MIT |
| `readdirp` | `4.1.2` | MIT |
| `rolldown` | `1.5.1` | MIT |
| `sade` | `1.8.1` | MIT |
| `semver` | `7.8.6` | ISC |
| `shebang-command` | `2.0.0` | MIT |
| `shebang-regex` | `3.0.0` | MIT |
| `sirv` | `3.0.2` | MIT |
| `source-map-js` | `1.3.0` | BSD-3-Clause |
| `std-env` | `4.3.0` | MIT |
| `svelte` | `5.63.0` | MIT |
| `svelte-check` | `4.8.1` | MIT |
| `svelte-eslint-parser` | `1.13.0` | MIT |
| `tailwindcss` | `4.3.5` | MIT |
| `tapable` | `2.3.6` | MIT |
| `tinybench` | `6.2.5` | MIT |
| `tinyexec` | `1.6.0` | MIT |
| `tinyglobby` | `0.2.17` | MIT |
| `totalist` | `3.0.1` | MIT |
| `ts-api-utils` | `2.5.0` | MIT |
| `type-check` | `0.4.0` | MIT |
| `typescript` | `6.0.3` | Apache-2.0 |
| `typescript-eslint` | `8.76.0` | MIT |
| `undici-types` | `8.9.0` | MIT |
| `uri-js` | `4.4.1` | BSD-2-Clause |
| `util-deprecate` | `1.0.2` | MIT |
| `vite` | `8.4.4` | MIT |
| `vitefu` | `1.1.4` | MIT |
| `vitest` | `5.1.2` | MIT |
| `which` | `2.0.2` | ISC |
| `why-is-node-running` | `3.2.1` | MIT |
| `word-wrap` | `1.2.5` | MIT |
| `yaml` | `1.10.3` | ISC |
| `yocto-queue` | `0.1.0` | MIT |
| `zimmerframe` | `1.1.5` | MIT |
