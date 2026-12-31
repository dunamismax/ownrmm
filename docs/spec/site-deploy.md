# Public site deployments (P5.5a1)

D-8, D-21 and Q-7 apply. This implements the static deployment rules in the
host web platform contract §§4, 8, 9 and 11 and its privilege separation
manual, read on 2026-12-31. The shared dispatcher does not list this site.
Keep the installed tools and the serving configuration unchanged.

* **TM-75.** Review one full commit on a trusted workstation. Require both
  main tips to match before preparation and again before activation.
  Transfer only the fixed deployment controls from that commit, including
  the fragment, module context, guides and complete smoke imports. Check
  the independent digest before writing or executing them. Require fresh
  root-owned storage with protected ancestry and exact contents. Refuse
  links. Before launching the driver and again on phase entry, require a
  root:root 0700 review directory with exactly release.py for sync, plus
  start for build, plus both start and ready for activation. Require
  nonempty single-link root:root 0600 regular files up to 8 MiB.
  Never execute a checkout or build product as root. Keep the
  environment clean and close inherited descriptors in children.
* **TM-76.** Under the shared lock, fast-forward the clean main checkout
  as its owner only. Check HEAD and origin/main and run the host conformance
  check unprivileged on the entire site export (site, site deployment
  folder and five Markdown guides). On refusal, reconcile every finding and
  the summary. Report only totals and counts for fixed categories, mapping
  unknown categories to other. Retain one sanitized category per finding
  in a private sibling file outside the phase inventory. Never forward
  checker text or paths. Treat execution failures, malformed counts and
  output above 1 MiB as execution errors. Neither failure allows a build.
  Outside the lock stream that commit's
  Git archive between unprivileged accounts. Use the installed driver's
  builder isolation and limits, with a fresh private home and browser
  directory. Require pinned tools, frozen install, check, lint, unit tests,
  build, Chromium and local revision smoke. No shared cache or system
  install. Pass only REVISION and build to promotion.
* **TM-77.** Use web-promote once. On the protected copy require root-owned
  0755 directories and single-link 0644 regular files. Require both full
  revisions with exactly one LF, the seven pages, reviewed static assets,
  referenced hashed stylesheets, notices and no other paths. Recheck pages
  with the reviewed smoke module without privilege. Reject scripts and
  client data. Add only the reviewed deploy/Caddyfile and a sorted
  SHA256SUMS of every other file outside the public tree. Require the
  installed fragment to match, caddy-apply --check and static-probe
  candidate (clean paths, exact bytes, headers and a real 404). Bind
  readiness to the verified directory, digests, controls and starting
  state only after all checks succeed.
* **TM-78.** Require the inherited exclusive deploy lock on descriptor 9
  for both locked steps. Before switching, recheck checkout, controls,
  inventory including extra paths, fragment, incumbent and preserved state
  (other current links, units and shared proxy files). Require a descendant
  commit, absent destination and same-filesystem rename. Check readability
  as the serving account before atomically replacing the absolute current
  link. Never apply or reload. Verify the actual link, static-probe live,
  unprivileged local HTTPS public revision smoke and preservation before
  recording success. Stop on failure. Report the observed link, retain
  evidence and fix forward. Never revert a switch.

Prove the transitions with disposable fixtures, including refusals at
each boundary and live-check failure after switching. Separately check a
real site build, Chromium and the local fragment. Host execution and
external browser checks belong to the later solo deployment under P5.5a.

## Second reading, 2026-12-31

The independent reading added proof of an already-held lock, an exact
initial file set, binding the original incumbent and protected inventory
across phases, checking every file as the reader, and checking preservation
even on live failure. Include unlocked descriptors, extra newlines, extra
files or empty directories, replaced candidates and probe failures in tests.

The follow-up reading after independent testing required the exact entry
set both before launch and inside the driver, including premature records
and extra links. It also required repeated and unknown checker categories,
a bounded response, safe evidence and a distinct execution failure. Tests
exercise the archive pipe with an inert checker and both output streams.
