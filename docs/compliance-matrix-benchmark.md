# Defender compliance matrix benchmark (2,500 devices)

Recorded for `P2.5 · Policy editing and the compliance matrix` (`D-25`, `DF-65`, `MT-129`, `Q-50`).

## Test machine and conditions

- **Date:** 2026-12-21
- **Operating system:** macOS (`darwin 27.3.0`)
- **CPU:** Apple M5 (10 cores)
- **Memory:** 32 GiB RAM
- **PostgreSQL:** `PostgreSQL 18.7 (Homebrew) on aarch64-apple-darwin27.2.0, compiled by Apple clang version 21.0.0 (clang-2100.4.1.1), 64-bit`
- **Node.js:** `v26.13.1`
- **Browser:** Headless Chromium (Playwright `1.65.1`, `1280 × 800` viewport, real TLS loopback origin + real `ownrmm-server` debug binary + throwaway PostgreSQL 18.7 database)
- **System load average:** `3.61, 3.12, 3.37` before; `3.48, 3.10, 3.36` after
- **Command:**

```sh
OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test node web/scripts/benchmark-compliance.mjs
```

## Dataset

Seeded into a freshly migrated throwaway PostgreSQL 18.7 database (migration `0013_compliance_matrix.sql`, followed by `ANALYZE`), representing a 2,500-device fleet across 5 tenants and 25 sites (`100` devices per site, `500` per tenant):

| Metric | Count | Breakdown |
| --- | ---: | --- |
| Active tenants | 5 | Harbour Health, Northwood Legal, Cascade Logistics, Summit Manufacturing, Meridian Finance |
| Sites | 25 | 5 sites per tenant |
| Devices | 2,500 | 100 devices per site |
| `device_policy_reports` rows | 2,400 | 2,350 with 40 settings + 50 with `policy_sha256 = NULL` (`no_policy_applied`); 100 never reported |
| `app.compliance` rows | 94,000 | 40 Defender settings per reporting device |
| `compliant` | 1,500 | Current reports within `Q-50` threshold |
| `drifting` | 300 | 150 `drift` + 150 `repaired` |
| `failing` | 250 | 50 each: `defender_off`, `managed_elsewhere` (all 6 `DF-39` authorities), `not_auditable`, `error`, blocking `not_enforced` |
| `not_applicable` | 100 | 39 `not_applicable` + 1 `not_enforced (observation_only)` |
| `stale` | 200 | 100 `receipt_expired` with resumed heartbeats (`connected = true`, `last_seen_at = now() - 12s`), 50 `observation_expired`, 25 `ambiguous_observation_time` (`device_wall_clock`), 25 `policy_superseded` |
| `unknown` | 150 | 100 `never_reported` + 50 `no_policy_applied` |

## Results

Initial `/compliance` page load across all 2,500 devices: **`603.2 ms`** (all 6 summary cards rendered exact counts: `1,500` / `300` / `250` / `100` / `200` / `150`, with 0 console or page errors).

Each theme ran **30 distinct filter changes** covering all 6 compliance status cards, all 9 `DF-56` setting state pills, all 6 `DF-39` controlling authorities, tenant and site dropdown switches, substring hostname search, combined filter, and full resets. Each measurement spans from initiating the UI filter action to the updated response reaching `data-loading="false"` and painting across two `requestAnimationFrame` ticks.

| Theme | Changes | Min | p50 | **p95** | Max | Mean | Budget (`<= 1,000 ms`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **Light** | 30 | `64.4 ms` | `131.4 ms` | **`149.8 ms`** | `149.8 ms` | `117.9 ms` | **PASS** (6.7× headroom) |
| **Dark** | 30 | `65.0 ms` | `131.1 ms` | **`148.7 ms`** | `149.8 ms` | `114.0 ms` | **PASS** (6.7× headroom) |

### PostgreSQL 18.7 query plans (`mt_129_compliance_matrix_query_plans_at_2500_devices`)

Measured separately in `crates/ownrmm-db/src/tests/policy.rs` (`2,500` devices, `94,300` `app.compliance` rows):

- `app.x_sa_defender_compliance_summary`: **`16.28 ms`** (reads pre-aggregated `device_policy_reports`, zero scan of `app.compliance`)
- `app.x_sa_defender_compliance_devices` (`status = 'failing'`, page of 100): **`4.53 ms`**
- `app.x_sa_defender_compliance_diffs` (page diffs): **`0.021 ms`** (`Index Scan using compliance_tenant_device_differing`)
