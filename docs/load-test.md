# Load, Calibration, and Resilience Plan (`P6.1a`, `P6.1b`, `P6.1`)

Pre-baseline calibration, resource limits, rate-limit model, predicted reconnect bounds, failure-detection proofs, and reusable commands for proving `ownrmm-server` under steady fleet load and reconnect storms (`D-23`, `D-25`, `R-9`, `Q-15`, `Q-62`, `Q-63`, `Q-136`, `TM-10`, `TM-11`, `TM-13`, `TM-15`, `TM-41`, `TM-47`, `TM-56`, `PR-104`, `PR-118`, `PR-145`, `PR-149`, `PR-195`, `MT-23`, `MT-40`, `MT-84`, `MT-315`–`MT-317`).

All parameters and predicted bounds in Sections 1–5 are written down **before** running the `P6.1b` 30-minute steady-load baseline and `P6.1` reconnect storm on the host.

## 1. Isolated Staging Boundary

Load tests never run against a production tenant, never change DNS records, never modify Caddy fragments or systemd units, and never enroll against the live production `ownrmm-server` listeners (`4341` / `4342`).

| Control | Staging value / enforcement |
| --- | --- |
| Harness binary | Standalone example target `crates/ownrmm-server/examples/load_generator.rs` (zero code compiled into the production `ownrmm-server` binary; zero external crates added) |
| Wrapper script | `deploy/load-test.sh` (fail-closed pre-flight checks, load-average & `/metrics` capture, nonzero exit on any receipt or `stage_full` anomaly) |
| Target listeners | Isolated staging loopback sockets (e.g. `127.0.0.1:4441` agent, `127.0.0.1:4442` operator, `127.0.0.1:4443` `/metrics`); both `load_generator` and `deploy/load-test.sh` refuse non-loopback targets unless `--allow-non-loopback-staging` is passed explicitly |
| Staging tenant | Dedicated isolated tenant created with name `load-staging-*` (refused otherwise unless `--allow-any-tenant-name` is passed) and `signed_script_mode = false` inside the staging instance |
| Staging database | Dedicated disposable PostgreSQL 18 database provisioned with the three-role contract (`<db>_owner`, `<db>_migration`, `<db>_web`, connection limit `12` per role, `statement_timeout = 30s`, `idle_in_transaction_session_timeout = 30s`; `MT-23`) |
| Secret handling | Proxy marks (`OWNRMM_AGENT_PROXY_SECRET`, `OWNRMM_OPERATOR_PROXY_SECRET`) and staging operator credentials are passed strictly via files (`--*-file`) or environment variables — never on argv and never written to stdout, stderr, or reports |
| Dynamic DNS failover (`P6.1`) | Simulated strictly in isolation via `--storm-at-secs <T> --storm-agent-url <ws://127.0.0.1:PORT2>` targeting a second staging loopback socket (zero real DNS changes) |

## 2. Workload Parameters & Client Address Distribution

The agent count is a CLI parameter (`--agents <N>`, default `500`, configurable up to `10,000` per `Q-136`).

| Parameter | `P6.1b` Steady Baseline | `P6.1` Storm & Recovery | `P17.2` Scaling Probe (`Q-136`) |
| --- | --- | --- | --- |
| `--agents` | `500` | `500` (plus ceiling step-up) | `2,500` (stepped from `500` upward) |
| Peer mix (`PR-149`) | `500` modern (or `480` modern / `15` oldest-job / `5` no-feature) | `485` modern, `10` oldest-job (`job.start-grant` only), `5` no-feature (`[]`) | Same ratio |
| `--duration-secs` | `1800` (30 minutes minimum) | `600`–`1800` with mid-run storm & server restart | `1800` |
| `--client-ips` (distributed profile) | `50` distinct RFC 2544 benchmark-range IPs (`198.18.0.1`–`198.18.0.50`, `10` agents/IP) | `50` distinct IPs (`10` agents/IP) | `250` distinct IPs (`10` agents/IP) |
| `--client-ips` (single-NAT profile) | N/A (tested in `P6.1`) | `1` shared IP (`198.18.0.1`, all `N` agents behind one NAT) | `1` shared IP (reproducing `P1.11` `429` queue) |
| `--enroll-client-ips` | `50` (`10` enrollments/IP <= `30/5m/IP`) | `max(client_ips, ceil(agents / 25))` | `100` (`25` enrollments/IP <= `30/5m/IP`) |
| `--heartbeat-interval-secs` | `60` (`PR-50` default; `~8.33` heartbeats/s fleet-wide) | `60` | `60` (`~41.67` heartbeats/s) |
| `--inventory-interval-secs` | `300` (canonical `os` + `hardware` sections via `inventory.v1`) | `300` | `300` |
| `--job-interval-secs` | `30` (`25` jobs/batch = `~1,500` jobs over 30 min) | `30` (including jobs in flight across restart & storm) | `30` (`50`–`100` jobs/batch) |
| `--job-output-bytes` | `4,096` B (`4 KiB` bounded stdout per job; verified up to `262,144` B cap `Q-11`) | `4,096` B (`16,384` B test batches for multi-chunk output) | `4,096` B |
| `--churn-rate` | `0.02` (`2%` of fleet / min voluntary disconnect + `PR-104` reconnect = `~10` churns/min) | `0.02` outside storm window | `0.02` |
| `--storm-jitter-max-secs` | `30` (`PR-104` first wait `Uniform[1 s, 30 s]`) | `30` | `30` |

## 3. Server Rate Limits, Stage Caps & Host Resource Boundaries

### 3.1 Application rate limits & connection/stage bounds (`crates/ownrmm-server/src/{ratelimit.rs,state.rs}`, `docs/security.md` §5–§6)

| Boundary | Enforced Value | Behavior when exceeded |
| --- | --- | --- |
| Enrollment requests (`Rule::ENROLL_REQUESTS`) | `30` per `5 min` / client IP | `429 rate_limited` + `Retry-After` |
| Enrollment refusal lockout (`LockoutRule::ENROLL_REFUSALS`, `PR-159`) | `10` refusals in `10 min` -> `10 min` lockout | `429 rate_limited` |
| Channel upgrades (`Rule::CHANNEL_UPGRADES`, protocol §16) | `600` per `60 s` / client IP (Caddy `ownrmm_agent_channel`: `720/60s`) | `429 rate_limited` + `Retry-After` |
| Operator API requests (`Rule::OPERATOR_REQUESTS`) | `600` per `60 s` / client IP (Caddy `ownrmm_operator_api`: `720/60s`) | `429 rate_limited` + `Retry-After` |
| Failed handshakes (`LockoutRule::HANDSHAKE_FAILURES`) | `30` per `60 s` / IP -> slowed to `2` concurrent for `60 s` | Queued up to `10 s` handshake timeout (no `429`) |
| Agent DB admission (`agent_db_concurrency`, `agent_db_wait`) | `4` concurrent server-wide, `10 s` wait | `503 unavailable` (retried by agent) |
| Agent open connections (`agent_connections`) | `8,192` | Listener pauses accept; `500` agents = `6.1%`, `2,500` = `30.5%` |
| Agent header-wait room (`agent_waiting`) | `1,024` (`60 s` header timeout) | Displaces oldest waiter & increments `ownrmm_stage_full_total{listener="agent"}` |
| Agent arriving-bodies room (`agent_bodies`) | `256` (`10 s` body timeout) | `503 unavailable` & increments `ownrmm_stage_full_total{listener="agent"}` |
| Agent upgrade room (`agent_upgrades`) | `4,096` (`12 s` listener backstop / `10 s` handshake timeout) | Displaces oldest incomplete upgrade & increments `ownrmm_stage_full_total{listener="agent"}` |
| Operator open connections / rooms | `512` total, `128` waiting, `64` bodies, `32` upgrades | Displaces oldest waiter & increments `ownrmm_stage_full_total{listener="operator"}` |
| Per-connection frame rate & outbound queue | `20` frames/s sustained (`64` burst) inbound; `64` frames outbound (`5 s` write timeout) | `bye { reason: "rate_limited" }` + close `4429` |
| Presence batch flushing (`MT-40`) | `1 s` tick, `5,000` devices/batch, `60 s` steady-state per-device write interval | Amortizes `500` connects into `~17`–`30` batched SQL calls |
| Metric ingestion batching (`MT-124`, `Q-104`) | `5 s` flush interval, `5,000` samples/batch, `10,000` queue cap | `500` agents @ `60 s` = `~42` samples per `5 s` flush |
| Job dispatch claim concurrency (`PR-145`) | `4` concurrent `claim_queued_jobs` transactions server-wide + `1` dedicated `LISTEN` connection | Protects pool headroom during job bursts and storms |

### 3.2 Host hardware, PostgreSQL & systemd resource caps (`ubuntu-vm`, verified read-only 2026-12-29)

| Resource | Configured Cap / Host Capacity | Source |
| --- | --- | --- |
| Host compute & memory | `8` vCPUs, `7.2 GiB` RAM (`5.6 GiB` available idle), `4.0 GiB` swap | `ubuntu-vm` (`nproc`, `free -h`) |
| Host disk | `503 GB` single filesystem (`267 GB` free, `45%` used) | `ubuntu-vm` (`df -h /`) |
| PostgreSQL cluster | PostgreSQL `18.7`, `max_connections = 100` (`97` non-superuser), `ownrmm_web` role limit `12` | `deploy/README.md`, `Q-15`, `MT-23` |
| Server DB pool | `OWNRMM_DATABASE_POOL = 10` (`<= 10` pool + `1` `LISTEN` + `1` candidate `<= 12`) | `config.rs`, `Q-15` |
| `MemoryHigh` / `MemoryMax` | `1G` / `2G` | `deploy/50-resource-boundaries.conf` (`Q-15`) |
| `CPUQuota` | `400%` (4 of 8 vCPUs) | `deploy/50-resource-boundaries.conf` (`Q-15`) |
| `TasksMax` | `256` | `deploy/50-resource-boundaries.conf` |
| `LimitNOFILE` | `16384` (exceeds `8,192` agent + `512` operator + DB sockets) | `deploy/50-resource-boundaries.conf` |
| `TimeoutStopSec` / `drain_timeout` | `30s` systemd / `10s` server graceful drain | `deploy/ownrmm-server.service`, `state.rs` |
| Release binary | Production release build (`cargo build --locked --release`, zero `dev-*` features, `OWNRMM_REVISION` set) | `deploy/update.sh`, `AGENTS.md §10` |

## 4. Predicted Reconnect Bounds (Written Before Steady-Load & Storm Testing)

When all $N$ connected agents lose their WebSocket simultaneously at $t = 0$:

1. **First-attempt spread (`PR-104`):** Each agent draws an independent uniform delay $W_1 \sim \mathrm{Uniform}[1\text{ s}, 30\text{ s}]$. Average arrival rate across the `29 s` window is $\lambda_1 = N / 29\text{ s}$:
   - $N = 500$: $\lambda_1 \approx 17.24\text{ attempts/s}$ ($\approx 1{,}034\text{ attempts/min}$ fleet-wide).
   - $N = 2{,}500$: $\lambda_1 \approx 86.21\text{ attempts/s}$ ($\approx 5{,}172\text{ attempts/min}$ fleet-wide).
2. **Database handshake admission (`agent_db_concurrency = 4`):** Each handshake executes one primary-key lookup on `app.devices` ($t_{\text{db}} \approx 1\text{–}3\text{ ms}$, conservatively $5\text{ ms}$ under load) plus Ed25519 verification in Rust ($\approx 0.05\text{ ms}$). Four concurrent DB slots sustain $4 / 0.005 = 800\text{ handshakes/s}$ conservatively:
   - At $N = 500$: DB admission utilization $\rho \approx 17.24 / 800 \approx 2.2\%$ (zero queueing near `agent_db_wait = 10 s`).
   - At $N = 2{,}500$: DB admission utilization $\rho \approx 86.21 / 800 \approx 10.8\%$.
3. **Stage room occupancy (`Q-62`, `Q-63`):** With `agent_waiting = 1,024` and `agent_upgrades = 4,096`, peak in-flight handshakes during a `500`-agent storm ($\approx 17.24\text{ /s} \times 0.05\text{ s} < 2$ concurrent on loopback, or $< 20$ even across `1 s` WAN RTT) remain orders of magnitude below both caps. Therefore, `ownrmm_stage_full_total{listener="agent"}` delta is predicted to be **`0`**. Any nonzero delta on the agent listener means real connections were displaced and triggers `Q-62` / `Q-63` tuning.
4. **Per-IP rate-limit governing (`Rule::CHANNEL_UPGRADES = 600 / 60 s / IP`, `PR-106`, `PR-107`, `PR-195`):**

| Scenario | Agents ($N$) | Client IPs ($K$) | Expected HTTP `429` | Expected Median / Completion | **Hard Pre-Test Pass Bound** |
| --- | ---: | ---: | --- | --- | --- |
| **A. Distributed fleet, immediate failover / DNS switch** | `500` | `50` (`10`/IP) | `0` | `~31`–`35 s` (`max(W_1) = 30 s` + handshake) | **`<= 45 s`**, `stage_full_agent == 0` |
| **B. Distributed fleet, `5 s` server restart outage** | `500` | `50` (`10`/IP) | `0` | `~75`–`90 s` (subset landing in `5 s` outage draws $W_2 \in [30, 60]\text{ s}$) | **`<= 95 s`**, `0` lost/duplicated jobs |
| **C. Single shared NAT IP, fresh window** | `500` | `1` (`500`/IP) | `0` (`500 <= 600`) | `~31`–`35 s` | **`<= 45 s`**, `stage_full_agent == 0` |
| **D. Single shared NAT IP, post-outage retry / `> 600` (`PR-195`)** | `800` | `1` (`800`/IP) | `~200` (`1` overflow window) | `~95`–`115 s` (`600` in min 1, `200` in min 2 + jitter) | **`<= 130 s`** (matches `P1.11` ~2 min) |
| **E. Scaling projection: distributed fleet (`Q-136` / `P17.2`)** | `2,500` | `250` (`10`/IP) | `0` | `~32`–`40 s` | **`<= 60 s`**, `stage_full_agent == 0` |
| **F. Scaling projection: single shared NAT IP (`P1.11`, `PR-195`)** | `2,500` | `1` (`2,500`/IP) | `>= 1,900` (`>= 5` windows of `600/min`) | `~390 s` (`~6.5 min`) | **`<= 420 s` (`7 min`)** (rate limit unchanged by design) |

5. **Steady-state resource predictions for `500` agents (`P6.1b`):**
   - `ownrmm-server` RSS: predicted **`<= 150 MiB`** (headroom `> 85%` below `MemoryHigh=1G`, `> 92%` below `MemoryMax=2G`).
   - `ownrmm-server` CPU: predicted **`< 30%`** of 1 core steady-state (headroom `> 92%` below `CPUQuota=400%`).
   - DB pool active connections: predicted **`1`–`3` active** steady-state, **`<= 5` peak** out of `10` (`<= 12` role limit).
   - Heartbeat RTT `p99`: predicted **`<= 50 ms`** on loopback staging.
   - Job dispatch -> `job.result_ack` `p99`: predicted **`<= 2,000 ms`** under `25`-job batches.
   - Job accounting: **`0`** lost/omitted jobs, **`0`** duplicated executions/receipts, **`100%`** server-computed SHA-256 hash matches (`PR-129`).

## 5. Pre-Baseline Host Checklist (Required Before `P6.1b` & `P6.1`)

Before running the 30-minute `P6.1b` baseline or `P6.1` storm on `ubuntu-vm`:

1. **Shut down `Q-21` lab VMs:** Have the authorized operator shut down all `Q-21` Windows lab VMs (and confirm no local QEMU/UTM/build jobs are competing for CPU, memory, or I/O).
2. **Confirm host quietness & zero deploy/backup overlap:** Verify `/run/web-deploy/lock` is free, `ubuntu-vm-backup.service` is inactive, `systemctl --failed` is empty, and 1-minute load average is low (`< 1.0` on 8 vCPUs). Record the pre-run load average beside all timings (`AGENTS.md §5`).
3. **Confirm neighbor site baseline:** Check every neighboring Caddy site on `ubuntu-vm` before starting, monitor them periodically during the 30-minute run, and re-verify afterwards. **On any host contention or any degraded neighboring site, abort immediately and discard the baseline (`R-9`).**
4. **Capture DB & WAL start/end baselines:** Record `pg_database_size('<staging_db>')`, `pg_current_wal_lsn()` (via `pg_wal_lsn_diff`), `df -h /`, `systemd` unit `MemoryCurrent`/`CPUUsageNSec`/`TasksCurrent`, and loopback `/metrics` before and after the run.

## 6. Commands

### 6.1 Offline verifier self-test (proves omitted, duplicated, and hash-corrupt detection)

```sh
./deploy/load-test.sh --self-test --profile debug
```

### 6.2 `P6.1b` 30-minute steady-load baseline (500 agents, isolated staging instance)

```sh
./deploy/load-test.sh \
  --nice \
  --agent-url ws://127.0.0.1:4441/v1/agent/channel \
  --operator-url http://127.0.0.1:4442 \
  --metrics-url http://127.0.0.1:4443/metrics \
  --agent-origin agent.staging.internal \
  --operator-origin http://127.0.0.1:4197 \
  --agent-proxy-secret-file /path/to/staging-agent.mark \
  --operator-proxy-secret-file /path/to/staging-operator.mark \
  --operator-email load-admin@staging.internal \
  --operator-password-file /path/to/staging-pass.txt \
  --operator-totp-secret-file /path/to/staging-totp.txt \
  --tenant-name load-staging-p61b-500 \
  --agents 500 \
  --oldest-peer-count 10 \
  --no-feature-peer-count 5 \
  --client-ips 50 \
  --duration-secs 1800 \
  --heartbeat-interval-secs 60 \
  --inventory-interval-secs 300 \
  --job-interval-secs 30 \
  --jobs-per-batch 25 \
  --job-output-bytes 4096 \
  --churn-rate 0.02 \
  --reconcile-timeout-secs 60 \
  --report-json artifacts/p61b-500.json \
  --report-md artifacts/p61b-500.md
```

### 6.3 `P6.1` isolated reconnect storm with address switch

```sh
./deploy/load-test.sh \
  --nice \
  --agent-url ws://127.0.0.1:4441/v1/agent/channel \
  --storm-agent-url ws://127.0.0.1:4451/v1/agent/channel \
  --operator-url http://127.0.0.1:4442 \
  --metrics-url http://127.0.0.1:4443/metrics \
  --agent-origin agent.staging.internal \
  --operator-origin http://127.0.0.1:4197 \
  --agent-proxy-secret-file /path/to/staging-agent.mark \
  --operator-proxy-secret-file /path/to/staging-operator.mark \
  --operator-email load-admin@staging.internal \
  --operator-password-file /path/to/staging-pass.txt \
  --operator-totp-secret-file /path/to/staging-totp.txt \
  --tenant-name load-staging-p61-storm \
  --agents 500 \
  --oldest-peer-count 10 \
  --no-feature-peer-count 5 \
  --client-ips 50 \
  --duration-secs 180 \
  --job-interval-secs 15 \
  --jobs-per-batch 25 \
  --job-output-bytes 4096 \
  --storm-at-secs 60 \
  --storm-jitter-max-secs 30 \
  --predicted-reconnect-bound-secs 45 \
  --report-json artifacts/p61-storm-500.json \
  --report-md artifacts/p61-storm-500.md
```

Add `--client-ips 1` to test single-NAT admission throttling (`600/min/IP`). Add `--inject-omit-receipt`, `--inject-duplicate-receipt`, or `--inject-corrupt-hash` to prove nonzero failure detection against any staging instance.

## 7. `P6.1a` Calibration & Failure-Detection Evidence (2026-12-29)

Measured on a disposable local PostgreSQL 18.7 (`UTF8`/`C`, three-role provisioned) staging instance on Apple Silicon macOS (host load average `1.54 2.14 2.96` -> `1.49 2.10 2.93`; not a substitute for the `ubuntu-vm` `P6.1b` host baseline):

1. **Automated PostgreSQL 18 suite (`crates/ownrmm-server/src/tests/load_calibration.rs`):**
   - `p6_1a_load_generator_offline_self_test_and_safety_guards`: verified `--self-test` (`clean(10/10)`, `omitted`, `duplicated`, `corrupt_hash`), non-loopback target refusal, and `deploy/load-test.sh` non-loopback and non-`load-staging-*` tenant refusals (exit `2`).
   - `p6_1a_pr_104_pr_149_mt_40_mt_315_real_protocol_calibration_storm_and_synthetic_failure_detection`: against a real `ownrmm-server` with loopback `/metrics` enabled:
     - Clean run (`8` agents: `5` modern, `2` oldest `job.start-grant` peers, `1` no-feature `PR-149` peer; `4` client IPs; storm at `2 s` with `1 s` jitter): exit `0`, `100%` job grant/execution/completion/SHA-256 match, `8/8` storm reconnect within bound, `0` protocol errors, `ownrmm_stage_full_total{listener="agent"}` delta `= 0`.
     - `--inject-omit-receipt`: exited **`1`**, `passed = false`, reported exact missing job UUID in `reconciliation.omitted_receipt_job_ids` and stderr (`omitted job receipts`).
     - `--inject-duplicate-receipt`: exited **`1`**, `passed = false`, reported exact duplicated job UUID in `reconciliation.duplicated_receipt_job_ids` and stderr (`duplicated job receipts`).
     - `--inject-corrupt-hash`: exited **`1`**, `passed = false`, reported exact mismatched job UUID in `reconciliation.hash_mismatch_job_ids` and stderr (`job output hash mismatches`).
2. **Real-binary 50-agent local staging calibration (`ownrmm-server` + `ownrmm-cli bootstrap` + `deploy/load-test.sh`):**
   - `50/50` agents enrolled and connected (`43` modern, `5` oldest-job, `2` no-feature) across `10` simulated client IPs (`12 s` steady window + storm at `6 s`, `3 s` jitter).
   - Heartbeat RTT: `100/100` acks, `p50 = 5.03 ms`, `p95 = 17.41 ms`, `p99 = 21.72 ms`, `max = 24.47 ms`.
   - Jobs (`4,096 B` output): `45/45` issued, `45/45` granted, `45/45` executed once, `45/45` finished exit `0`, `45/45` server-computed SHA-256 matched (`p50 = 31.75 ms`, `p95 = 328.36 ms`, `p99 = 864.31 ms`), `0` omitted, `0` duplicated, `0` mismatches, `0` protocol errors, `0` HTTP `429`s.
   - Reconnect storm: `50/50` agents reconnected in `2.99 s` (within `<= 15.00 s` calibration bound).
   - Loopback `/metrics`: `ownrmm_stage_full_total{listener="agent"}` delta `= 0`, `operator` delta `= 0`, peak active agent connections `50 / 8,192` (`0.61%`), peak job queue depth `0`.

## 8. `P6.1b` & `P6.1` Host Results (Pending Execution)

*To be recorded after the authorized operator confirms `Q-21` lab VMs are shut down and the 30-minute `P6.1b` baseline and `P6.1` reconnect storm + server restart + stalled-DB runs execute on `ubuntu-vm`.*
