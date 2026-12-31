# OwnRMM architecture

A Windows PC initiates every connection to OwnRMM. A technician uses a browser to request work. The two meet at one Rust server, but they use separate HTTPS origins and separate APIs. The server can deliver a request. In signed-script mode the agent decides locally whether the request has authority to run.

## Two ways in

| Client | At Caddy | At `ownrmm-server` |
| --- | --- | --- |
| Windows service (`ownrmm-agent`) | Agent origin, TCP 443, outbound TLS 1.3 from the PC | Enrollment, authenticated WebSocket channel and release downloads under `/v1/agent/` |
| Operator's browser | Operator origin, static console files | Operator API under `/api/v1/` and health check at `/healthz` |

Caddy terminates TLS and overwrites the client address and a different secret header value for each upstream. The [two API listeners](security.md#1-two-listeners) bind only to loopback and check their own proxy mark. The optional metrics listener stays local. Restrict operator access at the network boundary too.

The console is a static SvelteKit build. It loads its code and styles from its own origin and treats endpoint data as text. The [terminal](spec/terminal.md) has its own rules for control sequences. The public documentation site is separate and ships no JavaScript. Neither site needs a Node process in production.

## From enrollment to a result

1. **Enroll.** A short-lived token admits a device to one tenant and site. The PC makes its own device key and proves its identity on reconnect. The installer takes the tenant trust line independently from the tenant root holder. [Deploy an agent](deploying.md).
2. **Request work.** The server checks the operator's session, tenant role and any required fresh proof of identity. PostgreSQL 18 holds tenant data, the job queue and the audit chains. A change and its audit entry commit together. [Schema and tenant boundaries](schema.md).
3. **Authorize a script.** New tenants default to signed-script mode. On a trusted PC the operator reviews the script, parameters, targets, limits and expiry in `ownrmm-cli`. The agent checks the signature against a root-authorized list of operator keys. An automated rule can authorize multiple runs within its signed bounds. [Sign a script](signing.md).
4. **Execute and report.** The agent runs jobs as `SYSTEM`, journals work locally and returns bounded output over the channel. It can enforce cached policy while disconnected. The server schedules work and stores results without a separate broker. [Agent protocol](spec/protocol.md).

## What the server cannot authorize on its own

In signed-script mode the agent refuses an interactive shell. Weakening its [protection floor](spec/protection-floor.md) or removing the agent remotely requires signed approval. Outside this mode a compromised server can run arbitrary code as `SYSTEM`. In either mode the updater requires a manifest signed with an offline release key. The [signed file list for a first installation](deploying.md#verify-a-signed-release) serves a different purpose.

Containment depends on intact endpoints, keys, signing software and trustworthy initial installation. A compromised server can read stored data, suppress alerts, delay updates, deliver valid signed work, request restarts and misreport results. A signed script can itself do harm. See the [dated Windows proof](hostile-server-proof.md), [remaining risks](spec/threat-model.md#6-what-remains) and [review status](security.md#16-reporting-a-vulnerability).

## Where state lives

Use PostgreSQL on the same host, over loopback or the Compose kit's private network. Keep sealing keys independently recoverable, apart from database backups. Recovery needs a matching audit anchor, protected source permissions and a record of withdrawals made since the snapshot. Keep access blocked until reconciliation passes. The [self-hosting guide](self-hosting.md) covers local setup and [recovery under quarantine](self-hosting.md#restore-under-quarantine).
