# Security

## Reporting a vulnerability

[Report a vulnerability privately](https://github.com/dunamismax/ownrmm/security/advisories/new). On
[github.com/dunamismax/ownrmm](https://github.com/dunamismax/ownrmm), open
**Security**, then **Report a vulnerability**. Please do not open a public issue
or a discussion for one.

Say what an attacker needs to begin with, what they gain, and the commit you
tested. Please leave out real hostnames, credentials and other people's data. A
report against made-up data on your own machine is enough.

## What is covered

There is no supported public release yet. The [Windows build record](docs/deploying.md#windows-platforms-and-builds)
distinguishes unsigned CI builds from owner-signed lab versions. Neither is
recommended for production. Reports against the current `main` branch are
welcome: the server, the Windows agent, the console, the install scripts and
[ownrmm.com](https://ownrmm.com). Development builds are unsigned and meant only
for disposable lab machines, so do not put one on a computer you depend on.

Please test only an instance you run yourself. Do not test someone else's
server or machines, or the host behind ownrmm.com.

## Advisories and review status

Read [public security advisories](https://github.com/dunamismax/ownrmm/security/advisories).
Use the [redacted lab report instructions](CONTRIBUTING.md#feedback-from-operators)
only for ordinary bugs. If the impact is unclear, use the private channel.

Contributors completed an [internal security audit](docs/security-review.md).
There has been **no independent third-party security review**. Phase 5 and
other changes since the audit still require review, and the [hostile-server
test](docs/hostile-server-proof.md) must run again on the release candidate.

## What the design promises

- [Threat model](docs/spec/threat-model.md): what each attacker can do, the
  control for it, and [what remains](docs/spec/threat-model.md#6-what-remains).
- [Server security](docs/security.md): the limits, headers and account rules the
  server enforces today.
