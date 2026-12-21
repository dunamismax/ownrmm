# Security

## Reporting a vulnerability

Report it in private, through GitHub's private vulnerability reporting: on
[github.com/dunamismax/ownrmm](https://github.com/dunamismax/ownrmm), open
**Security**, then **Report a vulnerability**. Please do not open a public issue
or a discussion for one.

Say what an attacker needs to begin with, what they gain, and the commit you
tested. Please leave out real hostnames, credentials and other people's data. A
report against made-up data on your own machine is enough.

## What is covered

OwnRMM has no release yet. Reports against the current `main` branch are
welcome: the server, the Windows agent, the console, the install scripts and
[ownrmm.com](https://ownrmm.com). Development builds are unsigned and meant only
for disposable lab machines, so do not put one on a computer you depend on.

Please test only an instance you run yourself. Do not test someone else's
server or machines, or the host behind ownrmm.com.

## What the design promises

- [Threat model](docs/spec/threat-model.md): what each attacker can do, the
  control for it, and [what remains](docs/spec/threat-model.md#6-what-remains).
- [Server security](docs/security.md): the limits, headers and account rules the
  server enforces today.
