# The agent on Windows

| Folder | What it has |
| --- | --- |
| [msi/](msi/README.md) | **The agent's Windows Installer package:** its properties, Group Policy, its events, how it is built and tested. This is how the agent is installed |
| [provisioning-proof/](provisioning-proof/README.md) | The proof of where Windows Installer writes what it is given, and that the enrollment token is not there (`P4.4a`) |

**[Deploying the agent](../../docs/deploying.md)** is the guide for administrators: one PC, another management tool, a domain, how to check the package, and what to do when Windows or an antivirus blocks it.

## A PC that the old scripts installed

Until `P4.4`, two unsigned scripts installed and removed the agent on lab machines. Install the package over such an agent: the PC stays the same device. After that, remove it like any package, with `msiexec /x`.

## A PC that the server no longer knows (`PR-133`, `Q-55`)

If the server was restored from a backup that is older than the PC's enrollment, it refuses the PC (close code `4401`). A new token alone does not change that, because an enrolled agent keeps its identity. An administrator of the PC gives the identity up, in a prompt with administrator rights:

```powershell
# Writes the request and the new token into their protected place and restarts the service. The agent then erases its keys
# and enrolls as a new device. The token comes on standard input, from wherever you keep it:
<protected-token-pipe> | & 'C:\Program Files\OwnRMM\ownrmm-agent.exe' reset-identity --enroll-token-stdin --restart
```
