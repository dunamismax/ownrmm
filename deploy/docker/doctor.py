"""TM-65, TM-66. Local operator checks. Child diagnostics never reach the terminal."""

import http.client
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

COMPOSE = ["docker", "compose"]
RUN = ["run", "--rm", "--no-deps", "--pull", "never", "-T"]
LOCAL = ("agent.localhost", "operator.localhost")
ROOT = "/data/caddy/pki/authorities/local/root.crt"


def require(ok, message):
    if not ok:
        sys.exit("doctor: " + message)


def run(args, message, *, stdin=b"", reasons=()):
    try:
        result = subprocess.run(args, check=False, input=stdin, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        sys.exit("doctor: " + message)
    if result.returncode:
        lines = (result.stdout + result.stderr).decode(errors="replace").splitlines()
        for reason in reasons:
            require(reason not in lines and "kit: " + reason not in lines, reason)
        sys.exit("doctor: " + message)
    return result.stdout.strip()


def config():
    endpoint = os.getenv("DOCKER_HOST")
    if not endpoint or os.getenv("DOCKER_CONTEXT"):
        endpoint = run(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            "cannot inspect local engine",
        ).decode()
    require(endpoint.startswith("unix://"), "use a local Docker socket")
    model = json.loads(
        run(COMPOSE + ["config", "--format", "json"], "check Compose configuration and both names")
    )
    services = model["services"]
    caddy = services["caddy"]
    env = caddy["environment"]
    names = env["KIT_AGENT"], env["KIT_OPERATOR"]
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    require(
        names[0] != names[1]
        and all(
            len(name) <= 253 and re.fullmatch(rf"({label}\.)+[a-z]([a-z0-9-]{{0,61}}[a-z0-9])?", name)
            for name in names
        ),
        "expected distinct lowercase DNS names",
    )
    server = services["server"]["environment"]
    require(
        server["OWNRMM_AGENT_ORIGIN"] == names[0]
        and server["OWNRMM_OPERATOR_ORIGIN"] == "https://" + names[1],
        "server and proxy origins disagree",
    )
    require(
        {k for k, v in services.items() if v.get("ports")} == {"caddy"}
        and len(caddy["ports"]) == 1
        and services["server"].get("network_mode") == "service:caddy",
        "only Caddy may publish a port",
    )
    binding = caddy["ports"][0]
    port = int(binding.get("published") or 0)
    host = binding.get("host_ip", "0.0.0.0")
    require(
        host in ("0.0.0.0", "127.0.0.1")
        and binding["target"] == 443
        and binding["protocol"] == "tcp"
        and (port == 443 or (host == "127.0.0.1" and 1024 <= port <= 65535)),
        "expected HTTPS on TCP 443",
    )
    require(
        model["networks"]["database"]["internal"] and list(services["db"]["networks"]) == ["database"],
        "database network must be private",
    )
    return model, names, host, port


def resolve(name, role):
    def timeout(*_):
        sys.exit("doctor: " + role + " DNS timeout")

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(6)
    try:
        records = socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
        require(0 < len(records) <= 64, role + " DNS result empty or too large")
        return list(dict.fromkeys(record[4][0] for record in records))
    except OSError:
        sys.exit("doctor: " + role + " DNS resolution failed")
    finally:
        signal.alarm(0)


def database(model):
    # Peer access for migration metadata only. The web role must not read this table.
    sql = """SELECT current_setting('server_version_num')::int / 10000,
      bool_and(success), string_agg(version::text, ',' ORDER BY version),
      extract(epoch FROM clock_timestamp()) FROM app._sqlx_migrations"""
    start = time.time()
    result = run(
        COMPOSE + ["exec", "-T", "db", "psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-d", "ownrmm", "-c", sql],
        "database unavailable or migrations missing",
    )
    end = time.time()
    version, success, versions, stamp = result.decode().split("|")
    require(version == "18", "expected PostgreSQL 18")
    migrations = Path("../../crates/ownrmm-db/migrations").glob("*.sql")
    expected = sorted(int(path.name.split("_")[0]) for path in migrations)
    require(
        expected and success == "t" and versions == ",".join(map(str, expected)),
        "database migrations incomplete",
    )
    require(start <= end and start - 5 <= float(stamp) <= end + 5, "database and host clocks disagree")
    # Docker creates absent named volumes on mount. Refuse before any diagnostic jobs.
    volumes = model["volumes"]
    run(
        [
            "docker",
            "volume",
            "inspect",
            "--format",
            "{{.Name}}",
            *(volumes[k]["name"] for k in ("web", "migration", "sealing", "state", "marks")),
        ],
        "required volumes missing, recover the installation",
    )
    # A new connection can fail even while a pooled health query succeeds.
    image = model["services"]["db"]["image"]
    require(
        re.fullmatch(r"postgres:18[.0-9]*@sha256:[0-9a-f]{64}", image), "expected pinned PostgreSQL image"
    )
    probe = b"""set -eu
PGPASSWORD=$(< /web/password)
export PGPASSWORD
exec psql -XAtw -h db -U ownrmm_web -d ownrmm -c 'SELECT 1 FROM app.operators LIMIT 0'
"""
    run(
        [
            "docker",
            "run",
            "--rm",
            "--pids-limit=32",
            "--memory=128m",
            "--cpus=1",
            "--ulimit=core=0",
            "--pull=never",
            "-i",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=10001:10001",
            "--network",
            model["networks"]["database"]["name"],
            "--mount",
            "type=volume,readonly,src=" + model["volumes"]["web"]["name"] + ",dst=/web",
            "--entrypoint",
            "bash",
            image,
        ],
        "web database login failed",
        stdin=probe,
    )
    state = run(
        COMPOSE + RUN + ["migrate", "doctor"],
        "migration login or sealing verification failed",
        reasons=(
            "quarantine active",
            "state missing",
            "audit watermark missing",
            "migration password unavailable",
            "sealing file missing or unreadable",
            "malformed sealing setting",
            "missing sealing version",
            "sealed value cannot be opened",
        ),
    )
    require(state in (b"fresh", b"initialized"), "unknown startup state")
    return state == b"fresh"


# Output consists only of public certificates. No private key leaves the volume.
STORED = rb"""
set -euo pipefail
test -w /data
config=$(caddy adapt --config /etc/caddy/Caddyfile)
[[ $config == *'"protocol_min":"tls1.3"'* ]]
shopt -s nullglob
all=(/data/caddy/certificates/*/*/*.crt)
if (( ${#all[@]} == 0 )); then
  [[ ! -e /data/caddy/certificates ]]
  exit 0
fi
for name in "$KIT_AGENT" "$KIT_OPERATOR"; do
  files=(/data/caddy/certificates/*/"$name/$name.crt")
  (( ${#files[@]} == 1 ))
  test -s "${files[0]%.crt}.key"
  head -c 65536 "${files[0]}"
  echo '@'
done
if [[ $KIT_AGENT == agent.localhost && $KIT_OPERATOR == operator.localhost ]]; then
  head -c 65536 /data/caddy/pki/authorities/local/root.crt
fi
"""


def certificates(names, fresh):
    stored = run(
        COMPOSE + RUN + ["--entrypoint", "bash", "caddy"],
        "check Caddy TLS configuration and certificate storage",
        stdin=STORED,
    )
    if not stored:
        require(fresh, "previously initialized but certificates missing")
        return "certificate issuance pending"
    require(stored.count(b"@") == 2, "stored certificate invalid or untrusted")
    agent, operator, root = (part.strip() for part in stored.split(b"@"))
    for pem in (agent, operator, root) if names == LOCAL else (agent, operator):
        require(
            re.fullmatch(
                rb"(?:-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+", pem
            ),
            "stored certificate invalid or untrusted",
        )
    with tempfile.TemporaryDirectory() as directory:
        options = []
        if names == LOCAL:
            ca = Path(directory, "root.crt")
            ca.write_bytes(root)
            options = ["-trusted", str(ca)]
        for name, chain in zip(names, (agent, operator)):
            path = Path(directory, "chain.crt")
            path.write_bytes(chain)
            run(
                [
                    "openssl",
                    "verify",
                    "-purpose",
                    "sslserver",
                    "-verify_hostname",
                    name,
                    *options,
                    "-untrusted",
                    str(path),
                    str(path),
                ],
                "stored certificate invalid or untrusted",
            )
    return "stored certificates verified"


def live(name, addresses, role, port, root):
    try:
        context = ssl.create_default_context(cadata=root)
        if root:
            # The example trusts one root. An intermediate alone is insufficient.
            context.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    except (ValueError, ssl.SSLError):
        sys.exit("doctor: local certificate root invalid")
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    agent = role == "agent"
    path = "/v1/agent/channel" if agent else "/healthz"
    for address in addresses:
        try:
            with (
                socket.create_connection((address, port), timeout=5) as tcp,
                context.wrap_socket(tcp, server_hostname=name) as tls,
            ):
                tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    body = response.read(4097)
                    require(len(body) <= 4096, role + " HTTPS response too large")
                    data = json.loads(body)
                    if agent:
                        require(
                            response.status == 400 and data.get("error") == "bad_request",
                            "agent route failed",
                        )
                    else:
                        require(
                            response.status == 200 and data.get("status") == data.get("database") == "ok",
                            "operator database health failed",
                        )
        except ssl.SSLError:
            sys.exit("doctor: " + role + " TLS certificate or handshake failed")
        except OSError:
            sys.exit("doctor: " + role + " HTTPS port unreachable")
        except (ValueError, AttributeError, http.client.HTTPException):
            sys.exit("doctor: " + role + " invalid HTTPS response")


def main():
    require(sys.argv[1:] in (["--before"], ["--after"]), "use --before or --after")
    before = sys.argv[1] == "--before"
    model, names, host, port = config()
    roles = ("agent", "operator")
    addresses = [resolve(name, role) for name, role in zip(names, roles)]
    if names == LOCAL:
        for answers in addresses:
            require("127.0.0.1" in answers, "local example must resolve to loopback")
            answers[:] = ["127.0.0.1"]
    if host == "127.0.0.1" and port != 443:
        require(names == LOCAL, "test port restricted to the local example")
    if before:
        try:
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind((host, port))
        except OSError:
            sys.exit("doctor: HTTPS port unavailable")
    running = run(
        COMPOSE + ["ps", "--services", "--status", "running"], "cannot inspect running services"
    ).splitlines()
    require(b"db" in running, "database is not running")
    if before:
        require(set(running) == {b"db"}, "stop all services except the database")
    else:
        require(b"server" in running and b"caddy" in running, "server or proxy is not running")
        published = run(COMPOSE + ["port", "caddy", "443"], "HTTPS port not published")
        require(published == f"{host}:{port}".encode(), "unexpected HTTPS publication")
    fresh = database(model)
    if before:
        if not fresh:
            run(
                [
                    "docker",
                    "volume",
                    "inspect",
                    "--format",
                    "{{.Name}}",
                    model["volumes"]["certificates"]["name"],
                ],
                "certificate volume missing",
            )
        result = certificates(names, fresh)
    else:
        require(not fresh, "server startup incomplete")
        root = None
        if names == LOCAL:
            pem = run(
                COMPOSE + ["exec", "-T", "caddy", "head", "-c", "65536", ROOT],
                "local certificate root missing",
            )
            require(pem and pem.isascii(), "local certificate root invalid")
            root = pem.decode("ascii")
        signal.signal(signal.SIGALRM, lambda *_: sys.exit("doctor: HTTPS timeout"))
        signal.alarm(25)
        for name, answers, role in zip(names, addresses, roles):
            live(name, answers, role, port, root)
        signal.alarm(0)
        result = "both HTTPS routes verified"
    print(f"doctor: DNS, port, database, relative clock and sealing checks passed, {result}")
    print(
        "Back up every sealing key version separately from the database and configuration before bootstrap."
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - fail closed without exposing any child or endpoint data
        sys.exit("doctor: unexpected configuration or invalid check response")
