"""TM-75–78. Host half of publish.py. Only run the independently reviewed copy."""
import hashlib
import json
import os
import pwd
import re
import stat
import subprocess
import sys
from collections import Counter
from pathlib import Path

SITE = "ownrmm.com"
BASE = Path("/srv/www") / SITE
CURRENT = BASE / "current"
INSTALLED = Path("/etc/caddy/sites") / (SITE + ".caddy")
CANDIDATES = Path("/var/lib/web-candidates")
WORK = Path("/var/lib/web-build/work")
REVIEWS = Path("/root/web-reviewed")
SHARED = (Path("/etc/caddy/Caddyfile"), Path("/usr/local/lib/caddy/caddy"))
UNITS = Path("/etc/systemd/system")
REPO = "/home/sawyer/github/ownrmm"
NODE = "/opt/node-26/bin/node"
OWNER = "sawyer"
GUIDES = ("architecture", "deploying", "security", "self-hosting", "signing")
EXPORT = ("site", "deploy/site", *(f"docs/{name}.md" for name in GUIDES))
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/bin"
GIT = ("git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", REPO)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def locked():
    require(os.path.samefile(9, "/run/web-deploy/lock"), "wrong deploy lock")
    # Acquiring an unlocked fd here would hide an incorrect invocation.
    info = Path("/proc/self/fdinfo/9").read_text()
    require(re.search(r"^lock:\s+\d+: FLOCK\s+ADVISORY\s+WRITE\s", info, re.MULTILINE),
            "exclusive deploy lock not inherited")


def run(*cmd, user=None, capture=False, **options):
    account = pwd.getpwnam(user or "root")
    return subprocess.run(cmd, check=True, timeout=options.pop("timeout", 120),
                          cwd=options.pop("cwd", "/"), close_fds=True,
                          stdin=options.pop("stdin", subprocess.DEVNULL),
                          stdout=subprocess.PIPE if capture or cmd[0] in ("git", NODE) else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env={"PATH": PATH, "HOME": account.pw_dir, "LC_ALL": "C.UTF-8"},
                          user=account.pw_uid, group=account.pw_gid, extra_groups=[], **options).stdout


def git(*args):
    return run(*GIT, *args, user=OWNER)


def checkout(sha, sync):
    def clean():
        require(git("symbolic-ref", "HEAD") == b"refs/heads/main\n" and
                not git("status", "--porcelain", "--untracked-files=all"), "need clean main")

    clean()
    pin = (sha + "\n").encode()
    if sync:
        git("fetch", "--no-tags", "origin", "refs/heads/main:refs/remotes/origin/main")
    require(git("rev-parse", "refs/remotes/origin/main") == pin, "origin/main changed")
    if sync:
        git("merge", "--ff-only", sha)
        clean()
    require(git("rev-parse", "HEAD") == pin, "checkout changed")


def archive(sha, *command, user=None, timeout=180, capture=False):
    # Only a pipe crosses the boundary. Both the exporter and consumer must succeed.
    owner = pwd.getpwnam(OWNER)
    with subprocess.Popen([*GIT, "archive", sha, "--", *EXPORT], cwd="/", user=owner.pw_uid,
                          group=owner.pw_gid, extra_groups=[], env={"PATH": PATH, "HOME": owner.pw_dir},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as src:
        try:
            try:
                return run(*command, user=user, stdin=src.stdout, timeout=timeout, capture=capture)
            finally:
                src.stdout.close()
                require(src.wait(timeout=15) == 0, "archive export failed")
        finally:
            if src.poll() is None:
                src.kill()


# Never forward file names, messages, stderr or arbitrary category text.
CHECKS = {
    "baseline-version", "container-runtime", "env-file", "forbidden-package", "lockfile",
    "node-path", "node-version", "own-postgres", "package-json", "package-manager",
    "pnpm-settings", "rollback", "unit-sandbox", "version-range",
}
CHECK_ERROR = "conformance execution failed"


def findings(output):
    require(output and len(output) <= 1 << 20 and output.endswith(b"\n"), CHECK_ERROR)
    *lines, summary = output[:-1].split(b"\n")
    require(lines, CHECK_ERROR)
    categories = []
    for line in lines:
        match = re.match(rb"FAIL \[([a-z0-9-]{1,64})\] ", line)
        require(match, CHECK_ERROR)
        categories.append(match[1].decode("ascii"))
    counts = Counter(categories)
    totals = ", ".join(f"{counts[key]} {key}" for key in sorted(counts))
    label, _, result = summary.partition(b" does not conform: ")
    require(re.fullmatch(rb"web-conformance: [a-zA-Z0-9_.-]+", label)
            and result == f"{len(lines)} failure(s) ({totals})".encode(), CHECK_ERROR)
    return [key if key in CHECKS else "other" for key in categories]


def conform(sha):
    try:
        output = archive(sha, "bash", "-euc", """
            set -o pipefail
            dir=$(mktemp -d)
            trap 'rm -rf -- "$dir"' EXIT
            tar --no-same-owner -xf - -C "$dir"
            "$HOME/github/ubuntu-vm-backup/bin/web-conformance" --quiet "$dir" | head -c 1048577
        """, user=OWNER, capture=True)
    except subprocess.CalledProcessError as error:
        require(error.returncode == 1, CHECK_ERROR)
        categories = findings(error.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError(CHECK_ERROR) from None
    else:
        require(output == b"", CHECK_ERROR)
        return

    # Keep one safe entry for each finding, separately from successful phase records.
    write(REVIEWS / f"{SITE}-{sha}.conformance", json.dumps(categories).encode(), 0o600)
    totals = ", ".join(f"{key}={count}" for key, count in sorted(Counter(categories).items()))
    noun = "finding" if len(categories) == 1 else "findings"
    raise ValueError(f"conformance refused: {len(categories)} {noun}, {totals}")


def build(sha, work):
    run("mkdir", "-m", "700", work, user="web-build")
    limits = ("NoNewPrivileges=yes", "PrivateDevices=yes", "PrivateTmp=yes", "ProtectHome=yes",
              "ProtectSystem=strict", f"ReadWritePaths={work}", "ProtectProc=invisible",
              "InaccessiblePaths=/etc/web-apps /run/docker.sock /run/postgresql /srv/www /run/web-deploy",
              "MemoryMax=4G", "TasksMax=512", "RuntimeMaxSec=1800")
    archive(sha, "systemd-run", "--wait", "--pipe", "--quiet", "--collect",
            "--uid=web-build", "--gid=web-build", *("--property=" + p for p in limits),
            "/usr/bin/env", "-i", "PATH=" + PATH, f"HOME={work}/home", "CI=1", "LC_ALL=C.UTF-8",
            "/usr/local/bin/node-26", "bash", "-euc", """
                umask 022
                mkdir -m 700 "$HOME" "$1/src"
                cd "$1/src"
                tar --no-same-owner -xf -
                exec bash deploy/site/prepare.sh "$2"
            """, "_", work, sha, timeout=1900)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def trusted(path):
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "unsafe directory")


def regular(path, mode=0o644):
    info = path.lstat()
    require(info.st_mode == stat.S_IFREG | mode and not info.st_uid and not info.st_gid
            and info.st_nlink == 1 and 0 < info.st_size <= 8 * 1024 * 1024, "unsafe file")
    return path.read_bytes()


def write(path, data, mode=0o644):
    with path.open("xb") as out:
        out.write(data)
        os.fchmod(out.fileno(), mode)


def inventory(root):
    trusted(root.parent)
    files = {}

    def visit(folder):
        info = folder.lstat()
        require(info.st_mode == stat.S_IFDIR | 0o755 and not info.st_uid and not info.st_gid,
                "unsafe tree")
        require(any(folder.iterdir()), "empty directory")
        for path in folder.iterdir():
            name = path.relative_to(root).as_posix()
            require(re.fullmatch(r"[a-zA-Z0-9_./-]{1,180}", name) and name.count("/") <= 5
                    and len(files) < 80, "unexpected path")
            if stat.S_ISDIR(path.lstat().st_mode):
                visit(path)
            else:
                files[name] = digest(regular(path))

    visit(root)
    return files


def controls(directory, bundle, create):
    # Only the nonprivileged smoke modules need to be traversable outside /root.
    expected = {}
    if create:
        trusted(directory.parent)
        directory.mkdir()
    for name, source in bundle["files"].items():
        if not name.startswith("site/"):
            continue
        require(re.fullmatch(r"site/(?:[a-z]+/)*[a-zA-Z0-9.-]+", name)
                and Path(name).name not in (".", "..") and str(Path(name)) == name, "unsafe control")
        expected[name] = digest(source.encode())
        if create:
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            write(path, source.encode())
    require(inventory(directory) == expected, "smoke controls changed")


def preserved():
    # Record only a digest. Do not disclose other sites, settings or service names.
    paths = list(SHARED)
    for parent, suffix in ((INSTALLED.parent, ""), (UNITS, ".service")):
        paths.extend(p for p in parent.iterdir() if p != INSTALLED and p.name.endswith(suffix)
                     and stat.S_ISREG(p.lstat().st_mode))
    state = {str(p): digest(p.read_bytes()) for p in paths}
    for directory in BASE.parent.iterdir():
        if directory != BASE and stat.S_ISDIR(directory.lstat().st_mode):
            link = directory / "current"
            if link.is_symlink():
                state[str(link)] = os.readlink(link)
    return digest(json.dumps(state, sort_keys=True).encode())


def incumbent():
    trusted(BASE / "releases")
    require(CURRENT.lstat().st_uid == 0, "wrong current owner")
    target = os.readlink(CURRENT)
    revision = Path(target).name
    folder = BASE / "releases" / revision
    require(re.fullmatch("[0-9a-f]{40}", revision) and target == str(folder), "unexpected current link")
    trusted(folder / "build")
    require(regular(folder / "REVISION") == regular(folder / "build/version.txt")
            == (revision + "\n").encode(), "incumbent revision mismatch")
    return revision


def fragment_matches(fragment):
    trusted(INSTALLED.parent)
    require(regular(INSTALLED) == fragment and f"root * {BASE}/current/build".encode() in fragment,
            "installed fragment differs. Stop for review")


def public_files(root, checks, assets, files, sha):
    revision = digest((sha + "\n").encode())
    require(files.get("REVISION") == files.get("build/version.txt") == revision, "revision mismatch")
    pages = {"index.html", "docs.html", *(f"docs/{name}.html" for name in GUIDES)}
    for name, value in assets.items():
        require(files.get("build/" + name) == value, "changed static asset")
    styles = {path[6:] for path in files if re.fullmatch(r"build/_app/immutable/assets/\d+\.[\w-]{8}\.css", path)}
    expected = pages | assets.keys() | styles | {"version.txt", "third-party-notices.txt"}
    require(styles and set(files) == {"REVISION", *("build/" + name for name in expected)}, "unexpected release layout")
    # Run only reviewed JavaScript, without dependencies or privilege.
    refs = run(NODE, "--input-type=module", "-e", """
        import {readFileSync} from 'node:fs';
        import {readPage} from './site/scripts/lib/smoke.js';
        const [, base, ...pages] = process.argv;
        const files = new Set();
        for (const file of pages) {
            const path = file === 'index.html' ? '/' : '/' + file.slice(0,-5);
            const page = readPage(readFileSync(base + '/' + file, 'utf8'), path);
            if (page.problems.length) process.exit(1);
            for (const name of page.files) files.add(name.slice(1));
        }
        console.log(JSON.stringify([...files]));
    """, root / "build", *sorted(pages), cwd=checks, user="nobody")
    require(set(json.loads(refs)) == styles | (assets.keys() - {"robots.txt"}), "asset references differ")


def sums(files):
    return "".join(f"{files[name]}  {name}\n" for name in sorted(files)).encode()


def verify(root, fragment, ready):
    files = inventory(root)
    stored = files.pop("SHA256SUMS")
    info = root.lstat()
    require(ready == [info.st_dev, info.st_ino, stored] and digest(sums(files)) == stored
            and files["deploy/Caddyfile"] == digest(fragment), "candidate changed")


def stage(sha, work, root, checks, bundle, fragment):
    run("web-promote", work / "release", root)
    files = inventory(root)
    public_files(root, checks, bundle["assets"], files, sha)
    (root / "deploy").mkdir()
    write(root / "deploy/Caddyfile", fragment)
    files["deploy/Caddyfile"] = digest(fragment)
    manifest = sums(files)
    write(root / "SHA256SUMS", manifest)
    info = root.lstat()
    ready = [info.st_dev, info.st_ino, digest(manifest)]
    verify(root, fragment, ready)
    run("caddy-apply", "--check", SITE, root / "deploy/Caddyfile")
    run("static-probe", SITE, root, "candidate")
    verify(root, fragment, ready)
    return ready


def activate(sha, root, checks, fragment, ready, before):
    release = BASE / "releases" / sha
    require(not os.path.lexists(release), "release already exists")
    verify(root, fragment, ready)
    run("caddy-apply", "--check", SITE, root / "deploy/Caddyfile")
    require(not os.path.lexists(release), "release destination changed")
    root.rename(release)  # No cross-device copy fallback.
    verify(release, fragment, ready)
    print("Checking release readability", flush=True)
    run("sha256sum", "--quiet", "-c", "SHA256SUMS", cwd=release, user="caddy")
    link = BASE / (".current-" + sha)
    link.symlink_to(release)
    fragment_matches(fragment)
    require(before == [incumbent(), preserved()], "state changed before switch")
    print("Switching current and checking HTTPS", flush=True)
    link.replace(CURRENT)
    try:
        require(incumbent() == sha, "wrong live release")
        run("static-probe", SITE, release, "live")
        run(NODE, checks / "site/scripts/smoke.js", "https://" + SITE, "--connect", "127.0.0.1",
            "--revision", sha, "--public", "--wait", "180", user="nobody", timeout=360)
    finally:
        require(preserved() == before[1], "unrelated state changed")
        fragment_matches(fragment)
        require(incumbent() == sha, "live revision changed")
    run("logger", "-t", "web-deploy", f"{SITE} {sha} live")


def deploy(phase, sha, pin, data):
    require(os.geteuid() == 0 and re.fullmatch("[0-9a-f]{40}", sha) and digest(data) == pin, "wrong identity or pin")
    bundle = json.loads(data)
    require(bundle["commit"] == sha and phase in ("sync", "build", "activate"), "bad request")
    name = SITE + "-" + sha
    review = REVIEWS / name
    trusted(review)
    info = review.lstat()
    require(info.st_mode == stat.S_IFDIR | 0o700 and info.st_gid == 0, "unsafe review directory")
    expected = {"sync": {"release.py"}, "build": {"release.py", "start"},
                "activate": {"release.py", "start", "ready"}}[phase]
    require(set(os.listdir(review)) == expected, "unexpected review inventory")
    records = {name: regular(review / name, 0o600) for name in expected}
    require(records["release.py"] == bundle["files"]["deploy/site/release.py"].encode(),
            "wrong reviewed driver")
    if phase != "build":
        locked()
    else:
        require(not os.path.exists("/proc/self/fd/9"), "build must be unlocked")
    os.umask(0o022)
    checks = CANDIDATES / (name + ".checks")
    candidate = CANDIDATES / name
    work = WORK / name
    fragment = bundle["files"]["deploy/site/ownrmm.com.caddy"].encode()
    checkout(sha, phase == "sync")
    for path, source in bundle["files"].items():
        require(git("show", sha + ":" + path) == source.encode(), "checkout controls differ")
    fragment_matches(fragment)
    before = [incumbent(), preserved()]
    record = json.dumps([pin, before]).encode()
    if phase == "sync":
        require(not os.path.lexists(BASE / "releases" / sha), "release already exists")
        require(before[0] != sha, "already live")
        git("merge-base", "--is-ancestor", before[0], sha)
        conform(sha)
        controls(checks, bundle, True)
        write(review / "start", record, 0o600)
        return
    require(records["start"] == record, "starting state changed")
    controls(checks, bundle, False)
    if phase == "build":
        print("Building and testing the isolated export", flush=True)
        build(sha, work)
        print("Promoting and probing candidate", flush=True)
        ready = stage(sha, work, candidate, checks, bundle, fragment)
        write(review / "ready", json.dumps(ready).encode(), 0o600)
    else:
        ready = json.loads(records["ready"])
        activate(sha, candidate, checks, fragment, ready, before)


if __name__ == "__main__":
    try:
        print("Starting", sys.argv[1], flush=True)
        deploy(*sys.argv[1:], sys.stdin.buffer.read(1 << 20))
        print("Passed", sys.argv[1], flush=True)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        try:
            actual = incumbent()
        except (OSError, ValueError):
            actual = "unverified"
        reason = str(error) if type(error) is ValueError else type(error).__name__
        if isinstance(error, (subprocess.CalledProcessError, subprocess.TimeoutExpired)):
            reason += " running " + Path(error.cmd[0]).name
        sys.exit(f"Stopped at {sys.argv[1]} ({reason}). Observed current: {actual}. Inspect and fix forward.")
