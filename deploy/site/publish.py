"""TM-75. Workstation entry point. See the site runbook before use."""
import hashlib
import inspect
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

DRIVER = "deploy/site/release.py"
CONTROLS = (
    DRIVER, "deploy/site/ownrmm.com.caddy", "deploy/site/prepare.sh", "deploy/site/common.sh",
    "site/.node-version", "site/package.json", "site/src/lib/guides.js", "site/scripts/smoke.js",
    "site/scripts/lib/smoke.js", "site/scripts/lib/no-script.js", "site/scripts/lib/security-headers.js",
)


def bootstrap():
    # Sent over the authenticated channel from the reviewed workstation.
    # No imports from disk outside the isolated interpreter's standard library.
    import hashlib
    import json
    import os
    import re
    import stat
    import subprocess
    import sys
    from pathlib import Path

    phase, sha, digest = sys.argv[1:]
    if os.geteuid() or not re.fullmatch("[0-9a-f]{40}", sha) or phase not in ("sync", "build", "activate"):
        sys.exit("bad invocation")
    data = sys.stdin.buffer.read(1 << 20)
    if sys.stdin.buffer.read(1) or hashlib.sha256(data).hexdigest() != digest:
        sys.exit("control transfer mismatch")
    bundle = json.loads(data)
    if bundle["commit"] != sha:
        sys.exit("wrong reviewed commit")
    root = Path("/root/web-reviewed") / ("ownrmm.com-" + sha)
    driver = root / "release.py"
    code = bundle["files"]["deploy/site/release.py"].encode()
    os.umask(0o077)
    for parent in reversed(root.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            sys.exit("unsafe review parent")
    if phase == "sync":
        root.mkdir()
        with driver.open("xb") as out:
            out.write(code)
    info = root.lstat()
    if info.st_uid or info.st_gid or info.st_mode != stat.S_IFDIR | 0o700:
        sys.exit("unsafe review directory")
    expected = {"release.py"}
    if phase != "sync":
        expected.add("start")
    if phase == "activate":
        expected.add("ready")
    if set(os.listdir(root)) != expected:
        sys.exit("unexpected review inventory")
    for name in expected:
        info = (root / name).lstat()
        if (info.st_uid or info.st_gid or info.st_mode != stat.S_IFREG | 0o600
                or info.st_nlink != 1 or not 0 < info.st_size <= 8 * 1024 * 1024):
            sys.exit("unsafe review file")
    if driver.read_bytes() != code:
        sys.exit("reviewed driver changed")
    cmd = ["/usr/bin/python3", "-I", driver, phase, sha, digest]
    if phase != "build":
        cmd.insert(0, "/usr/local/sbin/with-deploy-lock")
    sys.exit(subprocess.run(cmd, check=False, input=data, cwd="/", close_fds=True).returncode)


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], timeout=90, stderr=subprocess.DEVNULL)


def package(sha):
    if (git("branch", "--show-current") != b"main\n" or git("status", "--porcelain")
            or git("rev-parse", "HEAD") != (sha + "\n").encode()):
        sys.exit("require clean main at the reviewed commit")
    for remote in ("github.com", "codeberg.org"):
        tip = git("ls-remote", "--exit-code", f"https://{remote}/dunamismax/ownrmm.git", "refs/heads/main")
        if tip != f"{sha}\trefs/heads/main\n".encode():
            sys.exit("mirror differs from reviewed commit")

    files, assets = {}, {}
    for line in git("ls-tree", "-r", sha, "--", *CONTROLS, "site/static").decode().splitlines():
        record, name = line.split("\t")
        mode, kind, oid = record.split()
        expected = "100755" if name.endswith(".sh") else "100644"
        if kind != "blob" or mode != expected:
            sys.exit("unexpected Git mode")
        content = git("cat-file", "blob", oid)
        if name in CONTROLS:
            files[name] = content.decode()
        elif re.fullmatch(r"site/static/[a-z0-9-]+\.(png|svg|ico|txt)", name):
            assets[Path(name).name] = hashlib.sha256(content).hexdigest()
        else:
            sys.exit("unexpected static input")
    if set(files) != set(CONTROLS) or "robots.txt" not in assets:
        sys.exit("missing reviewed inputs")
    return json.dumps({"commit": sha, "files": files, "assets": assets}, sort_keys=True).encode()


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("build", "activate"):
        sys.exit("usage: publish.py build|activate REVIEWED_SHA ROOT_SSH_DESTINATION")
    phase, sha, destination = sys.argv[1:]
    if not re.fullmatch("[0-9a-f]{40}", sha) or not re.fullmatch(r"root@[a-zA-Z0-9.-]+", destination):
        sys.exit("expected a full commit and root SSH destination")
    reviewed = git("show", sha + ":deploy/site/publish.py")
    source = inspect.getsource(bootstrap)
    if Path(__file__).read_bytes() != reviewed or source.encode() not in reviewed:
        sys.exit("run the exact reviewed workstation helper")
    data = package(sha)
    digest = hashlib.sha256(data).hexdigest()
    print("Reviewed controls SHA-256", digest, flush=True)
    for action in (("sync", "build") if phase == "build" else ("activate",)):
        command = shlex.join(["/usr/bin/env", "-i", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/bin",
                              "/usr/bin/python3", "-I", "-c", source + "\nbootstrap()",
                              action, sha, digest])
        subprocess.run(["ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oForwardAgent=no", destination, command],
                       input=data, check=True)


if __name__ == "__main__":
    try:
        main()
    except subprocess.SubprocessError:
        sys.exit("Git or deployment step failed. Inspect the actual state before proceeding.")
