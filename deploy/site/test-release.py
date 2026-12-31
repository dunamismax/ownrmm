"""TM-75–78. Offline host doubles. No privileged commands, network or shared paths."""
import io
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import publish
import release as r

TOP = Path(__file__).resolve().parents[2]
SHA = "a" * 40
OLD = "b" * 40
NAME = r.SITE + "-" + SHA
LINE = (SHA + "\n").encode()
FAIL = (ValueError, OSError, KeyError, subprocess.CalledProcessError)


class Host(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.umask, os.umask(0o022))
        self.root = root = Path(temp.name).resolve()
        base = root / "sites" / r.SITE
        self.addCleanup(patch.stopall)
        patch.multiple(r, BASE=base, CURRENT=base / "current", REVIEWS=root / "reviews",
                       CANDIDATES=root / "candidates", WORK=root / "work",
                       SHARED=[root / "main"], UNITS=root / "units",
                       INSTALLED=root / "sites.d" / "site.caddy").start()
        for path in (r.REVIEWS, r.CANDIDATES, r.WORK, r.INSTALLED.parent, r.UNITS, base / "releases"):
            path.mkdir(parents=True)
        self.review = r.REVIEWS / NAME
        self.candidate = r.CANDIDATES / NAME
        self.release = base / "releases" / SHA
        self.checks = r.CANDIDATES / (NAME + ".checks")
        self.review.mkdir(mode=0o700)
        self.switch(OLD)
        r.SHARED[0].write_text("unchanged")
        self.files = {name: (TOP / name).read_text() for name in publish.CONTROLS}
        fragment = self.files["deploy/site/ownrmm.com.caddy"].replace("/srv/www/ownrmm.com", str(base))
        self.files["deploy/site/ownrmm.com.caddy"] = fragment
        r.INSTALLED.write_text(fragment)
        r.write(self.review / "release.py", self.files[publish.DRIVER].encode(), 0o600)
        self.assets = {"robots.txt": r.digest(b"robots"), "card.png": r.digest(b"card")}
        self.data = json.dumps({"commit": SHA, "files": self.files, "assets": self.assets}).encode()
        self.pin = r.digest(self.data)
        self.events = []
        self.fail = ""
        self.inject = lambda directory: None
        self.bad_owner = None
        original = Path.lstat

        def metadata(path):
            # Map this private tree to the synthetic root identity.
            if path in root.parents:
                return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
            self.assertTrue(path.is_relative_to(root), path)
            info = original(path)
            return SimpleNamespace(st_uid=int(path == self.bad_owner), st_gid=0,
                                   **{key: getattr(info, key) for key in
                                      ("st_mode", "st_dev", "st_ino", "st_size", "st_nlink")})

        patch.object(Path, "lstat", metadata).start()
        patch.object(os, "geteuid", return_value=0).start()
        patch.object(r, "locked", side_effect=lambda: self.event("locked")).start()
        patch.object(r, "archive", side_effect=self.export).start()
        patch.object(r, "run", side_effect=self.command).start()

    def switch(self, revision):
        target = r.BASE / "releases" / revision
        (target / "build").mkdir(parents=True)
        for file in ("REVISION", "build/version.txt"):
            (target / file).write_text(revision + "\n")
        r.CURRENT.unlink(missing_ok=True)
        r.CURRENT.symlink_to(target)

    def event(self, name):
        self.events.append(name)
        if name == self.fail:
            raise OSError("fixture failure")

    def export(self, sha, *cmd, user=None, **kwargs):
        self.assertEqual(sha, SHA)
        if user == r.OWNER:
            self.assertIn("web-conformance", cmd[-1])
            self.event("conform")
            return b""
        self.assertEqual(cmd[0], "systemd-run")
        for option in ("--uid=web-build", "--gid=web-build", "--pipe", "--wait", "--collect",
                       "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
                       "--property=NoNewPrivileges=yes", "--property=PrivateDevices=yes",
                       "--property=PrivateTmp=yes", "--property=ProtectProc=invisible",
                       "--property=MemoryMax=4G", "--property=TasksMax=512", "--property=RuntimeMaxSec=1800",
                       "--property=ReadWritePaths=" + str(r.WORK / NAME)):
            self.assertIn(option, cmd)
        self.assertIn("deploy/site/prepare.sh", cmd[-4])
        self.event("build")
        out = r.WORK / NAME / "release"
        public = out / "build"
        style = "_app/immutable/assets/0.Abcd1234.css"
        (public / "docs").mkdir(parents=True)
        (public / style).parent.mkdir(parents=True)
        (public / style).write_text("body {}")
        (out / "REVISION").write_bytes(LINE)
        (public / "version.txt").write_bytes(LINE)
        (public / "third-party-notices.txt").write_text("notices")
        (public / "card.png").write_bytes(b"card")
        (public / "robots.txt").write_bytes(b"robots")
        for stem in ("index", "docs", *("docs/" + n for n in r.GUIDES)):
            path = "/" if stem == "index" else "/" + stem
            (public / (stem + ".html")).write_text(
                f'<title>OwnRMM</title><link rel="canonical" href="https://{r.SITE}{path}">'
                f'<meta property="og:image" content="https://{r.SITE}/card.png">'
                f'<link rel="stylesheet" href="/{style}"><h1>Example</h1>')
        self.inject(out)

    def command(self, *cmd, user=None, **kwargs):
        if cmd[0] == "git":
            self.assertEqual(user, r.OWNER)
            op, *args = cmd[len(r.GIT):]
            if op == "symbolic-ref":
                return b"refs/heads/main\n"
            if op == "rev-parse":
                return b"wrong" if self.fail == "sha" else LINE
            if op == "status":
                return b"M path" if self.fail == "dirty" else b""
            if op == "show":
                return self.files[args[0].split(":")[1]].encode()
            if op == "merge":
                self.assertEqual(args, ["--ff-only", SHA])
            self.event(op)
        elif cmd[0] == "mkdir":
            self.assertEqual(user, "web-build")
            cmd[-1].mkdir(mode=0o700)
        elif cmd[0] == "web-promote":
            self.event("promote")
            shutil.copytree(cmd[1], cmd[2], symlinks=True)
        elif cmd[0] == "caddy-apply":
            self.assertEqual(cmd[1:3], ("--check", r.SITE))
            self.event("check")
        elif cmd[0] == "static-probe":
            self.assertEqual(cmd[2], self.candidate if cmd[3] == "candidate" else self.release)
            self.event(cmd[3])
        elif cmd[0] == "sha256sum":
            self.assertEqual(user, "caddy")
            self.event("readable")
        elif cmd[0] == r.NODE:
            self.assertEqual(user, "nobody")
            if "--public" in cmd:
                self.assertEqual(cmd[1], self.checks / "site/scripts/smoke.js")
                self.assertIn(SHA, cmd)
                self.event("public")
            else:
                return subprocess.check_output(["node", *cmd[1:]], cwd=kwargs["cwd"], timeout=10)
        elif cmd[0] == "logger":
            self.event("logged")
        else:
            raise AssertionError(cmd)

    def phase(self, name):
        r.deploy(name, SHA, self.pin, self.data)

    def ready(self):
        self.phase("sync")
        self.phase("build")

    def refused(self, phase):
        original = os.readlink(r.CURRENT)
        with self.assertRaises(FAIL):
            self.phase(phase)
        self.assertEqual(os.readlink(r.CURRENT), original)
        self.assertNotIn("logged", self.events)

    def test_tm78_success(self):
        self.ready()
        inode = self.candidate.stat().st_ino
        (r.WORK / NAME / "release/build/index.html").write_text("discarded")
        self.phase("activate")
        self.assertEqual(os.readlink(r.CURRENT), str(self.release))
        self.assertEqual(self.release.stat().st_ino, inode)
        self.assertEqual(self.events, ["locked", "fetch", "merge", "merge-base", "conform", "build",
                                       "promote", "check", "candidate", "locked", "check", "readable",
                                       "live", "public", "logged"])

    def test_tm75_bootstrap(self):
        # Same three invocations and exact command serialization as the workstation.
        other = self.root / "bootstrap"
        other.mkdir()
        with patch.object(sys, "argv", ["", "build", SHA, "root@example.invalid"]), \
             patch.object(publish, "git", return_value=Path(publish.__file__).read_bytes()), \
             patch.object(publish, "package", return_value=self.data), patch.object(subprocess, "run") as remote:
            publish.main()
            sys.argv[1] = "activate"
            publish.main()
        self.assertEqual(len(remote.call_args_list), 3)
        for step, call in zip(("sync", "build", "activate"), remote.call_args_list, strict=True):
            cmd = shlex.split(call.args[0][-1])
            self.assertEqual(cmd[-3:], [step, SHA, self.pin])
            self.assertEqual(call.kwargs["input"], self.data)
            with patch("pathlib.Path", return_value=other), \
                 patch.object(sys, "argv", ["", *cmd[-3:]]), \
                 patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(self.data))), \
                 patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0)) as driver, \
                 self.assertRaises(SystemExit) as result:
                publish.bootstrap()
            self.assertEqual(result.exception.code, 0)
            prefix = [] if step == "build" else ["/usr/local/sbin/with-deploy-lock"]
            self.assertEqual(driver.call_args.args[0], [*prefix, "/usr/bin/python3", "-I",
                                                        other / NAME / "release.py", step, SHA, self.pin])

            if step != "activate":
                r.write(other / NAME / ("start" if step == "sync" else "ready"), b"proof", 0o600)

    def refuse_review(self, phase):
        with patch("pathlib.Path", return_value=r.REVIEWS), \
             patch.object(sys, "argv", ["", phase, SHA, self.pin]), \
             patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(self.data))), \
             patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0)) as driver, \
             self.assertRaises(SystemExit):
            publish.bootstrap()
        driver.assert_not_called()
        before = self.events.copy()
        self.refused(phase)
        self.assertEqual(self.events, before)

    def test_tm75_unlisted_regular(self):
        self.phase("sync")
        (self.review / "extra").write_text("unlisted")
        self.refuse_review("build")

    def test_tm75_unlisted_link(self):
        self.ready()
        (self.review / "extra").symlink_to("start")
        self.refuse_review("activate")

    def test_tm75_driver_rechecks_after_bootstrap(self):
        (self.review / "extra").mkdir()
        self.refused("sync")
        self.assertFalse(self.events)
        (self.review / "extra").rmdir()
        self.phase("sync")
        (self.review / "extra").write_text("unlisted")
        self.refused("build")
        self.assertNotIn("build", self.events)
        (self.review / "extra").unlink()
        self.phase("build")
        (self.review / "extra").symlink_to("start")
        self.refused("activate")

    def test_tm75_record_metadata(self):
        self.phase("sync")
        start = self.review / "start"
        early = self.review / "ready"
        start.rename(early)
        self.refuse_review("build")
        early.rename(start)
        self.bad_owner = start
        self.refuse_review("build")
        self.bad_owner = None
        start.chmod(0o644)
        self.refuse_review("build")
        start.chmod(0o600)
        os.link(start, self.root / "hardlink")
        self.refuse_review("build")

    def test_tm75_activation_metadata(self):
        self.ready()
        record = self.review / "ready"
        record.chmod(0o640)
        self.refuse_review("activate")
        record.unlink()
        record.symlink_to("start")
        self.refuse_review("activate")
        record.unlink()
        record.touch(mode=0o600)
        self.refuse_review("activate")

    def test_tm76_checker_refusal_stops_sync(self):
        with patch.object(r, "archive", side_effect=subprocess.CalledProcessError(
                1, ["bash"], output=b"FAIL [node-version] hidden\nweb-conformance: src does not conform: "
                                   b"1 failure(s) (1 node-version)\n")), self.assertRaisesRegex(
                ValueError, r"^conformance refused: 1 finding.*node-version=1$"):
            self.phase("sync")
        self.assertFalse((self.review / "start").exists())
        self.assertNotIn("build", self.events)
        self.assertNotIn("logged", self.events)
        self.assertEqual(r.incumbent(), OLD)

    def test_tm75_bad_transfer(self):
        with patch.object(sys, "argv", ["", "sync", SHA, self.pin]), \
             patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(self.data + b"x"))), \
             self.assertRaisesRegex(SystemExit, "transfer mismatch"):
            publish.bootstrap()

    def test_tm76_wrong_identity(self):
        with patch.object(os, "geteuid", return_value=1):
            self.refused("sync")

    def test_tm78_lock(self):
        # Exercise the real lock reader on Linux fdinfo records.
        with patch.object(os.path, "samefile", return_value=True), patch.object(Path, "read_text") as read:
            for record in ("", "lock: 1: FLOCK ADVISORY READ 0 test 0 EOF"):
                read.return_value = record
                with self.assertRaises(ValueError):
                    lock_reader()
            read.return_value = "lock:\t1: FLOCK  ADVISORY  WRITE 0 fd:11:1 0 EOF\n"
            lock_reader()


lock_reader = r.locked


def reject(case):
    def check(self):
        if case in ("dirty", "sha", "locked", "conform"):
            self.fail = case
            self.refused("sync")
            return
        self.phase("sync")
        if case in ("build", "promote", "candidate", "check"):
            self.fail = case
            self.refused("build")
            self.assertFalse((self.review / "ready").exists())
            return
        if case in BAD_EXPORTS:
            self.inject = BAD_EXPORTS[case]
            self.refused("build")
            return
        self.phase("build")
        if case in ("live", "public"):
            self.fail = case
            with self.assertRaises(OSError):
                self.phase("activate")
            self.assertEqual(r.incumbent(), SHA)
            self.assertNotIn("logged", self.events)
            return
        if case == "readable":
            self.fail = case
        else:
            DRIFT[case](self)
        self.refused("activate")
    return check


BAD_EXPORTS = {
    "extra": lambda p: (p / "build/extra.png").write_text("x"),
    "empty": lambda p: (p / "build/unused").mkdir(),
    "client": lambda p: (p / "build/docs/__data.json").write_text("{}"),
    "script": lambda p: (p / "build/app.js").write_text("x"),
    "inline": lambda p: (p / "build/index.html").write_text((p / "build/index.html").read_text() + "<script></script>"),
    "fragment": lambda p: (p / "deploy").mkdir(),
    "newline": lambda p: (p / "build/version.txt").write_bytes(LINE + b"\n"),
    "missing": lambda p: (p / "build/docs.html").unlink(),
    "unsafe": lambda p: (p / "build/white space").write_text("x"),
    "execute": lambda p: (p / "build/index.html").chmod(0o755),
    "link": lambda p: (p / "build/link").symlink_to("index.html"),
    "unreferenced": lambda p: (p / "build/_app/immutable/assets/2.Yyyyyyyy.css").write_text("extra"),
}


def replace(host):
    old = host.candidate.rename(host.root / "aside")
    shutil.copytree(old, host.candidate)


DRIFT = {
    "owner": lambda h: setattr(h, "bad_owner", h.candidate / "build/index.html"),
    "parent": lambda h: r.CANDIDATES.chmod(0o777),
    "driver": lambda h: (h.review / "release.py").write_text("changed"),
    "smoke": lambda h: (h.checks / "site/scripts/smoke.js").write_text("changed"),
    "replacement": replace,
    "changed": lambda h: (h.candidate / "build/index.html").write_text("other"),
    "after_probe": lambda h: (h.candidate / "build/extra.png").write_text("other"),
    "control": lambda h: (h.candidate / "deploy/Caddyfile").write_text("other"),
    "manifest": lambda h: (h.candidate / "SHA256SUMS").write_text("other"),
    "fifo": lambda h: os.mkfifo(h.candidate / "build/other"),
    "hardlink": lambda h: os.link(h.candidate / "REVISION", h.root / "copy"),
    "existing": lambda h: h.release.mkdir(),
    "dangling": lambda h: h.release.symlink_to("missing"),
    "installed": lambda h: r.INSTALLED.write_text("other"),
    "unrelated": lambda h: r.SHARED[0].write_text("other"),
    "incumbent": lambda h: h.switch("c" * 40),
}
for scenario in ("dirty", "sha", "locked", "conform", "build", "promote", "candidate", "check",
                 "readable", "live", "public", *BAD_EXPORTS, *DRIFT):
    setattr(Host, "test_tm75_to_78_" + scenario, reject(scenario))


class Checker(unittest.TestCase):
    """TM-76. Run the real archive pipe, Bash consumer and checker exit handling."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = home = Path(temp.name).resolve()
        self.addCleanup(patch.stopall)
        (home / "input").mkdir()
        exporter = home / "archive"
        exporter.write_text('#!/bin/sh\ntar -cf - -C "$HOME" input\n')
        exporter.chmod(0o755)
        self.checker = home / "github/ubuntu-vm-backup/bin/web-conformance"
        self.checker.parent.mkdir(parents=True)
        self.evidence = home / (NAME + ".conformance")
        patch.multiple(r, REVIEWS=home, GIT=(str(exporter),)).start()
        patch.object(r.pwd, "getpwnam", return_value=SimpleNamespace(
            pw_dir=str(home), pw_uid=os.getuid(), pw_gid=os.getgid())).start()
        popen = subprocess.Popen

        def local(*args, **kwargs):
            self.assertEqual(kwargs.pop("user"), os.getuid())
            self.assertEqual(kwargs.pop("group"), os.getgid())
            self.assertEqual(kwargs.pop("extra_groups"), [])
            return popen(*args, **kwargs)

        patch.object(subprocess, "Popen", local).start()

    def exercise(self, script, expected):
        self.checker.write_text('#!/bin/sh\necho hidden-stderr >&2\n' + script + '\n')
        self.checker.chmod(0o755)
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            if expected:
                with self.assertRaises(ValueError) as refusal:
                    r.conform(SHA)
                self.assertEqual(str(refusal.exception), expected)
            else:
                r.conform(SHA)
        self.assertNotIn("hidden", output.getvalue())

    def test_tm76_clean(self):
        self.exercise('exit 0', None)
        self.assertFalse(self.evidence.exists())

    def test_tm76_all_findings(self):
        self.exercise("""echo 'FAIL [node-version] hidden'
echo 'FAIL [package-manager] hidden'
echo 'FAIL [node-version] hidden'
echo 'FAIL [hidden-category] hidden'
echo 'web-conformance: src does not conform: 4 failure(s) (1 hidden-category, 2 node-version, 1 package-manager)'
exit 1""", "conformance refused: 4 findings, node-version=2, other=1, package-manager=1")
        self.assertEqual(stat.S_IMODE(self.evidence.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.evidence.read_bytes()),
                         ["node-version", "package-manager", "node-version", "other"])

    def test_tm76_archive_failure(self):
        (self.home / "archive").write_text('#!/bin/sh\ntar -cf - -C "$HOME" input\nexit 1\n')
        self.exercise("exit 0", "conformance execution failed")
        self.assertFalse(self.evidence.exists())

    def test_tm76_execution_errors(self):
        for case in ("echo hidden; exit 1", "echo hidden; exit 2", "echo hidden; exit 0",
                     "kill -TERM $$", "head -c 1048577 /dev/zero; exit 1",
                     ("echo 'FAIL [node-version] hidden'; "
                     "echo 'web-conformance: src does not conform: 2 failure(s) (2 node-version)'; exit 1")):
            with self.subTest(case=case):
                self.exercise(case, "conformance execution failed")
                self.assertFalse(self.evidence.exists())


class Preparation(unittest.TestCase):
    def prepare(self, fail=""):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            work = root / NAME
            src = work / "src"
            home = work / "home"
            home.mkdir(parents=True)
            (src / "site").mkdir(parents=True)
            (src / "deploy/site").mkdir(parents=True)
            shutil.copy(TOP / "site/.node-version", src / "site")
            shutil.copy(TOP / "deploy/site/common.sh", src / "deploy/site")
            # Relocate the fixed lab root. The script has no test-mode environment override.
            script = (TOP / "deploy/site/prepare.sh").read_text().replace(str(r.WORK), str(root))
            (src / "deploy/site/prepare.sh").write_text(script)
            for name, text in {
                "id": "echo web-build",
                "ss": "exit 0",
                "node-26": """
                    echo "$*" >> "$HOME/jobs"
                    case "$*" in
                        'node --version') echo v26.13.1 ;;
                        'pnpm --version') echo 12.18.0 ;;
                        'pnpm run build') mkdir build && echo home > build/index.html ;;
                        'pnpm exec playwright install --only-shell --no-remove chromium')
                            test "$PLAYWRIGHT_BROWSERS_PATH" = "$HOME/browsers" || exit 1
                            test "$FAIL" != browser || exit 2 ;;
                        'pnpm run test') test "$FAIL" != test || exit 3 ;;
                        'node scripts/serve-build.js') exec sleep 10 ;;
                        'node scripts/smoke.js '*) test "$FAIL" != smoke || exit 4 ;;
                    esac
                """,
            }.items():
                (root / name).write_text("#!/bin/sh\n" + text)
                (root / name).chmod(0o755)
            result = subprocess.run(["bash", "deploy/site/prepare.sh", SHA], cwd=src, check=False,
                                    timeout=15, env={"HOME": str(home), "PATH": f"{root}:/usr/bin:/bin", "FAIL": fail})
            self.assertEqual(result.returncode == 0, not fail)
            release = work / "release"
            if fail:
                self.assertFalse(release.exists())
                return
            self.assertEqual(sorted(p.name for p in release.iterdir()), ["REVISION", "build"])
            self.assertEqual((release / "REVISION").read_bytes(), LINE)
            self.assertEqual((release / "build/version.txt").read_bytes(), LINE)
            jobs = (home / "jobs").read_text()
            for expected in ("install --frozen-lockfile", "run check", "run lint", "run test", "run build",
                             "install --only-shell --no-remove chromium", "test --project chromium", "--revision " + SHA):
                self.assertIn(expected, jobs)
            self.assertNotIn("--with-deps", jobs)

    def test_tm76_prepare_export(self):
        self.prepare()

    def test_tm76_prepare_failures(self):
        for failure in ("test", "browser", "smoke"):
            with self.subTest(failure=failure):
                self.prepare(failure)


class Workstation(unittest.TestCase):
    def test_tm75_mirror_and_link(self):
        for case in ("mirror", "link", "good"):
            with self.subTest(case=case):
                rows = []
                for name in (*publish.CONTROLS, "site/static/robots.txt"):
                    mode = "100755" if name.endswith(".sh") else "100644"
                    if name == publish.DRIVER and case == "link":
                        mode = "120000"
                    rows.append(f"{mode} blob {name}\t{name}\n")

                def git(op, *args, case=case, rows=rows):
                    if op == "cat-file":
                        return (TOP / args[-1]).read_bytes()
                    if op == "ls-remote":
                        if case == "mirror" and "codeberg" in args[1]:
                            return b"other"
                        return (SHA + "\trefs/heads/main\n").encode()
                    return {"branch": b"main\n", "status": b"", "rev-parse": LINE,
                            "ls-tree": "".join(rows).encode()}[op]

                with patch.object(publish, "git", git):
                    if case == "good":
                        data = json.loads(publish.package(SHA))
                        self.assertEqual(set(data["files"]), set(publish.CONTROLS))
                    else:
                        with self.assertRaises(SystemExit):
                            publish.package(SHA)

if __name__ == "__main__":
    unittest.main()
