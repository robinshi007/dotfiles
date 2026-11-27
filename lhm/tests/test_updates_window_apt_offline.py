"""Check the generated window hook with real APT and a record-only dpkg."""

import fcntl
import os
import shutil
import subprocess
import time
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import FakeExec
from test_updates import DEBIAN_URI, AptFixture

from lhm.core import apt_security, apt_view

PACKAGE = "lhm-offline-window"
CONTROL = (
    f"Package: {PACKAGE}\nArchitecture: amd64\n"
    "Maintainer: LHM <fixture@example.invalid>\nDescription: offline window fixture\n"
)
TOOLS = ("apt-get", "apt-config", "dpkg-deb", "dpkg-scanpackages", "unshare", "mount", "python3")
MOUNT = """
/usr/bin/mount --no-mtab --bind "$1" "$1"
/usr/bin/mount --no-mtab -o remount,bind,noexec "$1"
/usr/bin/python3 -I -c \
    'import os, sys; assert os.statvfs(sys.argv[1]).f_flag & os.ST_NOEXEC' "$1"
shift
exec "$@"
"""
PROBE = """
import os, sys
assert os.getuid() == 0
assert open("/proc/self/uid_map").read().split() == ["0", sys.argv[1], "1"]
assert os.readlink("/proc/self/ns/net") != sys.argv[2]
"""
DPKG = """\
#!/usr/bin/python3 -I
import fcntl
import os
import sys
import time

if "--assert-multi-arch" in sys.argv or "--print-foreign-architectures" in sys.argv:
    sys.exit(0)

action, = [a for a in sys.argv if a in ("--unpack", "--configure", "--triggers-only")]
assert os.environ.get("DPKG_FRONTEND_LOCKED") == "true"
with open({lock!r}, "r+") as lock:
    try:
        fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        sys.exit("APT did not retain the isolated frontend lock")
with open({log!r}, "a") as log:
    print(action, time.time(), file=log, flush=True)
    if action == "--unpack":
        while time.time() < {end!r}:
            time.sleep(0.02)
        print("unpack-completed", time.time(), file=log, flush=True)
"""


def _namespace(noexec: Path) -> list[str]:
    return [
        "/usr/bin/unshare",
        "--user",
        "--map-root-user",
        "--mount",
        "--propagation",
        "private",
        "--net",
        "--fork",
        "--kill-child",
        "/bin/sh",
        "-ec",
        MOUNT,
        "mount-fixture",
        str(noexec),
    ]


def _run(cmd: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=_environment(cwd),
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )


def _environment(root: Path) -> dict[str, str]:
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(root), "TMPDIR": str(root)}


def _require_sandbox(root: Path) -> None:
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        pytest.skip("offline APT requires an unprivileged host UID")
    if not all(shutil.which(tool, path="/usr/bin") for tool in TOOLS):
        pytest.skip("offline APT fixture utilities are unavailable")
    if not Path("/proc/self/ns/net").exists():
        pytest.skip("cannot prove offline APT has a private network namespace")
    probe = _run(
        [
            *_namespace(root),
            "/usr/bin/python3",
            "-I",
            "-c",
            PROBE,
            str(os.getuid()),
            os.readlink("/proc/self/ns/net"),
        ],
        cwd=root,
    )
    if probe.returncode:
        pytest.skip(
            f"cannot isolate APT in a private user/net/noexec mount namespace: {probe.stderr}"
        )
    if os.statvfs(root).f_flag & os.ST_NOEXEC:
        pytest.skip("record-only dpkg needs an executable path outside the private noexec mount")


def _repository(root: Path) -> Path:
    repo = root / "repo"
    repo.mkdir()
    control = root / "build/DEBIAN/control"
    control.parent.mkdir(parents=True)
    control.write_text(CONTROL + "Version: 2.0\n", encoding="utf-8")
    build = _run(
        ["/usr/bin/dpkg-deb", "--build", str(control.parents[1]), str(repo / "window.deb")],
        cwd=root,
    )
    assert build.returncode == 0, build.stderr
    packages = _run(["/usr/bin/dpkg-scanpackages", "."], cwd=repo)
    assert packages.returncode == 0, packages.stderr
    (repo / "Packages").write_text(packages.stdout, encoding="utf-8")
    return repo


def _sandbox_apt(root: Path, view: apt_view.AptView, repo: Path, end: float = 0) -> list[str]:
    status = root / "status"
    status.write_text(CONTROL + "Version: 1.0\nStatus: install ok installed\n", encoding="utf-8")
    (view.root / "lhm.sources").write_text(
        f"Types: deb\nURIs: file:{repo}/\nSuites: ./\nTrusted: yes\n",
        encoding="utf-8",
    )
    methods = root / "methods"
    if not methods.exists():
        methods.mkdir()
        for method in ("file", "copy", "store"):
            (methods / method).symlink_to(Path("/usr/lib/apt/methods") / method)
    dpkg = root / "record-dpkg"
    dpkg.write_text(
        DPKG.format(lock=str(root / "lock-frontend"), log=str(root / "dpkg.log"), end=end),
        encoding="utf-8",
    )
    dpkg.chmod(0o700)
    config = view.root / "view.conf"
    paths = {
        "Dir": root,
        "Dir::State": root,
        "Dir::State::status": status,
        "Dir::State::extended_states": root / "extended_states",
        "Dir::Cache": root,
        "Dir::Cache::archives": view.root / "archives",
        "Dir::Etc": view.root,
        "Dir::Log": root,
        "Dir::Bin::dpkg": dpkg,
        "Dir::Bin::Methods": methods,
    }
    with config.open("a", encoding="utf-8") as script:
        script.write(
            # The host dpkg audit is not part of the admission hook under test.
            "#clear DPkg::Pre-Invoke;\n"
            + "".join(f'{key} "{path}";\n' for key, path in paths.items())
            + 'Acquire::Languages "none";\nAPT::Sandbox::User "root";\n'
        )
    env = [
        *_namespace(view.root),
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        "LC_ALL=C",
        f"HOME={root}",
        f"TMPDIR={root}",
        f"APT_CONFIG={config}",
    ]
    dump = _run([*env, "/usr/bin/apt-config", "dump"], cwd=root)
    assert dump.returncode == 0, dump.stderr
    values = {
        key.lower(): value
        for key, _, value in (line.partition(" ") for line in dump.stdout.splitlines())
        if not key.endswith("::")
    }
    for key, path in paths.items():
        assert values.get(key.lower()) == f'"{path}";'
    hooks = [
        line
        for line in dump.stdout.splitlines()
        if line.startswith("DPkg::")
        and ("Invoke" in line or "Pre-Install-Pkgs:: " in line)
        and not line.endswith(' "";')
    ]
    if view.windowed:
        assert hooks == [
            f'DPkg::Pre-Install-Pkgs:: "/usr/bin/python3 -I {view.root / "window-admission.py"}";'
        ]
        assert values.get("dpkg::tools::options::/usr/bin/python3::version") == '"2";'
    else:
        assert not hooks
    return [*env, "/usr/bin/apt-get"]


@pytest.mark.parametrize("hold_frontend_lock", [True, False], ids=["lock-wait", "already-admitted"])
def test_real_apt_window_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hold_frontend_lock: bool
) -> None:
    _require_sandbox(tmp_path)
    repo = _repository(tmp_path)
    # Reuse fake Debian discovery only; every APT invocation below is real and namespaced.
    discovered = apt_security.AptSecurity(AptFixture(tmp_path, FakeExec(), monkeypatch).runner())
    assert DEBIAN_URI in discovered.sources()
    with ExitStack() as stack:
        refresh = stack.enter_context(apt_view.isolated_view(discovered, {DEBIAN_URI}))
        refresh_apt = _sandbox_apt(tmp_path, refresh, repo)
        update = _run([*refresh_apt, "update"], cwd=tmp_path)
        assert update.returncode == 0, update.stderr

        start = datetime.now(UTC)
        deadline = start + timedelta(seconds=3)
        end = deadline.timestamp()
        view = stack.enter_context(
            apt_view.isolated_view(discovered, {DEBIAN_URI}, window=(start, deadline))
        )
        shutil.copytree(refresh.root / "lists", view.root / "lists", dirs_exist_ok=True)
        apt = _sandbox_apt(tmp_path, view, repo, end)
        log, output = tmp_path / "dpkg.log", tmp_path / "apt.log"
        with (tmp_path / "lock-frontend").open("a+") as lock, output.open("w") as transcript:
            if hold_frontend_lock:
                fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with subprocess.Popen(
                [*apt, "upgrade", "--with-new-pkgs", "--no-remove", "-y"],
                cwd=tmp_path,
                env=_environment(tmp_path),
                stdout=transcript,
                stderr=subprocess.STDOUT,
            ) as process:
                try:
                    if hold_frontend_lock:
                        while time.time() < end and process.poll() is None:
                            if f"held by process {os.getpid()}" in output.read_text():
                                break
                            time.sleep(0.02)
                        observed = output.read_text()
                        assert f"held by process {os.getpid()}" in observed, observed
                        assert time.time() < end and not log.exists()
                        while time.time() < end:
                            time.sleep(0.02)
                        fcntl.lockf(lock, fcntl.LOCK_UN)
                    code = process.wait(timeout=12)
                finally:
                    if process.poll() is None:
                        process.kill()
        observed = output.read_text()
        marker = view.root / apt_view.DENIED_MARKER
        if hold_frontend_lock:
            assert code != 0 and apt_view.WINDOW_CLOSED in observed, observed
            assert marker.is_file() and not log.exists()
        else:
            assert code == 0, observed
            assert not marker.exists()
            events = dict(line.split() for line in log.read_text().splitlines())
            assert float(events["--unpack"]) < end <= float(events["unpack-completed"])
            assert float(events["--configure"]) >= end
