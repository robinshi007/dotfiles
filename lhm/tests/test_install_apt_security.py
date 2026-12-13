import fcntl
import os
import pty
import select
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from lhm.core import apt_runtime, apt_timer
from lhm.core.distro import DistroError
from lhm.core.runner import Runner

PROJECT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT / "scripts/install-apt-security.sh"


def _executable(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(0o755)


@dataclass(frozen=True)
class Install:
    script: Path
    repo: Path
    work: Path
    libexec: Path
    env: dict[str, str]

    @property
    def dest(self) -> Path:
        return self.libexec / "lhm-apt-security"

    def git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True, timeout=10)

    def commit(self) -> None:
        self.git("add", "lhm")
        self.git("-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-qm", "test")

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.script, *args],
            cwd=self.work,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def confirm(
        self, *args: str, timeout: float = 30.0, swap_helper: bool = False
    ) -> tuple[int, str]:
        master, slave = pty.openpty()
        try:
            with subprocess.Popen(
                [self.script, *args],
                cwd=self.work,
                env=self.env,
                stdin=slave,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            ) as proc:
                if swap_helper:
                    assert proc.stdout
                    prompt = b""
                    while b"Type y: " not in prompt:
                        assert select.select([proc.stdout], [], [], timeout)[0]
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        assert chunk, prompt
                        prompt += chunk
                    self.script.with_name("_apt_upgrade.py").write_text(
                        "raise SystemExit('worktree helper executed')\n"
                    )
                os.write(master, b"y\n")
                try:
                    output, _ = proc.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
                return proc.returncode, output
        finally:
            os.close(slave)
            os.close(master)


@pytest.fixture
def install(tmp_path: Path) -> Install:
    if os.geteuid() == 0:
        pytest.skip("the installer requires an unprivileged caller")
    repo = tmp_path / "release checkout"
    project = repo / "lhm"
    for name in ("scripts", "src/lhm/core", "src/lhm/modules", "templates"):
        (project / name).mkdir(parents=True)
    script = Path(shutil.copy2(SCRIPT, project / "scripts"))
    shutil.copy2(SCRIPT.with_name("_install_common.sh"), project / "scripts/_install_common.sh")
    shutil.copy2(SCRIPT.with_name("_apt_upgrade.py"), project / "scripts")
    for name in apt_runtime.WORKER_FILES:
        (project / name).touch()
    sources = project / "src/lhm"
    (sources / "__init__.py").touch()
    shutil.copyfile(PROJECT / "src/lhm/core/apt_runtime.py", sources / "core/apt_runtime.py")
    (sources / "core/files.py").write_text(
        "from pathlib import Path\n"
        "TEMPLATES_DIR = Path(__file__).resolve().parents[3] / 'templates'\n"
        "def render_template(name, **kwargs):\n"
        "    assert (TEMPLATES_DIR / name).read_text().startswith(('# committed', '// Managed'))\n"
    )
    (sources / "modules/updates.py").write_text(
        "def automatic_main(*, windowed=False):\n"
        "    print('committed windowed worker' if windowed else 'committed automatic worker')\n"
        "    return 0\n"
    )
    (project / "templates/apt-security.sources.tmpl").write_text("# committed\n")

    fake_root = tmp_path / "fake root"
    libexec = fake_root / "usr/local/libexec"
    for directory in (fake_root, fake_root / "run", fake_root / "usr", libexec.parent):
        directory.mkdir(mode=0o700)
    work, tools, prefix = (tmp_path / name for name in ("other cwd", "bin", "Python image"))
    work.mkdir()
    tools.mkdir()
    stdlib = prefix / "lib/python3.13/encodings"
    stdlib.mkdir(parents=True)
    (stdlib / "__init__.py").write_text("# private stdlib\n")
    (prefix / "bin").mkdir()
    (prefix / "bin/python3").symlink_to("python3.13")
    _executable(
        prefix / "bin/python3.13",
        """#!/bin/sh
set -eu
[ "$1 $2 $3" = "-I -S -B" ]
shift 3
if [ "$1" = "-c" ]; then
    exec /usr/bin/python3 -I -S -B -c '
import os
import sys
from pathlib import Path

code, interpreter = sys.argv[1:]
prefix = str(Path(interpreter).parent.parent)
sys.executable = interpreter
sys.prefix = sys.base_prefix = sys.exec_prefix = sys.base_exec_prefix = prefix
sys.path[:] = [prefix + "/lib/python3.13"]
sys.version_info = (3, 13)
match os.environ.get("LHM_TEST_DISCOVERY"):
    case "wrong-executable":
        sys.executable += ".other"
    case "wrong-version":
        sys.version_info = (3, 12)
    case "venv":
        sys.prefix += "/venv"
    case "foreign-stdlib":
        sys.path.append("/usr/lib/python3.13")
sys.argv = ["-c", interpreter]
exec(code)
' "$2" "$3"
fi
[ "$PWD" = "/" ]
[ "$HOME" = /root ]
[ "$(umask)" = 0022 ]
[ "${PYTHONPATH-unset}" = unset ]
exec /usr/bin/python3 -I -S -B -c '
import hashlib
import inspect
import os
import stat
import sys
from pathlib import Path

entry = Path(sys.argv[1])
prefix = str(entry.parent / "python")
stdlib = Path(prefix) / "lib/python3.13"
assert (stdlib / "encodings/__init__.py").read_text() == "# private stdlib\\n"
sys.prefix = sys.base_prefix = sys.exec_prefix = sys.base_exec_prefix = prefix
sys.path[:] = [str(stdlib)]
sys.version_info = (3, 13)
sys.argv = sys.argv[1:]
exec(compile(entry.read_bytes(), str(entry), "exec"), {"__file__": str(entry)})
' "$@"
""",
    )
    _executable(
        tools / "uv",
        f"""#!/bin/bash
set -eu
[[ $PWD == {shlex.quote(str(project))} ]]
[[ $# == 7 && "$1 $2 $3 $4" == 'python find --system --managed-python' &&
   "$5 $6 $7" == '--no-python-downloads --resolve-links cpython@3.13' ]]
printf '%s\\n' {shlex.quote(str(prefix / "bin/python3.13"))}
""",
    )
    # Execute the real privileged phase after substituting only temporary host
    # paths and our UID. Never invoke sudo, the host timer, or APT.
    _executable(
        tools / "sudo",
        f"""#!/usr/bin/python3
import hashlib
import os
import sys
import tarfile
import tempfile
from pathlib import Path
from shlex import quote

args = sys.argv[1:]
assert args[:7] == ["--", "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                    "LC_ALL=C", "/bin/bash", "-c"]
work = Path({str(work)!r})
(work / "sudo-called").touch()
mode = work / "mode"
scenario = mode.read_text() if mode.exists() else ""
root = Path({str(fake_root)!r})
libexec = root / "usr/local/libexec"
code = args[7].replace("libexec=/usr/local/libexec", "libexec=" + quote(str(libexec)))
code = code.replace("/run/.lhm-apt-control.lhm.lock", str(root / "run/.lhm-apt-control.lhm.lock"))
for relative in ("/", "/usr", "/usr/local"):
    code = code.replace(f"trusted_dir {{relative}}\\n",
                        f"trusted_dir {{quote(str(root / relative[1:]))}}\\n")
code = code.replace("-uid 0", "-uid " + str(os.geteuid()))
if scenario == "bad-artifact":
    os.dup2(os.open("/dev/null", os.O_RDONLY), 0)
elif scenario == "linked-artifact":
    with tempfile.TemporaryFile() as stream:
        with tarfile.open(fileobj=stream, mode="w") as archive:
            entry = tarfile.TarInfo("python")
            entry.type = tarfile.SYMTYPE
            entry.linkname = "unexpected"
            archive.addfile(entry)
        stream.seek(0)
        args[9] = hashlib.sha256(stream.read()).hexdigest()
        stream.seek(0)
        os.dup2(stream.fileno(), 0)
elif scenario == "oversized-artifact":
    code = code.replace("max_bytes=$((256 * 1024 * 1024))", "max_bytes=512")
elif scenario == "late-conflict":
    code = code.replace('publishing=true', 'ln -s missing -- "$dest"\\npublishing=true')
elif scenario == "kill-after-publish":
    code = code.replace("printf 'Installed", 'kill -KILL "$$"\\n' + "printf 'Installed")
elif scenario == "replace-failed":
    code = code.replace("os.replace(candidate, dest)", 'raise OSError("replace failed")')
elif scenario == "sync-failed":
    code = code.replace("    fd = os.open(path,", '    if path.name == "python3.13": '
                        'raise OSError("image sync failed")\\n    fd = os.open(path,')
elif scenario in ("rollback", "foreign-after", "interrupt", "restore-failed", "old-changed"):
    action = {{
        "rollback": '(stage / "entry.py").unlink()',
        "restore-failed": 'raise ValueError("failed after publish")',
        "old-changed": '(previous / "python/bin/python3.13").write_text("bad"); '
                       'raise ValueError("failed after publish")',
        "foreign-after": 'dest.write_text("foreign"); raise ValueError("failed after publish")',
        "interrupt": "os.kill(os.getpid(), signal.SIGTERM)",
    }}[scenario]
    code = code.replace("probe(dest, new)", action)
    if scenario == "restore-failed":
        code = code.replace("os.replace(backup, dest)", 'raise OSError("restore failed")')
elif scenario == "foreign-under-lock":
    anchor = "        lock_control()"
    code = code.replace(anchor, anchor + '; dest.write_text("other")')
else:
    before_trust_check = {{
        "writable-tree": 'chmod g+w -- "$stage/python/lib/python3.13"',
        "linked-tree": 'ln -s missing -- "$stage/python/lib/extra"',
        "hardlinked-tree": 'ln -- "$stage/entry.py" "$stage/python/lib/extra"',
        "stale-probe": (
            'sed -i s/lhm-apt-security-v3/lhm-apt-security-v1/ '
            '"$stage/src/lhm/core/apt_runtime.py"'
        ),
        "changed-template": 'printf "# extra\\\\n" > "$stage/templates/extra.tmpl"',
    }}.get(scenario)
    if before_trust_check:
        anchor = 'bad=$(find -P "$stage"'
        assert anchor in code
        code = code.replace(anchor, before_trust_check + '\\n' + anchor)
args[7] = code
os.execv(args[1], args[1:])
""",
    )
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["PATH"] = f"{tools}{os.pathsep}{env['PATH']}"
    env["PYTHONPATH"] = str(sources)
    result = Install(script, repo, work, libexec, env)
    result.git("init", "-q")
    result.commit()
    return result


def test_syntax_and_help() -> None:
    subprocess.run(["bash", "-n", SCRIPT], check=True, timeout=10)
    help_result = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True, timeout=10)
    assert help_result.returncode == 0
    assert "--dry-run" in help_result.stdout


def test_dry_run_and_confirmation_do_not_call_sudo(install: Install) -> None:
    assert install.run("--yes").returncode == 2
    plan = install.run("--dry-run")
    assert plan.returncode == 0, plan.stderr
    assert "reviewed commit" in plan.stdout
    assert install.run().returncode == 3
    assert not (install.work / "sudo-called").exists()
    assert not install.libexec.exists()


def _head(install: Install) -> str:
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=install.repo, env=install.env, text=True, timeout=10
    ).strip()


def test_upgrade_requires_reviewed_source(install: Install) -> None:
    commit = _head(install)
    for args in (("--upgrade",), ("--from", commit), ("--upgrade", "--from", "HEAD")):
        assert install.run(*args).returncode == 2
    args = ("--upgrade", "--from", commit)
    plan = install.run(*args, "--dry-run")
    assert plan.returncode == 0 and commit in plan.stdout
    assert not (install.work / "sudo-called").exists()
    status, output = install.confirm(*args)
    assert status != 0 and "missing upgrade destination" in output
    assert not install.dest.exists()


def test_common_helper_is_frozen_before_worktree_swap(install: Install) -> None:
    common = install.script.with_name("_install_common.sh")
    original = common.read_bytes()
    common.write_bytes(original + b"\n")
    assert "reviewed Git HEAD" in install.run("--dry-run").stderr
    common.write_bytes(original)
    _executable(
        install.work.parent / "bin/cmp",
        """#!/bin/bash
set -eu
/usr/bin/cmp "$@"
if [[ $3 == */_install_common.sh ]]; then
    printf 'exit 81\\n' > "$3"
fi
""",
    )
    assert install.run("--dry-run").returncode == 0
    assert common.read_text() == "exit 81\n"


# Frozen v2 disk contract, independent of the checkout's Git history and v3 bundler.
V2_LAUNCHER = (
    "#!/bin/sh\nset -eu\numask 022\ncd /\n"
    'runtime="{runtime}"\n'
    "exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root \\\n"
    '    "$runtime/python/bin/python3.13" -I -S -B "$runtime/entry.py" "$@"\n'
)
V2_ENTRY = """\
import sys
from pathlib import Path

root = Path(__file__).parent
prefix = str(root / "python")
if (
    sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 13)
    or (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix) != (prefix,) * 4
    or not all(path.startswith(prefix + "/") for path in sys.path)
):
    raise SystemExit("lhm apt-daily: invalid private interpreter prefix")
sys.path.append(str(root / "src"))
from lhm.core.apt_runtime import worker_main

raise SystemExit(worker_main(sys.argv[1:]))
"""


def _install_v2(install: Install) -> None:
    project = install.repo / "lhm"
    (project / "src/lhm/core/apt_runtime.py").write_text(f"""\
import hashlib
PROTOCOL = "lhm-apt-security-v2"
LAUNCHER = {V2_LAUNCHER!r}
ENTRYPOINT = {V2_ENTRY!r}

def runtime_identity(root):
    digest = hashlib.sha256()
    for folder, pattern in (("src/lhm", "*.py"), ("templates", "*.tmpl")):
        for path in sorted((root / folder).rglob(pattern)):
            digest.update(str(path.relative_to(root)).encode() + b"\\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return PROTOCOL + " " + digest.hexdigest()

def worker_main(args):
    raise AssertionError("must not execute the old worker")
""")
    (project / "templates/unattended-upgrades.conf.tmpl").write_text(
        'APT::Periodic::Update-Package-Lists "1";\n'
    )
    install.commit()
    runtime = install.libexec / ".lhm-apt-security.v2ABC123"
    install.libexec.mkdir(mode=0o755)
    runtime.mkdir(mode=0o700)
    for name in ("src", "templates"):
        shutil.copytree(project / name, runtime / name)
    shutil.copytree(install.work.parent / "Python image", runtime / "python")
    (runtime / "entry.py").write_text(V2_ENTRY)
    for path in runtime.rglob("*"):
        path.chmod(0o700 if path.is_dir() or path.stat().st_mode & 0o100 else 0o600)
    _executable(install.dest, V2_LAUNCHER.format(runtime=runtime))


@pytest.mark.parametrize("version", [2, 3])
def test_upgrade_from_reviewed_archive(install: Install, version: int) -> None:
    sources = install.repo / "lhm/src/lhm"
    module = sources / "core/apt_runtime.py"
    current = _head(install)
    (sources / "unrelated.py").write_text("# v2 only\n")
    if version == 2:
        _install_v2(install)
    else:
        install.commit()
        status, output = install.confirm()
        assert status == 0, output
    old = _head(install)
    (previous,) = install.libexec.glob(".lhm-apt-security.*")
    assert (previous / "src/lhm/unrelated.py").exists() == (version == 2)
    assert (previous / "templates/unattended-upgrades.conf.tmpl").exists() == (version == 2)
    original = install.dest.read_bytes()
    install.git("restore", f"--source={current}", "lhm")
    module.write_text(module.read_text() + "\n# reviewed new worker\n")
    install.commit()
    module.write_text("raise AssertionError('dirty checkout')\n")
    status, output = install.confirm("--upgrade", "--from", old, swap_helper=True)
    assert status == 0, output
    (backup,) = install.libexec.glob(".lhm-apt-backup.*")
    assert backup.read_bytes() == original and backup.stat().st_nlink == 1
    assert install.dest.read_bytes() != original and install.dest.stat().st_nlink == 1
    assert previous.is_dir()
    (new,) = set(install.libexec.glob(".lhm-apt-security.*")) - {previous}
    assert not (new / "src/lhm/unrelated.py").exists()
    assert (new / "src/lhm/core/apt_runtime.py").read_text().endswith("# reviewed new worker\n")


@pytest.mark.parametrize("mode", [["--probe"], ["--probe", "--windowed"]])
def test_upgrade_requires_exact_probes(install: Install, mode: list[str]) -> None:
    status, output = install.confirm()
    assert status == 0, output
    old = _head(install)
    original = install.dest.stat()
    module = install.repo / "lhm/src/lhm/core/apt_runtime.py"
    module.write_text(
        module.read_text().replace(
            "print(runtime_identity())",
            f"print(runtime_identity() + (' ' if args == {mode!r} else ''))",
        )
    )
    install.commit()
    status, output = install.confirm("--upgrade", "--from", old)
    assert status != 0 and "staged worker protocol or build mismatch" in output, output
    assert os.path.samestat(original, install.dest.stat())
    assert len(list(install.libexec.glob(".lhm-apt-security.*"))) == 1


@pytest.mark.parametrize(
    "scenario",
    [
        "foreign",
        "entry",
        "modified",
        "interpreter",
        "stdlib",
        "linked",
        "lock",
        "foreign-under-lock",
        "replace-failed",
        "sync-failed",
        "rollback",
        "restore-failed",
        "old-changed",
        "foreign-after",
        "interrupt",
    ],
)
def test_upgrade_failures(install: Install, scenario: str) -> None:
    status, output = install.confirm()
    assert status == 0, output
    (previous,) = install.libexec.glob(".lhm-apt-security.*")
    lock = install.libexec.parents[2] / "run/.lhm-apt-control.lhm.lock"
    if scenario == "foreign":
        install.dest.write_text("#!/bin/sh\nexit 0\n")
    elif scenario == "entry":
        (previous / "entry.py").write_text("raise AssertionError()\n")
    elif scenario == "modified":
        (previous / "src/lhm/core/apt_runtime.py").write_text("raise AssertionError()\n")
    elif scenario == "interpreter":
        (previous / "python/bin/python3.13").write_text("#!/bin/sh\nexit 0\n")
    elif scenario == "stdlib":
        (previous / "python/lib/python3.13/encodings/__init__.py").write_text("# changed\n")
    elif scenario == "linked":
        (previous / "python/extra").symlink_to("missing")
    else:
        (install.work / "mode").write_text(scenario)
    original = install.dest.read_bytes()
    with lock.open("w") as stream:
        lock.chmod(0o600)
        if scenario == "lock":
            fcntl.flock(stream, fcntl.LOCK_EX)
        status, output = install.confirm("--upgrade", "--from", _head(install))
    assert status != 0, output
    assert previous.is_dir()
    if scenario in {"foreign-after", "interrupt", "restore-failed", "old-changed"}:
        assert "retaining both runtimes" in output
        assert len(list(install.libexec.glob(".lhm-apt-security.*"))) == 2
        if scenario == "foreign-after":
            assert install.dest.read_text() == "foreign"
        else:
            assert install.dest.read_bytes() != original
        if scenario == "restore-failed":
            assert "restore failed" in output
        if scenario == "old-changed":
            assert "CPython payload differs" in output
    else:
        assert list(install.libexec.glob(".lhm-apt-security.*")) == [previous]
        assert install.dest.read_bytes() == (
            b"other" if scenario == "foreign-under-lock" else original
        )
        if scenario == "rollback":
            assert "restored previous launcher" in output
        elif scenario == "lock":
            assert "APT control lock is busy" in output
        elif scenario == "replace-failed":
            assert "replace failed" in output
        elif scenario == "sync-failed":
            assert "image sync failed" in output
        elif scenario in {"interpreter", "stdlib"}:
            assert "CPython payload differs" in output


@pytest.mark.parametrize(
    "scenario", ["wrong-executable", "wrong-version", "venv", "foreign-stdlib"]
)
def test_discovery_rejects_mismatched_interpreter_identity(install: Install, scenario: str) -> None:
    install.env["LHM_TEST_DISCOVERY"] = scenario
    result = install.run("--dry-run")
    assert result.returncode != 0
    assert "cannot validate the lhm Python image" in result.stderr
    assert not (install.work / "sudo-called").exists()


def test_refuses_uncommitted_installer_and_committed_symlink(install: Install) -> None:
    original = install.script.read_text()
    install.script.write_text(original + "\n# dirty\n")
    dirty = install.run("--dry-run")
    assert dirty.returncode != 0 and "reviewed Git HEAD" in dirty.stderr
    install.script.write_text(original)
    (install.repo / "lhm/templates/extra.tmpl").symlink_to("missing")
    install.commit()
    linked = install.run("--dry-run")
    assert linked.returncode != 0 and "unexpected file" in linked.stderr
    assert not (install.work / "sudo-called").exists()


@pytest.mark.parametrize(("arguments", "mode"), [((), "automatic"), (("--windowed",), "windowed")])
def test_install_and_run_without_checkout_then_refuse_reinstall(
    install: Install,
    monkeypatch: pytest.MonkeyPatch,
    arguments: tuple[str, ...],
    mode: str,
) -> None:
    project = install.repo / "lhm"
    (project / "src/lhm/modules/updates.py").write_text("raise RuntimeError('dirty checkout')\n")
    (project / "src/lhm/untracked.py").touch()
    (project / "templates/apt-security.sources.tmpl").write_text("# dirty\n")
    status, output = install.confirm()
    assert status == 0, output
    assert install.dest.is_file() and not install.dest.is_symlink()
    info = install.dest.stat()
    assert info.st_mode & 0o7777 == 0o755 and info.st_uid == os.geteuid()
    assert info.st_nlink == 1
    (runtime,) = install.libexec.glob(".lhm-apt-security.*")
    assert runtime.stat().st_mode & 0o7777 == 0o700
    assert not (runtime / "src/lhm/untracked.py").exists()
    assert not (runtime / "python/bin/python3").is_symlink()
    status, output = install.confirm()
    assert status != 0 and "destination already exists" in output
    assert install.dest.stat().st_ino == info.st_ino
    shutil.rmtree(install.repo)
    monkeypatch.setattr(apt_timer, "HELPER", install.dest)
    # The staged fixture uses this test user's UID and a temporary parent;
    # verify exactly the production launcher contents and invoke its real probe.
    monkeypatch.setattr(apt_timer, "_TRUST_ROOT", install.libexec.parents[2])
    monkeypatch.setattr(apt_timer, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(apt_runtime, "_ROOT_UID", os.geteuid())
    expected = apt_runtime.runtime_identity(runtime)
    assert expected.startswith("lhm-apt-security-v3 ")
    monkeypatch.setattr(
        apt_timer,
        "runtime_identity",
        lambda root=None: apt_runtime.runtime_identity(root or runtime),
    )
    apt_timer._verify_helper(Runner(), windowed=bool(arguments))
    result = subprocess.run(
        [install.dest, *arguments],
        cwd=install.work,
        env=install.env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"committed {mode} worker"


def test_publication_keeps_one_link_even_if_installer_is_killed(install: Install) -> None:
    (install.work / "mode").write_text("kill-after-publish")
    status, output = install.confirm()
    assert status != 0, output
    assert install.dest.stat().st_nlink == 1
    (runtime,) = install.libexec.glob(".lhm-apt-security.*")
    assert not (runtime / "launcher").exists()
    probe = subprocess.run(
        [install.dest, "--probe"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert probe.stdout == apt_runtime.runtime_identity(runtime) + "\n"


def test_offline_wheel_matches_archived_worker(install: Install, tmp_path: Path) -> None:
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("offline wheel integration requires uv")
    base = Path(sys.base_prefix).resolve()
    python = base / "bin/python3.13"
    stdlib = base / "lib/python3.13"
    if not python.is_file() or not stdlib.is_dir():
        pytest.skip("worker integration requires a standalone CPython 3.13 image")

    project = install.repo / "lhm"
    for rel in ("src/lhm", "templates"):
        shutil.copytree(
            PROJECT / rel,
            project / rel,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    shutil.copyfile(PROJECT / "pyproject.toml", project / "pyproject.toml")
    install.commit()

    env = {**install.env, "TMPDIR": str(tmp_path), "UV_NO_PROGRESS": "1"}

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args, cwd=install.work, env=env, capture_output=True, text=True, timeout=60
        )

    wheels = tmp_path / "dist"
    offline_python = ("--offline", "--no-python-downloads", "--python", sys.executable)
    build = run(uv, "build", *offline_python, "--out-dir", str(wheels), str(project))
    if build.returncode and "was not found in the cache" in build.stderr:
        pytest.skip("offline build requirements are not cached")
    assert build.returncode == 0, build.stderr
    (wheel,) = wheels.glob("*.whl")
    venv = tmp_path / "wheel venv"
    created = run(uv, "venv", *offline_python, str(venv))
    assert created.returncode == 0, created.stderr
    installed_python = str(venv / "bin/python")
    installed = run(
        uv,
        "pip",
        "install",
        "--offline",
        "--no-index",
        "--no-deps",
        "--link-mode",
        "copy",
        "--python",
        installed_python,
        str(wheel),
    )
    assert installed.returncode == 0, installed.stderr

    # Use a genuine relocated interpreter without bundling unrelated uv data
    # (headers, manpages or site-packages) into this temporary fixture.
    image = tmp_path / "Python image"
    shutil.rmtree(image)
    (image / "bin").mkdir(parents=True)
    shutil.copy2(python, image / "bin/python3.13")
    shutil.copytree(
        stdlib,
        image / "lib/python3.13",
        ignore=shutil.ignore_patterns("__pycache__", "site-packages"),
    )
    for library in (base / "lib").glob("libpython*.so.*"):
        shutil.copy2(library, image / "lib")
    install.env["TMPDIR"] = str(tmp_path)
    status, output = install.confirm(timeout=60)
    assert status == 0, output
    shutil.rmtree(install.repo)
    shutil.rmtree(image)

    expected = run(
        installed_python,
        "-I",
        "-B",
        "-c",
        """
import sys
from pathlib import Path
from lhm.core.apt_runtime import runtime_identity
from lhm.core.files import TEMPLATES_DIR, render_template

assert TEMPLATES_DIR.is_relative_to(Path(sys.prefix))
assert "Types: deb" in render_template(
    "apt-security.sources.tmpl", uri="uri", suite="suite", arch="arch",
    keyring="keyring", components="components",
)
print(runtime_identity())
""",
    )
    observed = run(str(install.dest), "--probe")
    assert expected.returncode == 0, expected.stderr
    assert observed.returncode == 0, observed.stderr
    assert expected.stdout.startswith(f"{apt_runtime.PROTOCOL} ")
    assert observed.stdout == expected.stdout
    shutil.rmtree(install.libexec)


@pytest.mark.parametrize(
    "scenario", ["symlink", "hardlink", "writable", "owner", "bytecode", "entry"]
)
def test_runtime_verifier_rejects_nested_untrusted_paths(
    install: Install,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
) -> None:
    status, output = install.confirm()
    assert status == 0, output
    (runtime,) = install.libexec.glob(".lhm-apt-security.*")
    monkeypatch.setattr(apt_runtime, "_ROOT_UID", os.geteuid())
    apt_runtime.verify_runtime_tree(runtime)
    stdlib = runtime / "python/lib/python3.13"
    if scenario == "symlink":
        (stdlib / "link").symlink_to("missing")
    elif scenario == "hardlink":
        (stdlib / "link").hardlink_to(runtime / "entry.py")
    elif scenario == "writable":
        (stdlib / "encodings").chmod(0o722)
    elif scenario == "owner":
        monkeypatch.setattr(apt_runtime, "_ROOT_UID", os.geteuid() + 1)
    elif scenario == "bytecode":
        (runtime / "src/lhm/worker.pyc").touch()
    else:
        (runtime / "entry.py").write_text("raise SystemExit(0)\n")
    with pytest.raises(DistroError, match="untrusted|entry point"):
        apt_runtime.verify_runtime_tree(runtime)


@pytest.mark.parametrize(
    ("scenario", "message"),
    [
        ("bad-artifact", "artifact digest mismatch"),
        ("linked-artifact", "unsafe artifact entry"),
        ("oversized-artifact", "artifact is too large"),
        ("bad-probe", "cannot identify the committed worker release"),
        ("legacy-worker", "staged worker probe failed"),
        ("stale-probe", "worker protocol or build mismatch"),
        ("changed-template", "worker protocol or build mismatch"),
        ("writable-tree", "staged worker tree contains an untrusted path"),
        ("linked-tree", "staged worker tree contains an untrusted path"),
        ("hardlinked-tree", "staged worker tree contains an untrusted path"),
        ("dangling-target", "destination already exists"),
        ("late-conflict", "cannot publish launcher without replacing"),
        ("unsafe-parent", "untrusted directory"),
    ],
)
def test_refuses_unsafe_install(install: Install, scenario: str, message: str) -> None:
    if scenario == "bad-probe":
        (install.repo / "lhm/templates/apt-security.sources.tmpl").unlink()
        install.commit()
    elif scenario == "legacy-worker":
        updates = install.repo / "lhm/src/lhm/modules/updates.py"
        updates.write_text("def automatic_main():\n    return 0\n")
        install.commit()
    elif scenario == "dangling-target":
        install.libexec.mkdir(mode=0o700)
        install.dest.symlink_to("missing")
    elif scenario == "unsafe-parent":
        install.libexec.mkdir()
        install.libexec.chmod(0o777)
    else:
        (install.work / "mode").write_text(scenario)
    status, output = install.confirm()
    assert status != 0 and message in output, output
    if scenario in {"dangling-target", "late-conflict"}:
        assert install.dest.readlink() == Path("missing")
        assert list(install.libexec.iterdir()) == [install.dest]
    elif scenario != "bad-probe":
        assert list(install.libexec.iterdir()) == []
