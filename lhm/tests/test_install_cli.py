import errno
import fcntl
import os
import pty
import select
import shlex
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/install-cli.sh"
REPO = SCRIPT.parents[2]
WRAPPERS = ("lhm_install.sh", "lhm_update.sh")
PYTHON = Path("/usr/bin/python3.13")


def _executable(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(0o755)


@dataclass(frozen=True)
class Install:
    repo: Path
    script: Path
    cwd: Path
    opt: Path
    state_run: Path
    etc: Path
    tmp: Path
    env: dict[str, str]

    @property
    def dest(self) -> Path:
        return self.opt / "lhm"

    def git(self, *args: str) -> str:
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, env=self.env, text=True, timeout=10
        ).strip()

    def commit(self) -> None:
        self.git("add", "lhm")
        self.git("-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-qm", "test")

    def run(self, *args: str, wrapper: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.script if wrapper is None else self.repo / wrapper, *args],
            cwd=self.cwd,
            env=self.env,
            input="y\n",
            capture_output=True,
            text=True,
            timeout=10,
        )

    def confirm(self, answer: bytes = b"y\n", *, wrapper: str | None = None) -> tuple[int, str]:
        master, slave = pty.openpty()
        try:
            command = [self.script] if wrapper is None else [self.repo / wrapper, "-r"]
            with subprocess.Popen(
                command, cwd=self.cwd, env=self.env, stdin=slave, stdout=slave, stderr=slave
            ) as proc:
                os.close(slave)
                slave = -1
                output = bytearray()
                deadline = monotonic() + 30
                try:
                    while True:
                        ready, _, _ = select.select(
                            [master], [], [], max(0, deadline - monotonic())
                        )
                        if not ready:
                            pytest.fail(f"installer timed out: {output.decode(errors='replace')}")
                        try:
                            output.extend(os.read(master, 4096))
                        except OSError as exc:
                            if exc.errno != errno.EIO:
                                raise
                            break
                        if answer and b"Type y: " in output:
                            os.write(master, answer)
                            answer = b""
                    return proc.wait(timeout=5), output.decode()
                finally:
                    if proc.poll() is None:
                        proc.kill()
        finally:
            if slave != -1:
                os.close(slave)
            os.close(master)


@pytest.fixture
def install(tmp_path: Path) -> Install:
    if os.geteuid() == 0:
        pytest.skip("the installer requires an unprivileged caller")
    if (
        not PYTHON.is_file()
        or subprocess.run(
            [PYTHON, "-I", "-S", "-B", "-c", "import ensurepip, venv"], check=False
        ).returncode
    ):
        pytest.skip("Debian system Python 3.13 with venv is not installed")
    repo, cwd, opt, state_run, etc, tools, tmp = (
        tmp_path / name
        for name in ("checkout", "other cwd", "fake opt", "fake run", "fake etc", "tools", "tmp")
    )
    for directory in (repo, cwd, opt, state_run, etc, tools, tmp):
        directory.mkdir(mode=0o700)
    (etc / "ssh").mkdir(mode=0o755)
    (etc / "ssh/sshd_config.d").mkdir(mode=0o755)
    for wrapper in WRAPPERS:
        shutil.copy2(REPO / wrapper, repo / wrapper)
    project = repo / "lhm"
    for name in ("scripts", "src/lhm/core", "templates"):
        (project / name).mkdir(parents=True)
    script = project / "scripts/install-cli.sh"
    shutil.copy2(SCRIPT.with_name("_install_common.sh"), project / "scripts/_install_common.sh")
    # Commit a test copy with only the sudo executable changed. The shim never elevates.
    _executable(
        script,
        SCRIPT.read_text().replace("/usr/bin/sudo --", f"{shlex.quote(str(tools / 'sudo'))} --"),
    )
    (project / "pyproject.toml").write_text('[project]\nrequires-python = "==3.13.*"\n')
    (project / "build-constraints.txt").write_text("hatchling==1.33.0 --hash=sha256:0\n")
    (project / "src/lhm/__init__.py").touch()
    (project / "src/lhm/cli.py").write_text(
        "import os\n"
        "import stat\n"
        "import sys\n"
        "from pathlib import Path\n"
        "def main():\n"
        "    if sys.argv[1:] == ['--help']:\n"
        "        assert Path.cwd() == Path('/')\n"
        "        assert stat.S_IMODE(Path(sys.prefix).parent.stat().st_mode) == 0o700\n"
        "        assert os.environ['PIP_CONFIG_FILE'] == '/dev/null'\n"
        "        assert 'PIP_TARGET' not in os.environ and 'VIRTUAL_ENV' not in os.environ\n"
        "        assert 'PYTHONPATH' not in os.environ\n"
        "    else:\n"
        "        message = Path(sys.argv[1]).read_text()\n"
        "        print(f'committed CLI: {message} (SSH={os.environ[\"SSH_CONNECTION\"]})')\n"
        "        assert os.environ['PATH'] == '/usr/sbin:/usr/bin:/sbin:/bin'\n"
        "    return 0\n"
    )
    (project / "src/lhm/core/files.py").write_text(
        "from pathlib import Path\nTEMPLATES_DIR = Path(__file__).parents[1] / 'templates'\n"
    )
    (project / "templates/example.tmpl").write_text("committed template\n")

    # Stub only the unprivileged builder; exercise Debian venv, pip and the generated
    # launcher for real, without a dependency download or a real privileged install.
    _executable(
        tools / "uv",
        f"""#!{PYTHON} -I
import hashlib
import os
import sys
from pathlib import Path
from zipfile import ZipFile

cwd = Path({str(cwd)!r})
assert os.geteuid() != 0
out, source = map(Path, sys.argv[-2:])
assert sys.argv[1:-2] == [
    "--no-config", "build", "--wheel", "--no-sources", "--no-managed-python",
    "--no-python-downloads", "--build-constraints", str(source / "build-constraints.txt"),
    "--require-hashes", "--python", {str(PYTHON)!r}, "--out-dir",
]
assert out.parent == source.parent and source.parent != cwd
assert not (source / "src/lhm/untracked.py").exists()
assert (source / "build-constraints.txt").is_file()
assert (source / "templates/example.tmpl").read_text() == "committed template\\n"
dist = "lhm-0.1.0.dist-info"
files = {{
    p.relative_to(source / "src").as_posix(): p.read_text()
    for p in (source / "src/lhm").rglob("*.py")
}}
for p in (source / "templates").glob("*.tmpl"):
    files["lhm/templates/" + p.name] = p.read_text()
scenario = (cwd / "scenario").read_text() if (cwd / "scenario").exists() else ""
if scenario == "template":
    files["lhm/templates/example.tmpl"] = "changed"
if scenario == "cli":
    files["lhm/cli.py"] = "def main(): return 1\\n"
files.update({{
    f"{{dist}}/WHEEL": "Wheel-Version: 1.0\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n",
    f"{{dist}}/METADATA": "Metadata-Version: 2.1\\nName: lhm\\nVersion: 0.1.0\\n",
    f"{{dist}}/entry_points.txt": "[console_scripts]\\nlhm = lhm.cli:main\\n",
}})
files[f"{{dist}}/RECORD"] = "".join(f"{{name}},,\\n" for name in [*files, f"{{dist}}/RECORD"])
wheel = out / "lhm-0.1.0-py3-none-any.whl"
with ZipFile(wheel, "w") as archive:
    for name, value in files.items():
        archive.writestr(name, value)
(cwd / "built-digest").write_text(hashlib.sha256(wheel.read_bytes()).hexdigest())
""",
    )
    _executable(
        tools / "sudo",
        f"""#!{PYTHON} -I
import os
import sys
from pathlib import Path
from shlex import quote

args = sys.argv[1:]
assert args[:7] == ["--", "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                    "LC_ALL=C", "/usr/bin/bash", "-c"]
cwd = Path({str(cwd)!r})
(cwd / "sudo-called").touch()
scenario = (cwd / "scenario").read_text() if (cwd / "scenario").exists() else ""
assert args[9] == "lhm-0.1.0-py3-none-any.whl"
assert args[10] == (cwd / "built-digest").read_text()
assert args[12] in ("install", "update") and len(args[13]) == 40
for system, fixture in {{
    "opt": {str(opt)!r}, "run": {str(state_run)!r}, "etc": {str(etc)!r},
}}.items():
    assignment = f"{{system}}=/{{system}}\\n"
    assert args[7].count(assignment) == 1
    args[7] = args[7].replace(assignment, f"{{system}}={{quote(fixture)}}\\n")
args[7] = args[7].replace("trusted_dir /\\n", "trusted_dir " + quote({str(tmp_path)!r}) + "\\n")
args[7] = args[7].replace('-uid 0', '-uid ' + str(os.geteuid()))
args[7] = args[7].replace(
    '-uid ' + str(os.geteuid()) + ' -perm -0100', '-uid 0 -perm -0100'
)
args[7] = args[7].replace(
    '    found=$(find -P "$1" -maxdepth 0 -type d -uid ' + str(os.geteuid()),
    '    local uid=' + str(os.geteuid()) + '\\n'
    '    case "$1" in /usr|/usr/bin) uid=0 ;; esac\\n'
    '    found=$(find -P "$1" -maxdepth 0 -type d -uid "$uid"',
)
corrupt_link = {{
    "system-link": 'ln -sfn -- /usr/bin/python3 "$python"',
    "alias-link": 'ln -sfn -- /usr/bin/python3.13 "$venv/bin/python3"',
    "lib64-link": 'ln -sfn -- bin "$venv/lib64"',
}}.get(scenario)
verify = '\\nverify_tree "$venv" "$tree"\\n'
if corrupt_link:
    anchor = verify
    assert args[7].count(anchor) == 2
    args[7] = args[7].replace(anchor, "\\n" + corrupt_link + anchor, 1)
if scenario == "extra-link":
    anchor = verify + "timeout"
    assert args[7].count(anchor) == 1
    args[7] = args[7].replace(anchor, '\\nln -s -- "$system_python" "$venv/extra"' + anchor)
if scenario == "digest":
    fd = os.open("/dev/null", os.O_RDONLY)
    os.dup2(fd, 0)
    os.close(fd)
if scenario == "published":
    anchor = 'chmod 0755 -- "$dest"'
    assert args[7].count(anchor) == 1
    args[7] = args[7].replace(anchor, anchor + '\\nkill -TERM "$$"')
if scenario in (
    "rename-failure", "update-published", "late-pending", "check-update-lock",
    "pre-switch-sync-failure", "post-switch-sync-failure", "cross-device-rename",
):
    lines = args[7].splitlines(keepends=True)
    anchor = next(
        i for i, line in enumerate(lines) if '<<\\'PY\\'' in line and '"$candidate"' in line
    )
    end = lines.index("PY\\n", anchor + 1)
    if scenario == "rename-failure":
        replace = lines.index("    os.replace(candidate, launcher)\\n", anchor)
        lines[replace] = "    os.replace(candidate, launcher + '/not-a-directory')\\n"
    elif scenario == "update-published":
        lines.insert(end + 1, '    kill -TERM "$$"\\n')
    elif scenario == "late-pending":
        anchor = lines.index('    lock_ssh\\n')
        lines.insert(
            anchor,
            '    mkdir -m 0700 -- "$run/lhm-ssh-rollback"\\n'
            '    ln -s missing "$run/lhm-ssh-rollback/pending.json"\\n',
        )
    elif scenario == "check-update-lock":
        def trace(event, indent="    "):
            return (
                indent + "with open({str(cwd / "durability")!r}, 'a') as trace:\\n"
                + indent + f"    trace.write({{event}} + '\\\\n')\\n"
            )

        replace = lines.index("    os.replace(candidate, launcher)\\n", anchor)
        lines.insert(replace, trace("'replace'"))
        fsync = lines.index("        os.fsync(fd)\\n", anchor)
        lines.insert(fsync + 1, trace("path", indent="        "))
        lines.insert(
            anchor,
            '    if flock -n "$run/lhm-cli-update.lock" true; then die "missing update lock"; fi\\n'
            '    if flock -n "$etc/ssh/sshd_config.d/.99-lhm.conf.lhm.lock" true; then\\n'
            '        die "missing SSH lock"\\n'
            '    fi\\n',
        )
    elif scenario in ("pre-switch-sync-failure", "post-switch-sync-failure"):
        predicate = "path == candidate" if scenario.startswith("pre-") else (
            "path == bin_dir and not os.path.exists(candidate)"
        )
        fsync = lines.index("        os.fsync(fd)\\n", anchor)
        lines.insert(
            fsync, f"        if {{predicate}}:\\n            raise OSError(5, 'test EIO')\\n"
        )
    else:
        replace = lines.index("    os.replace(candidate, launcher)\\n", anchor)
        lines[replace] = "    raise OSError(18, 'test EXDEV')\\n"
    args[7] = "".join(lines)
os.execv(args[1], args[1:])
""",
    )
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        PATH=f"{tools}:{env['PATH']}",
        TMPDIR=str(tmp),
        PYTHONPATH=str(cwd),
        PIP_TARGET=str(cwd / "bad-pip-target"),
        VIRTUAL_ENV=str(cwd / "bad-venv"),
        SSH_CONNECTION="preserved",
    )
    result = Install(repo, script, cwd, opt, state_run, etc, tmp, env)
    result.git("init", "-q")
    result.commit()
    return result


def test_syntax_and_help() -> None:
    subprocess.run(["bash", "-n", SCRIPT], check=True, timeout=10)
    result = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and "--dry-run" in result.stdout


def test_dry_run_and_non_interactive_never_build_or_use_sudo(install: Install) -> None:
    result = install.run("--dry-run")
    assert result.returncode == 0, result.stderr
    assert install.git("rev-parse", "HEAD") in result.stdout
    assert install.run().returncode == 3
    assert not list(install.cwd.iterdir())
    assert not list(install.tmp.iterdir())
    assert not install.dest.exists()


@pytest.mark.parametrize(
    ("wrapper", "description"), [(WRAPPERS[0], "First install"), (WRAPPERS[1], "Update")]
)
def test_wrapper_preview_has_no_side_effects(
    install: Install, wrapper: str, description: str
) -> None:
    assert install.run("--help", wrapper=wrapper).returncode == 0
    assert install.run("--unexpected", wrapper=wrapper).returncode == 2
    result = install.run(wrapper=wrapper)
    assert result.returncode == 0, result.stderr
    assert description in result.stdout and install.git("rev-parse", "HEAD") in result.stdout
    assert install.run("-r", wrapper=wrapper).returncode == 3
    assert not any(list(path.iterdir()) for path in (install.cwd, install.tmp, install.opt))
    assert not list(install.state_run.iterdir())
    assert not list((install.etc / "ssh/sshd_config.d").iterdir())


def test_relative_invocation_ignores_cdpath(install: Install) -> None:
    project = install.repo / "lhm"
    result = subprocess.run(
        ["scripts/install-cli.sh", "--dry-run"],
        cwd=project,
        env=install.env | {"CDPATH": str(project)},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert install.git("rev-parse", "HEAD") in result.stdout


def test_refuses_uncommitted_script_migration_and_symlink(install: Install) -> None:
    original = install.script.read_text()
    install.script.write_text(original + "\n# dirty\n")
    assert "reviewed Git HEAD" in install.run("--dry-run").stderr
    install.script.write_text(original)
    pyproject = install.repo / "lhm/pyproject.toml"
    migrated = pyproject.read_text()
    pyproject.write_text(migrated.replace("3.13", "3.15"))
    install.commit()
    pyproject.write_text(migrated)
    assert "commit the Python 3.13 migration" in install.run("--dry-run").stderr
    (install.repo / "lhm/templates/linked.tmpl").symlink_to("example.tmpl")
    install.commit()
    assert "unexpected file" in install.run("--dry-run").stderr
    assert not (install.cwd / "sudo-called").exists()


@pytest.mark.parametrize(
    ("kind", "expected_error"),
    [
        ("missing", "missing required files"),
        ("symlink", "unexpected file"),
    ],
)
def test_refuses_missing_or_symlinked_build_constraints(
    install: Install, kind: str, expected_error: str
) -> None:
    constraints = install.repo / "lhm/build-constraints.txt"
    constraints.unlink()
    if kind == "symlink":
        external = install.tmp / "external-constraints.txt"
        external.write_text("hatchling==1.33.0 --hash=sha256:0\n")
        constraints.symlink_to(external)
    install.commit()
    result = install.run("--dry-run")
    assert result.returncode != 0
    assert expected_error in result.stderr
    assert not (install.cwd / "built-digest").exists()
    assert not (install.cwd / "sudo-called").exists()


def test_tty_refusal_does_not_use_sudo(install: Install) -> None:
    code, output = install.confirm(b"n\n")
    assert code == 3 and "Aborted" in output
    assert install.git("rev-parse", "HEAD") in output
    assert (install.cwd / "built-digest").read_text() in output
    assert not (install.cwd / "sudo-called").exists()
    assert not list(install.tmp.iterdir())


def test_installed_launcher_uses_committed_wheel_and_preserves_cwd(install: Install) -> None:
    install.opt.chmod(0o2755)
    project = install.repo / "lhm"
    (project / "src/lhm/cli.py").write_text("raise RuntimeError('dirty checkout')\n")
    (project / "src/lhm/untracked.py").touch()
    (project / "templates/example.tmpl").write_text("dirty template\n")
    (install.cwd / "lhm").mkdir()
    (install.cwd / "lhm/__init__.py").write_text("raise RuntimeError('cwd import')\n")
    (install.cwd / "sitecustomize.py").write_text("raise RuntimeError('user site')\n")
    (install.cwd / "relative input").write_text("from caller cwd")

    code, output = install.confirm()
    assert code == 0, output
    launcher = install.dest / "bin/lhm"
    assert stat.S_IMODE(install.dest.stat().st_mode) == 0o755
    assert stat.S_IMODE(launcher.stat().st_mode) == 0o755 and not launcher.is_symlink()
    venv = install.dest / "venv"
    assert (venv / "bin/python3.13").readlink() == PYTHON
    assert (venv / "bin/python3").readlink() == Path("python3.13")
    assert (venv / "bin/python").readlink() == Path("python3.13")
    if (venv / "lib64").exists():
        assert (venv / "lib64").readlink() == Path("lib")
    assert not (install.dest / ".install").exists()
    assert not list(install.tmp.iterdir())
    result = subprocess.run(
        [launcher, "relative input"],
        cwd=install.cwd,
        env=install.env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "committed CLI: from caller cwd (SSH=preserved)\n"
    assert not result.stderr


@pytest.mark.parametrize("kind", ["private-dir", "symlink", "file"])
def test_existing_destination_is_never_touched(install: Install, kind: str) -> None:
    if kind == "private-dir":
        install.dest.mkdir(mode=0o700)
        (install.dest / "winner").write_text("keep")
    elif kind == "symlink":
        install.dest.symlink_to("missing")
    else:
        install.dest.write_text("keep")
    before = install.dest.lstat()
    code, output = install.confirm()
    assert code != 0 and "existing destinations are not replaced" in output
    assert install.dest.lstat().st_ino == before.st_ino
    if kind == "private-dir":
        assert (install.dest / "winner").read_text() == "keep"


@pytest.mark.parametrize("kind", ["writable", "symlink"])
def test_rejects_untrusted_opt(install: Install, kind: str) -> None:
    if kind == "writable":
        install.opt.chmod(0o775)
    else:
        real_opt = install.opt.with_name("real opt")
        install.opt.rename(real_opt)
        install.opt.symlink_to(real_opt)
    code, output = install.confirm()
    assert code != 0 and "untrusted directory" in output
    assert not install.dest.exists()


@pytest.mark.parametrize(
    ("scenario", "message"),
    [
        ("digest", "wheel digest mismatch"),
        ("template", "installed templates do not match"),
        ("cli", "installed CLI probe failed"),
        ("system-link", "unexpected venv link"),
        ("alias-link", "unexpected venv link"),
        ("lib64-link", "unexpected venv link"),
        ("extra-link", "untrusted installed path"),
    ],
)
def test_failed_install_cleans_its_private_directory(
    install: Install, scenario: str, message: str
) -> None:
    (install.cwd / "scenario").write_text(scenario)
    code, output = install.confirm()
    assert code != 0 and message in output
    assert not install.dest.exists()
    assert not list(install.tmp.iterdir())


def test_signal_after_publication_does_not_remove_install(install: Install) -> None:
    (install.cwd / "scenario").write_text("published")
    code, output = install.confirm()
    assert code != 0, output
    assert stat.S_IMODE(install.dest.stat().st_mode) == 0o755
    assert (install.dest / "bin/lhm").is_file()


@pytest.fixture
def installed(install: Install) -> Install:
    code, output = install.confirm(wrapper="lhm_install.sh")
    assert code == 0, output
    return install


@pytest.mark.parametrize(
    ("kind", "message"),
    [
        ("missing", "no existing CLI install"),
        ("unpublished", "not a published CLI"),
        ("symlink", "untrusted directory"),
    ],
)
def test_update_requires_published_install(install: Install, kind: str, message: str) -> None:
    if kind == "unpublished":
        install.dest.mkdir(mode=0o700)
    elif kind == "symlink":
        install.dest.symlink_to("missing")
    code, output = install.confirm(wrapper="lhm_update.sh")
    assert code != 0 and message in output
    assert not (install.dest / "releases").exists()


@pytest.mark.parametrize(
    ("kind", "message"),
    [
        ("custom-launcher", "unrecognized active launcher"),
        ("launcher-link", "untrusted active launcher"),
        ("writable-venv", "untrusted installed path"),
        ("incomplete-venv", "active venv is incomplete"),
        ("releases-link", "untrusted directory"),
        ("private-releases", "releases directory must be mode 0755"),
    ],
)
def test_update_refuses_untrusted_layout(installed: Install, kind: str, message: str) -> None:
    launcher = installed.dest / "bin/lhm"
    if kind == "custom-launcher":
        launcher.write_text(launcher.read_text() + "# modified\n")
    elif kind == "launcher-link":
        launcher.rename(launcher.with_name("real-lhm"))
        launcher.symlink_to("real-lhm")
    elif kind == "writable-venv":
        (installed.dest / "venv/pyvenv.cfg").chmod(0o666)
    elif kind == "incomplete-venv":
        (installed.dest / "venv/lib/python3.13/site-packages/lhm/cli.py").unlink()
    elif kind == "private-releases":
        (installed.dest / "releases").mkdir(mode=0o700)
    else:
        (installed.dest / "releases").symlink_to("missing")
    before = launcher.read_bytes(), launcher.lstat().st_ino
    code, output = installed.confirm(wrapper="lhm_update.sh")
    assert code != 0 and message in output
    assert (launcher.read_bytes(), launcher.lstat().st_ino) == before
    if kind == "private-releases":
        assert not list((installed.dest / "releases").iterdir())


@pytest.mark.parametrize("kind", ["pending", "dangling-pending", "state-link", "writable-state"])
def test_update_fails_closed_on_ssh_state(installed: Install, kind: str) -> None:
    state = installed.state_run / "lhm-ssh-rollback"
    if kind == "state-link":
        state.symlink_to("missing")
    else:
        state.mkdir(mode=0o700)
        if kind == "pending":
            (state / "pending.json").write_text("not readable as a transaction")
        elif kind == "dangling-pending":
            (state / "pending.json").symlink_to("missing")
        else:
            state.chmod(0o777)
    code, output = installed.confirm(wrapper="lhm_update.sh")
    assert code != 0 and (
        "SSH rollback transaction is pending" in output or "untrusted directory" in output
    )
    assert not (installed.dest / "releases").exists()


@pytest.mark.parametrize("kind", ["held-update", "held-ssh", "symlink"])
def test_update_respects_root_controlled_locks(installed: Install, kind: str) -> None:
    launcher = installed.dest / "bin/lhm"
    before = launcher.stat().st_ino
    lock = installed.state_run / "lhm-cli-update.lock"
    if kind == "symlink":
        lock.symlink_to(launcher)
        code, output = installed.confirm(wrapper="lhm_update.sh")
        assert code != 0 and "untrusted lock" in output and lock.is_symlink()
    else:
        if kind == "held-ssh":
            lock = installed.etc / "ssh/sshd_config.d/.99-lhm.conf.lhm.lock"
        lock.touch(mode=0o600)
        with lock.open("rb") as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code, output = installed.confirm(wrapper="lhm_update.sh")
        message = (
            "another CLI update is active" if kind == "held-update" else "SSH operation is active"
        )
        assert code != 0 and message in output
    assert launcher.stat().st_ino == before
    assert not list((installed.dest / "releases").glob("*"))
    assert not list(launcher.parent.glob(".lhm-update.*"))


@pytest.mark.parametrize(
    ("scenario", "message"),
    [
        ("digest", "wheel digest mismatch"),
        ("template", "installed templates do not match"),
        ("cli", "installed CLI probe failed"),
        ("rename-failure", "cannot atomically switch launcher: [Errno 20] Not a directory"),
        ("cross-device-rename", "cannot atomically switch launcher: [Errno 18] test EXDEV"),
        ("pre-switch-sync-failure", "cannot persist update before switch: [Errno 5] test EIO"),
        ("late-pending", "SSH rollback transaction is pending"),
    ],
)
def test_failed_update_does_not_switch_or_leave_staging(
    installed: Install, scenario: str, message: str
) -> None:
    launcher = installed.dest / "bin/lhm"
    before = launcher.stat().st_ino, launcher.read_bytes()
    (installed.cwd / "scenario").write_text(scenario)
    code, output = installed.confirm(wrapper="lhm_update.sh")
    assert code != 0 and message in output
    assert (launcher.stat().st_ino, launcher.read_bytes()) == before
    assert (installed.dest / "venv/pyvenv.cfg").is_file()
    assert not list((installed.dest / "releases").iterdir())
    assert not list(launcher.parent.glob(".lhm-update.*"))


def test_updates_switch_to_final_paths_and_keep_manual_rollback(installed: Install) -> None:
    launcher = installed.dest / "bin/lhm"
    legacy = launcher.read_bytes()
    cli = installed.repo / "lhm/src/lhm/cli.py"
    cli.write_text(cli.read_text().replace("committed CLI", "updated CLI"))
    installed.commit()
    commit = installed.git("rev-parse", "HEAD")
    (installed.cwd / "scenario").write_text("check-update-lock")
    (installed.cwd / "relative input").write_text("test")

    def run_launcher() -> str:
        return subprocess.check_output(
            [launcher, "relative input"],
            cwd=installed.cwd,
            env=installed.env,
            text=True,
            timeout=10,
        )

    with launcher.open("rb") as old:
        code, output = installed.confirm(wrapper="lhm_update.sh")
        assert code == 0, output
        (first,) = (installed.dest / "releases").iterdir()
        assert first.name.startswith(commit + ".")
        assert os.fstat(old.fileno()).st_ino != launcher.stat().st_ino
        assert old.read() == legacy
    backup = first / "previous-lhm"
    assert str(backup) in output and backup.read_bytes() == legacy
    assert str(first / "venv/bin/python3.13").encode() in launcher.read_bytes()
    assert str(first / "venv/bin/python3.13") in (first / "venv/bin/pip").read_text()
    assert run_launcher().startswith("updated CLI:")
    events = (installed.cwd / "durability").read_text().splitlines()
    replace = events.index("replace")
    stage = Path(events[replace - 2])
    assert stage.parent == launcher.parent and stage.name.startswith(".lhm-update.")
    assert events[replace - 5 :] == [
        str(first.parent),
        str(installed.dest),
        str(stage / "lhm"),
        str(stage),
        str(launcher.parent),
        "replace",
        str(launcher.parent),
        str(stage),
    ]
    assert events.index(str(first / "venv/pyvenv.cfg")) < events.index(str(first / "venv"))
    assert events.index(str(backup)) < events.index(str(first)) < replace

    first_launcher = launcher.read_bytes()
    # Another update must accept a previously versioned deployment, even at the same commit.
    shutil.rmtree(installed.etc / "ssh")  # No SSH drop-in directory on hosts without sshd.
    (installed.cwd / "scenario").write_text("update-published")
    code, output = installed.confirm(wrapper="lhm_update.sh")
    assert code != 0, output
    (second,) = set((installed.dest / "releases").iterdir()) - {first}
    assert str(second / "venv/bin/python3.13").encode() in launcher.read_bytes()
    assert (second / "previous-lhm").read_bytes() == first_launcher
    assert not list(launcher.parent.glob(".lhm-update.*"))
    assert run_launcher().startswith("updated CLI:")

    for previous, expected in (
        (second / "previous-lhm", "updated CLI:"),
        (backup, "committed CLI:"),
    ):
        rollback = launcher.with_name(".manual-rollback")
        shutil.copy2(previous, rollback)
        os.replace(rollback, launcher)
        assert run_launcher().startswith(expected)
        assert previous.is_file()


def test_post_switch_sync_failure_reports_and_keeps_release(installed: Install) -> None:
    launcher = installed.dest / "bin/lhm"
    before = launcher.read_bytes()
    (installed.cwd / "scenario").write_text("post-switch-sync-failure")
    code, output = installed.confirm(wrapper="lhm_update.sh")
    assert code != 0 and "launcher switched but persistence could not be confirmed" in output
    (release,) = (installed.dest / "releases").iterdir()
    backup = release / "previous-lhm"
    assert str(backup) in output and backup.read_bytes() == before
    assert str(release / "venv/bin/python3.13").encode() in launcher.read_bytes()
    assert (release / "venv/pyvenv.cfg").is_file()
