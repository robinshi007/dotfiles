import errno
import os
import pty
import select
import shlex
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/install-cli.sh"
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

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.script, *args],
            cwd=self.cwd,
            env=self.env,
            input="y\n",
            capture_output=True,
            text=True,
            timeout=10,
        )

    def confirm(self, answer: bytes = b"y\n") -> tuple[int, str]:
        master, slave = pty.openpty()
        try:
            with subprocess.Popen(
                [self.script], cwd=self.cwd, env=self.env, stdin=slave, stdout=slave, stderr=slave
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
    repo, cwd, opt, tools, tmp = (
        tmp_path / name for name in ("checkout", "other cwd", "fake opt", "tools", "tmp")
    )
    for directory in (repo, cwd, opt, tools, tmp):
        directory.mkdir(mode=0o700)
    project = repo / "lhm"
    for name in ("scripts", "src/lhm/core", "templates"):
        (project / name).mkdir(parents=True)
    script = project / "scripts/install-cli.sh"
    # Commit a test copy with only the sudo executable changed. The shim never elevates.
    _executable(
        script,
        SCRIPT.read_text().replace("/usr/bin/sudo --", f"{shlex.quote(str(tools / 'sudo'))} --"),
    )
    (project / "pyproject.toml").write_text('[project]\nrequires-python = "==3.13.*"\n')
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
assert sys.argv[1:-2] == [
    "--no-config", "build", "--wheel", "--no-sources", "--no-managed-python",
    "--no-python-downloads", "--python", {str(PYTHON)!r}, "--out-dir",
]
out, source = map(Path, sys.argv[-2:])
assert out.parent == source.parent and source.parent != cwd
assert not (source / "src/lhm/untracked.py").exists()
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
assert args[7].count("opt=/opt") == 1
args[7] = args[7].replace("opt=/opt", "opt=" + quote({str(opt)!r}))
args[7] = args[7].replace("trusted_dir /\\n", "trusted_dir " + quote({str(tmp_path)!r}) + "\\n")
args[7] = args[7].replace(
    "trusted_dir() {{\\n    local found\\n",
    'trusted_dir() {{\\n    local found uid=0\\n'
    '    case "$1" in /usr|/usr/bin) ;; *) uid=' + str(os.geteuid()) + ' ;; esac\\n',
)
args[7] = args[7].replace('-type d -uid 0', '-type d -uid "$uid"')
args[7] = args[7].replace('! -uid 0', '! -uid ' + str(os.geteuid()))
corrupt_link = {{
    "system-link": 'ln -sfn -- /usr/bin/python3 "$python"',
    "alias-link": 'ln -sfn -- /usr/bin/python3.13 "$venv/bin/python3"',
    "lib64-link": 'ln -sfn -- bin "$venv/lib64"',
}}.get(scenario)
if corrupt_link:
    anchor = "\\nverify_tree\\n"
    assert args[7].count(anchor) == 2
    args[7] = args[7].replace(anchor, "\\n" + corrupt_link + anchor, 1)
if scenario == "extra-link":
    anchor = "\\nverify_tree\\ntimeout"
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
    result = Install(repo, script, cwd, opt, tmp, env)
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
