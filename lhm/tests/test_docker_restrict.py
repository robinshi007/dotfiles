"""Console-only Docker CLI tests; never observe or change the real host."""

import fcntl
import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from lhm import cli
from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner
from lhm.core.runner_process import StreamResult
from lhm.modules import docker_policy, docker_transaction
from lhm.modules import docker_restrict as restrict

FLAG = "--confirm-temporary"
CMD = ["docker-restrict", "policy.json", FLAG]
RULE = {
    "ingress_iface": "eth0",
    "published_ip": "192.0.2.10",
    "published_port": 8443,
    "proto": "tcp",
    "source_cidrs": ["198.51.100.0/24"],
}


@pytest.mark.parametrize(
    "args",
    [
        CMD[:-1],
        CMD[:-1] + ["--confirm-temp"],
        CMD + [FLAG],
        CMD + ["--dry-run"],
        ["--dry-run", *CMD],
        ["--json", *CMD],
        CMD + ["--json"],
        CMD + ["--docker-exposure", "offline"],
        ["apply", "firewall", FLAG],
        ["apply", "all", FLAG],
        ["query", "firewall", FLAG],
    ],
)
def test_invalid_before_host(args: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "Runner", lambda **kw: pytest.fail("host dispatch"))
    monkeypatch.setattr(docker_policy, "load_policy", lambda p: pytest.fail("read"))
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == cli.EXIT_USAGE


def test_nested_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "Runner", lambda **kw: pytest.fail("host dispatch"))
    with mutation_mode(dry_run=True), pytest.raises(SystemExit) as exc:
        cli.main(CMD)
    assert exc.value.code == cli.EXIT_USAGE


@pytest.fixture
def gates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(restrict, "_trusted_runtime", lambda: True)
    monkeypatch.setattr(restrict, "_local_console", lambda: True)
    monkeypatch.setattr(restrict, "_host", lambda runner: True)
    monkeypatch.setattr(docker_policy, "load_policy", lambda path: pytest.fail("policy read"))


@pytest.mark.parametrize(
    "gate", ["getuid", "geteuid", "_local_console", "_host", "_trusted_runtime"]
)
def test_refusal(gates: None, gate: str, monkeypatch: pytest.MonkeyPatch) -> None:
    if gate.startswith("get"):
        monkeypatch.setattr(os, gate, lambda: 1000)
    else:
        monkeypatch.setattr(restrict, gate, lambda *args: False)
    assert cli.main(CMD) == cli.EXIT_FAIL


@pytest.mark.parametrize("release", ["", "a" * 40 + ".aBcD1234", "0" * 64 + ".12345678"])
def test_installed_runtime(release: str, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = Path("/opt/lhm")
    launcher = dest / "bin/lhm"
    venv = (dest / "releases" / release if release else dest) / "venv"
    python = venv / "bin/python3.13"
    site = venv / "lib/python3.13/site-packages"
    package = site / "lhm"
    module = package / "modules/docker_restrict.py"
    main = "from lhm.cli import main; raise SystemExit(main())"
    system = "/usr/bin/python3.13"
    cfg = venv / "pyvenv.cfg"
    files = {
        launcher: (
            "#!/bin/sh\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport PATH\n"
            f'exec "{python}" -I -B -c \'{main}\' "$@"\n'
        ).encode(),
        Path(system): b"python",
        cfg: (
            "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.13.5\n"
            f"executable = {system}\ncommand = {system} -m venv --without-pip {venv}\n"
        ).encode(),
        package / "__init__.py": b"",
        package / "cli.py": b"",
        module: b"",
    }
    links = {python: system, venv / "bin/python": "python3.13", venv / "bin/python3": "python3.13"}
    if release:
        links[venv / "lib64"] = "lib"
    directories = {p for file in files for p in file.parents}
    directories.update([Path("/usr/lib"), python.parent])
    directories.update([Path("/usr/lib/python3.13"), Path("/usr/lib/python3.13/lib-dynload")])
    metadata: dict[Path, dict[str, int]] = {}

    def inspect(path: Path) -> SimpleNamespace:
        if path in files:
            mode = stat.S_IFREG | 0o755
        elif path in links:
            mode = stat.S_IFLNK | 0o777
        elif path in directories:
            mode = stat.S_IFDIR | 0o755
        else:
            raise FileNotFoundError
        attrs = dict(st_uid=0, st_mode=mode, st_nlink=1, st_size=len(files.get(path, b"")))
        return SimpleNamespace(**(attrs | metadata.get(path, {})))

    def children(path: Path) -> list[Path]:
        return [p for p in directories | files.keys() | links.keys() if p.parent == path]

    loaded = SimpleNamespace(__file__=str(package / "__init__.py"), __path__=[str(package)])
    runtime = SimpleNamespace(
        flags=SimpleNamespace(isolated=True, no_site=False, dont_write_bytecode=True),
        executable=str(python),
        _base_executable=system,
        prefix=str(venv),
        exec_prefix=str(venv),
        base_prefix="/usr",
        base_exec_prefix="/usr",
        argv=["-c", *CMD],
        orig_argv=[str(python), "-I", "-B", "-c", main, *CMD],
        modules={"lhm": loaded, restrict.__name__: SimpleNamespace(__file__=str(module))},
        path=[
            "/usr/lib/python313.zip",
            "/usr/lib/python3.13",
            "/usr/lib/python3.13/lib-dynload",
            str(site),
        ],
    )
    monkeypatch.setattr(restrict, "sys", runtime)
    monkeypatch.setattr(restrict, "__file__", str(module))
    monkeypatch.setattr(Path, "lstat", inspect)
    monkeypatch.setattr(Path, "iterdir", children)
    monkeypatch.setattr(Path, "read_bytes", lambda p: files[p])
    monkeypatch.setattr(os, "readlink", lambda p: links[p])
    assert restrict._trusted_runtime()
    with monkeypatch.context() as patch:
        patch.delattr(runtime, "_base_executable")
        assert not restrict._trusted_runtime()
    for path, attrs in (
        (module, {"st_uid": 1000}),
        (launcher, {"st_nlink": 2}),
        (site, {"st_mode": stat.S_IFDIR | 0o777}),
        (python, {"st_uid": 1000}),
        (Path(system), {"st_mode": stat.S_IFREG | 0o775}),
    ):
        metadata[path] = attrs
        assert not restrict._trusted_runtime()
        metadata.clear()
    with monkeypatch.context() as patch:
        patch.setattr(restrict, "__file__", "/opt/lhm/src/lhm/modules/docker_restrict.py")
        assert not restrict._trusted_runtime()
    for key, value in (
        ("orig_argv", [str(python), "-I", "-B", "-c", main + ";", *CMD]),
        ("path", [*runtime.path, "/home/user"]),
        ("exec_prefix", "/tmp"),
        ("executable", system),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(runtime, key, value)
            assert not restrict._trusted_runtime()
    loaded.__path__.append("/tmp/lhm")
    assert not restrict._trusted_runtime()
    loaded.__path__.pop()
    for path, target in ((venv / "bin/python", system), (site / "extra", "/tmp")):
        with monkeypatch.context() as patch:
            patch.setitem(links, path, target)
            assert not restrict._trusted_runtime()
    for path, data in (
        (launcher, files[launcher].replace(b"-I", b"-S")),
        (cfg, files[cfg].replace(b"false", b"true")),
        (site / "inject.pth", b"import extra"),
    ):
        with monkeypatch.context() as patch:
            patch.setitem(files, path, data)
            assert not restrict._trusted_runtime()
    # After publication the retained interpreter must not pass the new active launcher.
    new = dest / "releases" / ("f" * 40 + ".12345678") / "venv/bin/python3.13"
    files[launcher] = files[launcher].replace(bytes(python), bytes(new))
    assert not restrict._trusted_runtime()


def test_ssh_and_redirected_output(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in tuple(os.environ):
        if key.startswith(("SSH_", "DOCKER_")):
            monkeypatch.delenv(key)
    monkeypatch.setattr(restrict.recovery_console, "is_local_recovery_console", lambda: True)
    for fd, stream in enumerate((sys.stdin, sys.stdout, sys.stderr)):
        monkeypatch.setattr(stream, "isatty", lambda: True)
        monkeypatch.setattr(stream, "fileno", lambda fd=fd: fd)
    monkeypatch.setattr(os, "ttyname", lambda fd: "/dev/tty1")
    assert restrict._local_console()
    monkeypatch.setenv("SSH_CONNECTION", "remote")
    assert not restrict._local_console()
    monkeypatch.delenv("SSH_CONNECTION")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert not restrict._local_console()


def test_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("container", raising=False)
    runner = Mock(spec=Runner)
    monkeypatch.setattr(Path, "samefile", lambda path, other: other != "/proc/1/root")
    assert not restrict._host(runner)
    monkeypatch.setattr(Path, "samefile", lambda path, other: path.name != "net")
    assert not restrict._host(runner)
    runner.stream.assert_not_called()
    monkeypatch.setattr(Path, "samefile", lambda path, other: True)
    for result in (StreamResult(0, b"docker\n"), StreamResult(1), StreamResult(2, b"none\n")):
        runner.stream.return_value = result
        assert not restrict._host(runner)
    runner.stream.return_value = StreamResult(1, b"none\n")
    assert restrict._host(runner)


@pytest.mark.parametrize(
    "rules",
    [
        [],
        [RULE, {**RULE, "published_port": 80}],
        [{**RULE, "proto": "udp"}],
        [{**RULE, "source_cidrs": ["192.0.2.0/24", "198.51.100.0/24"]}],
        [{**RULE, "published_ip": "2001:db8::1", "source_cidrs": ["2001:db8::/64"]}],
    ],
)
def test_scope(rules: list[dict[str, object]], monkeypatch: pytest.MonkeyPatch) -> None:
    parsed = docker_policy.parse_policy(json.dumps({"version": 1, "rules": rules}).encode())
    monkeypatch.setattr(docker_policy, "load_policy", lambda path: parsed)
    with pytest.raises(docker_policy.PolicyError):
        restrict._rule(Path("policy.json"))


@pytest.mark.parametrize(
    "stage", ["observe", "flush", "decline", "drift", "busy", "prewrite", "transaction", "success"]
)
def test_console_flow(
    tmp_path: Path,
    gates: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stage: str,
) -> None:
    policy = docker_policy.parse_policy(json.dumps({"version": 1, "rules": [RULE]}).encode())
    monkeypatch.setattr(docker_policy, "load_policy", lambda path: policy)
    monkeypatch.setenv("LHM_CONFIRM_BYPASS", "1")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdin, "fileno", lambda: 0)
    monkeypatch.setattr(sys.stdout, "fileno", lambda: 1)
    lock = tmp_path / "lhm-cli-update.lock"
    monkeypatch.setattr(restrict, "_UPDATE_LOCK", lock)
    events: list[str] = []
    snapshot = object()
    queued = ["y"]

    def drain(fd: int) -> None:
        assert fd == 1
        text = capsys.readouterr().out
        for part in (
            "eth0",
            "192.0.2.10:8443",
            "198.51.100.0/24",
            "60 seconds",
            "production-wide",
            "direct routing",
            "manual recovery",
        ):
            assert part in text
        queued.append("y")
        events.append("drain")

    def flush(fd: int, queue: int) -> None:
        assert fd == 0 and queue == restrict.termios.TCIFLUSH
        assert not capsys.readouterr().out
        events.append("flush")
        if stage == "flush":
            raise OSError("secret")
        queued.clear()

    def observe(runner: Runner, rule: docker_policy.Rule) -> object:
        assert rule == policy[0]
        events.append("observe")
        if stage == "observe":
            raise RuntimeError("secret")
        return snapshot

    def answer(prompt: str) -> str:
        events.append("prompt")
        assert not capsys.readouterr().out
        # Exercise real flock on the test user's private directory after the fake root gate.
        monkeypatch.setattr(os, "geteuid", lambda: tmp_path.stat().st_uid)
        if stage == "drift":
            monkeypatch.setattr(restrict, "_trusted_runtime", lambda: False)
        return queued.pop() if queued else ("no" if stage == "decline" else "y")

    def transaction(runner: Runner, rule: docker_policy.Rule, seen: object) -> None:
        assert seen is snapshot and rule == policy[0]
        with lock.open("rb") as updater, pytest.raises(BlockingIOError):
            fcntl.flock(updater, fcntl.LOCK_EX | fcntl.LOCK_NB)
        events.append("transaction")
        if stage == "prewrite":
            raise docker_transaction.DockerNotApplied("secret")
        if stage == "transaction":
            raise docker_transaction.DockerTransactionError("not applied: secret")

    monkeypatch.setattr("builtins.input", answer)
    monkeypatch.setattr(restrict.termios, "tcdrain", drain)
    monkeypatch.setattr(restrict.termios, "tcflush", flush)
    monkeypatch.setitem(sys.modules, "lhm.modules.docker_live", SimpleNamespace(observe=observe))
    monkeypatch.setattr(docker_transaction, "run_temporary", transaction)
    expected = {"decline": 3, "success": 0}
    if stage == "busy":
        lock.touch(mode=0o600)
        with lock.open("rb") as updater:
            fcntl.flock(updater, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert cli.main(CMD) == 1
    else:
        assert cli.main(CMD) == expected.get(stage, 1)
    count = {"observe": 1, "flush": 3, "decline": 4, "drift": 4, "busy": 4}.get(stage, 5)
    assert events == ["observe", "drain", "flush", "prompt", "transaction"][:count]
    if lock.exists():
        with lock.open("rb") as updater:
            fcntl.flock(updater, fcntl.LOCK_EX | fcntl.LOCK_NB)
    out, err = capsys.readouterr()
    assert "secret" not in out + err
    assert ("rollback verified" in out) == (stage == "success")
    assert ("no firewall changes" in err) == (stage not in {"decline", "success", "transaction"})
    assert ("recover manually" in err) == (stage == "transaction")
