"""Exercise Debian source migration through the CLI without running host commands."""

import hashlib
import os
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import Mock

import pytest
from conftest import FakeExec
from test_updates import (
    CONFIGURED_CMD,
    INDEX_DATA,
    TARGET_CMD,
    UPDATE_CMD,
    AptFixture,
    signed_release,
)

from lhm import cli
from lhm.core import apt_source_migration, backup, files
from lhm.core.confirm import BYPASS_ENV, confirm_once
from lhm.core.runner import Runner
from lhm.modules import updates

APPLY = ["apply", "updates"]
BASE_URI = "http://deb.debian.org/debian/"
TENCENT_SECURITY = "http://mirrors.cloud.tencent.com/debian-security/"
DEBIAN_SECURITY = "http://security.debian.org/debian-security/"
TRIXIE_RELEASE = "Origin: Debian\nLabel: Debian-Security\nCodename: trixie-security\n"
TRIXIE_SECURITY_COMPONENTS = ("main", "contrib", "non-free-firmware", "non-free")
UNRELATED = (b"# Keep this comment and its trailing spaces.  \n", b"\n", b"# Local notes.\n")
ORIGINAL = (
    f"deb {BASE_URI} trixie main\n".encode()
    + UNRELATED[0]
    + f"deb {TENCENT_SECURITY} trixie-security main\n".encode()
    + b"".join(UNRELATED[1:])
)
TENCENT_TRIXIE_ORIGINAL = (
    b"deb http://mirrors.tencentyun.com/debian trixie main contrib non-free non-free-firmware\n"
    b"deb http://mirrors.tencentyun.com/debian trixie-updates "
    b"main contrib non-free non-free-firmware\n"
    b"deb http://mirrors.tencentyun.com/debian-security/ trixie-security "
    b"main contrib non-free-firmware\n"
)


@dataclass(frozen=True)
class Source:
    uri: str
    suite: str
    signed_by: str
    components: tuple[str, ...]
    entry: str


class MigrationHost:
    def __init__(self, apt: AptFixture) -> None:
        self.apt = apt
        self.source = apt.root / "sources.list"
        self.fallback = apt.runner().exec_fn
        self.refreshes: list[tuple[dict[Path, bytes], list[Source]]] = []

    def source_files(self) -> dict[Path, bytes]:
        return {
            path.relative_to(self.apt.root): path.read_bytes()
            for path in [*self.apt.root.glob("sources.list*"), *self.apt.parts.iterdir()]
            if path.is_file()
        }

    def active_sources(self) -> list[Source]:
        sources = []
        for path in (self.source, *sorted(self.apt.parts.glob("*.list"))):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                fields = shlex.split(line, comments=True)
                if fields[:1] != ["deb"]:
                    continue
                signed_by = ""
                if fields[1].startswith("["):
                    end = next(i for i, field in enumerate(fields) if field.endswith("]"))
                    options = " ".join(fields[1 : end + 1])[1:-1].split()
                    signed_by = next(
                        (opt.split("=", 1)[1] for opt in options if opt.startswith("signed-by=")),
                        "",
                    )
                    fields = fields[:1] + fields[end + 1 :]
                _, uri, suite, *components = fields
                sources.append(
                    Source(
                        uri.rstrip("/") + "/",
                        suite,
                        signed_by,
                        tuple(components),
                        f"{path}:{number}",
                    )
                )
        for path in sorted(self.apt.parts.glob("*.sources")):
            text = path.read_text(encoding="utf-8")
            for number, stanza in enumerate(text.strip().split("\n\n"), 1):
                fields = dict(
                    line.split(": ", 1)
                    for line in stanza.splitlines()
                    if line and not line.startswith("#")
                )
                if fields.get("Types") == "deb" and fields.get("Enabled", "yes") != "no":
                    sources.append(
                        Source(
                            fields["URIs"].rstrip("/") + "/",
                            fields["Suites"],
                            fields.get("Signed-By", ""),
                            tuple(fields["Components"].split()),
                            f"{path}:{number}",
                        )
                    )
        return sources

    def security_index(self, source: Source, component: str) -> str:
        key = f"{component}/binary-amd64/Packages"
        filename = self.apt.root / f"repo_dists_security_{key.replace('/', '_')}"
        filename.write_bytes(INDEX_DATA)
        (self.apt.root / "repo_dists_security_InRelease").touch()
        target = self.apt.target(source.uri, source.suite, entry=source.entry, component=component)
        return f"{target}{TRIXIE_RELEASE}Trusted: yes\nFilename: {filename}\nMetaKey: {key}\n"

    def execute(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        joined = " ".join(cmd)
        if cmd[:2] == ["apt-config", "shell"]:
            paths = {
                "Dir::Etc::sourcelist": self.source,
                "Dir::Etc::sourceparts": self.apt.parts,
                "Dir::Etc::preferences": self.apt.root / "preferences",
                "Dir::Etc::preferencesparts": self.apt.root / "preferences.d",
            }
            out = "".join(
                f"{name}={shlex.quote(str(paths[key.partition('/')[0]]))}\n"
                for name, key in zip(cmd[2::2], cmd[3::2], strict=True)
            )
        elif joined == CONFIGURED_CMD:
            out = "\n".join(
                self.apt.target(source.uri, source.suite, entry=source.entry, component=component)
                for source in self.active_sources()
                for component in source.components
            )
        elif joined == TARGET_CMD:
            out = "\n".join(
                self.security_index(source, component)
                for source in self.active_sources()
                if source.suite == "trixie-security"
                for component in source.components
            )
        elif cmd[0] in {"gpgv", "/usr/bin/gpgv"} and "lhm-apt-" not in cmd[-1]:
            digest = hashlib.sha256(INDEX_DATA).hexdigest()
            out = signed_release(TRIXIE_RELEASE, components=" ".join(TRIXIE_SECURITY_COMPONENTS))
            out += "".join(
                f" {digest} {len(INDEX_DATA)} {component}/binary-amd64/Packages\n"
                for component in TRIXIE_SECURITY_COMPONENTS
                if component != "main"
            )
        elif joined.startswith(UPDATE_CMD + " "):
            self.refreshes.append((self.source_files(), self.active_sources()))
            out = ""
        else:
            return self.fallback(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 0, out, "")


@pytest.fixture
def migration_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_exec: FakeExec
) -> MigrationHost:
    apt_dir = tmp_path / "etc/apt"
    apt_dir.mkdir(mode=0o755, parents=True)
    apt = AptFixture(apt_dir, fake_exec, monkeypatch)
    apt.parts.chmod(0o755)
    apt.keyring.chmod(0o644)
    apt.base.unlink()
    apt.source.unlink()
    apt.os_release.write_text("ID=debian\nVERSION_CODENAME=trixie\n", encoding="ascii")
    host = MigrationHost(apt)
    host.source.write_bytes(ORIGINAL)
    host.source.chmod(0o644)

    def unexpected_process(*args: object, **kwargs: object) -> None:
        pytest.fail(f"attempted to start a real process: {args}")

    def sandbox_path(path: str | Path) -> Path:
        target = Path(path)
        assert target.is_relative_to(tmp_path) and ".." not in target.parts, target
        return target

    def runner(*, dry_run: bool = False, verbose: bool = False) -> Runner:
        return Runner(dry_run=dry_run, verbose=verbose, exec_fn=host.execute)

    monkeypatch.setattr(subprocess, "Popen", unexpected_process)
    monkeypatch.setattr(files, "_checked_path", sandbox_path)
    monkeypatch.setattr(backup, "_safe_path", sandbox_path)
    monkeypatch.setattr(apt_source_migration, "APT_DIR", apt_dir)
    monkeypatch.setattr(apt_source_migration, "_TRUST_ROOT", apt_dir)
    monkeypatch.setattr(apt_source_migration, "_ROOT_UID", os.geteuid())
    monkeypatch.setattr(cli, "Runner", runner)
    monkeypatch.setattr(cli, "is_root", lambda: True)
    monkeypatch.setattr(updates, "confirm_once", confirm_once)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "y")
    monkeypatch.delenv(BYPASS_ENV, raising=False)
    return host


def test_apply_updates_migrates_before_refresh_and_does_not_back_up_again(
    migration_host: MigrationHost, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(APPLY) == cli.EXIT_OK, capsys.readouterr().out
    [(at_refresh, active)] = migration_host.refreshes
    assert at_refresh[Path("sources.list.bak")] == ORIGINAL
    lines = at_refresh[Path("sources.list")].splitlines(keepends=True)
    assert all(line in lines for line in UNRELATED)
    keyring = str(migration_host.apt.keyring)
    assert [(item.uri, item.suite, item.signed_by) for item in active] == [
        (BASE_URI, "trixie", keyring),
        (DEBIAN_SECURITY, "trixie-security", keyring),
    ]
    assert migration_host.source_files() == at_refresh
    assert cli.main(APPLY) == cli.EXIT_OK, capsys.readouterr().out
    assert len(migration_host.refreshes) == 2
    assert migration_host.refreshes[1] == (at_refresh, active)
    assert migration_host.source_files() == at_refresh


@pytest.mark.parametrize(
    "scenario", ["tencent-migration", "canonical-repair", "canonical-unscoped-base"]
)
def test_apply_updates_adds_missing_non_free_to_trixie_security_once(
    migration_host: MigrationHost, capsys: pytest.CaptureFixture[str], scenario: str
) -> None:
    keyring = str(migration_host.apt.keyring)
    if scenario == "tencent-migration":
        original = TENCENT_TRIXIE_ORIGINAL
        base_components = ("main", "contrib", "non-free", "non-free-firmware")
        expected = [
            (BASE_URI, "trixie", keyring, base_components),
            ("http://mirrors.tencentyun.com/debian/", "trixie-updates", "", base_components),
            (DEBIAN_SECURITY, "trixie-security", keyring, TRIXIE_SECURITY_COMPONENTS),
        ]
    else:
        original = ORIGINAL.replace(b"trixie main\n", b"trixie main non-free\n")
        if scenario == "canonical-repair":
            original = original.replace(TENCENT_SECURITY.encode(), DEBIAN_SECURITY.encode())
            original = original.replace(b"deb ", f"deb [signed-by={keyring}] ".encode())
        expected = [
            (BASE_URI, "trixie", keyring, ("main", "non-free")),
            (DEBIAN_SECURITY, "trixie-security", keyring, ("main", "non-free")),
        ]
    migration_host.source.write_bytes(original)

    status = cli.main(APPLY)
    output = capsys.readouterr().out
    [(at_refresh, active)] = migration_host.refreshes
    assert [
        (item.uri, item.suite, item.signed_by, item.components) for item in active
    ] == expected, output
    if scenario == "tencent-migration":
        assert (
            at_refresh[Path("sources.list")].splitlines(keepends=True)[1]
            == original.splitlines(keepends=True)[1]
        )
    assert at_refresh[Path("sources.list.bak")] == original
    assert status == cli.EXIT_OK, output
    assert output.count("Components: +non-free") == 1
    assert migration_host.source_files() == at_refresh

    assert cli.main(APPLY) == cli.EXIT_OK, capsys.readouterr().out
    assert "Plan (Debian APT source migration):" not in capsys.readouterr().out
    assert migration_host.refreshes[1:] == [(at_refresh, active)]
    assert migration_host.source_files() == at_refresh


def test_apply_updates_declining_confirmation_does_not_write_sources(
    migration_host: MigrationHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("builtins.input", lambda _: "n")
    root = migration_host.apt.root
    before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
    assert cli.main(APPLY) == cli.EXIT_ABORT
    assert {path: path.read_bytes() for path in root.rglob("*") if path.is_file()} == before
    assert not migration_host.refreshes


def test_apply_updates_declining_migration_after_approving_initial_plan_does_not_write_sources(
    migration_host: MigrationHost,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    answer = Mock(side_effect=["y", "n"])
    monkeypatch.setattr("builtins.input", answer)
    before = migration_host.source_files()

    assert cli.main(APPLY) == cli.EXIT_ABORT
    assert answer.call_count == 2
    output = capsys.readouterr().out
    assert "Plan (updates):" in output
    assert "Plan (Debian APT source migration):" in output
    assert migration_host.source_files() == before
    assert not migration_host.refreshes


def test_apply_updates_rejects_unrecognized_security_mirror_without_writing_sources(
    migration_host: MigrationHost, capsys: pytest.CaptureFixture[str]
) -> None:
    migration_host.source.write_bytes(
        ORIGINAL.replace(b"mirrors.cloud.tencent.com", b"mirrors.example.com")
    )
    before = migration_host.source_files()
    assert cli.main(APPLY) == cli.EXIT_FAIL
    assert f"{migration_host.source}:3" in capsys.readouterr().out
    assert migration_host.source_files() == before
    assert not migration_host.refreshes
