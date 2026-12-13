"""Unit coverage for planning and replacing a trusted Debian sources.list."""

import errno
import os
import shlex
import shutil
import stat
import struct
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from lhm.core import apt_security, backup, files
from lhm.core import apt_source_migration as migration
from lhm.core.apt_security import AptSecurity
from lhm.core.distro import DistroError
from lhm.core.report import Status
from lhm.core.runner import Runner
from lhm.modules import updates

BASE = "http://deb.debian.org/debian/"
SECURITY = "http://security.debian.org/debian-security/"
MIRROR = "http://mirrors.cloud.tencent.com"
ORIGINAL = (
    f"deb {MIRROR}/debian bookworm main\ndeb {MIRROR}/debian-security bookworm-security main\n"
)


@pytest.fixture
def primary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[AptSecurity, Path]:
    path = tmp_path / "sources.list"
    path.write_text(ORIGINAL)
    path.chmod(0o644)
    parts = tmp_path / "sources.list.d"
    parts.mkdir(mode=0o755)
    os_release = tmp_path / "os-release"
    os_release.write_text("ID=debian\nVERSION_CODENAME=bookworm\n")
    monkeypatch.setattr(apt_security, "OS_RELEASE", os_release)
    monkeypatch.setattr(migration, "APT_DIR", tmp_path)
    monkeypatch.setattr(migration, "_TRUST_ROOT", tmp_path)
    monkeypatch.setattr(migration, "_ROOT_UID", os.geteuid())

    def execute(cmd: list[str], _timeout: float | None) -> subprocess.CompletedProcess[str]:
        match cmd[:2]:
            case ["apt-get", "--version"]:
                out = "apt 2.6.1\n"
            case ["dpkg", "--print-architecture"]:
                out = "amd64\n"
            case ["apt-config", "shell"]:
                out = f"MAIN={shlex.quote(str(path))}\nPARTS={shlex.quote(str(parts) + '/')}\n"
            case ["apt-config", "dump"]:
                out = 'APT::Architectures:: "amd64";\n'
            case _:
                assert "indextargets" in cmd and "--no-release-info" in cmd
                out = ""
                for number, line in enumerate(path.read_text().splitlines(), 1):
                    fields = shlex.split(line, comments=True)
                    if fields[:1] != ["deb"]:
                        continue
                    architectures = ["amd64"]
                    if fields[1].startswith("["):
                        end = next(i for i, field in enumerate(fields) if field.endswith("]"))
                        for option in fields[1 : end + 1]:
                            key, _, value = option.strip("[]").partition("=")
                            if key == "arch":
                                architectures = value.split(",")
                        fields[1 : end + 1] = []
                    for component in fields[3:]:
                        for architecture in architectures:
                            out += (
                                f"Sourcesentry: {path}:{number}\nRelease: {fields[2]}\n"
                                f"Repo-URI: {fields[1].rstrip('/')}/\n"
                                f"Architecture: {architecture}\nComponent: {component}\n\n"
                            )
        return subprocess.CompletedProcess(cmd, 0, out, "")

    return AptSecurity(Runner(exec_fn=execute)), path


def test_preserves_unrelated_bytes_and_reuses_private_numbered_backups(
    primary: tuple[AptSecurity, Path],
) -> None:
    apt, path = primary
    credential = "build-user:secret"
    note = f" # TOKEN=plain-secret https://{credential}@vendor.invalid/help"
    foreign = f"deb https://{credential}@vendor.invalid/ vendor main"
    original = (
        f"\tdeb  [arch=amd64  check-valid-until=yes] "
        f"{MIRROR}/debian bookworm main contrib{note}\r\n"
        f"# deb {MIRROR}/debian-security bookworm-security main  \r\n"
        f"deb-src {MIRROR}/debian bookworm main contrib\r\n"
        f"deb {MIRROR}/debian-security bookworm-security main\r\n"
        f"deb {MIRROR}/debian bookworm-updates main\r\n{foreign}"
    )
    path.write_bytes(original.encode())
    previous = path.with_suffix(".list.bak")
    previous.write_text("older snapshot")
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    consent = "\n".join(plan.consent())
    assert str(path) in consent and str(previous) in consent
    backup, uris = migration.apply_primary_migration(apt, plan)
    signed = f"signed-by={apt.release.keyring}"
    expected = (
        f"\tdeb  [arch=amd64  check-valid-until=yes {signed}] "
        f"{BASE} bookworm main contrib{note}\r\n"
        f"# deb {MIRROR}/debian-security bookworm-security main  \r\n"
        f"deb-src [{signed}] {BASE} bookworm main contrib\r\n"
        f"deb [{signed}] {SECURITY} bookworm-security main\r\n"
        f"deb {MIRROR}/debian bookworm-updates main\r\n{foreign}"
    )
    assert path.read_bytes() == expected.encode()
    assert uris == {SECURITY}
    assert backup == path.with_suffix(".list.bak.1")
    assert backup.read_bytes() == original.encode()
    assert previous.read_text() == "older snapshot"
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert migration.plan_primary_migration(apt) is None


def test_consent_shows_structured_deltas_without_echoing_source_text(
    primary: tuple[AptSecurity, Path],
) -> None:
    apt, path = primary
    path.write_text(
        f"deb [arch=amd64] {MIRROR}/debian bookworm main "
        "# TOKEN=plain-secret https://build-user:secret@vendor.invalid/help\n"
    )
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    consent = plan.consent()
    assert consent[-3:] == [
        f"  {path}:1",
        f"    URI: {MIRROR}/debian -> {BASE}",
        f"    add signed-by={apt.release.keyring}",
    ]
    assert len(consent) == 6


@pytest.mark.parametrize(
    "edit",
    [
        lambda text: text.replace("deb http", "deb [trusted=yes] http", 1),
        lambda text: text.replace("deb http", "deb [other-option=yes] http", 1),
        lambda text: text.replace("deb http", "deb [signed-by=/foreign.gpg] http", 1),
        lambda text: text.replace(f"{MIRROR}/debian-security", "https://other.invalid/debian"),
        lambda text: text + f"deb {BASE} bookworm contrib\n",
    ],
)
def test_refuses_conflicting_primary_entries(
    primary: tuple[AptSecurity, Path], edit: Callable[[str], str]
) -> None:
    apt, path = primary
    original = edit(ORIGINAL)
    path.write_text(original)
    with pytest.raises(DistroError, match=rf"{path}:[123]"):
        migration.plan_primary_migration(apt)
    assert path.read_text() == original
    assert not list(path.parent.glob("*.bak*"))


def test_trusted_read_checks_ancestors_and_special_bits(primary: tuple[AptSecurity, Path]) -> None:
    _, path = primary
    snippet = path.parent / "sources.list.d/vendor.list"
    snippet.write_bytes(b"# vendor\xff")
    snippet.parent.chmod(0o777)
    with pytest.raises(DistroError, match="unsafe APT source directory"):
        migration._read(snippet)
    snippet.parent.chmod(0o755)
    snippet.chmod(0o1644)
    with pytest.raises(DistroError, match="unsafe APT source file"):
        migration._read(snippet)
    assert migration._read(snippet, trusted=False).text == "# vendor\udcff"


def test_sibling_stanza_and_symlink_are_refused(primary: tuple[AptSecurity, Path]) -> None:
    apt, path = primary
    sibling = path.parent / "sources.list.d/debian.sources"
    sibling.write_text(
        f"Types: deb\nURIs: {BASE}\nSuites: bookworm bookworm-updates\nComponents: main\n"
    )
    sibling.chmod(0o644)
    with pytest.raises(DistroError, match=rf"{sibling}:1"):
        migration.plan_primary_migration(apt)
    sibling.unlink()
    sibling.symlink_to(path)
    with pytest.raises(DistroError, match=str(sibling)):
        migration.plan_primary_migration(apt)
    assert not list(path.parent.glob("*.bak*"))


def test_refuses_stale_snapshot_before_backup(primary: tuple[AptSecurity, Path]) -> None:
    apt, path = primary
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    changed = ORIGINAL + "# intervening edit\n"
    path.write_text(changed)
    with pytest.raises(DistroError, match="changed since migration consent"):
        migration.apply_primary_migration(apt, plan)
    assert not list(path.parent.glob("*.bak*"))
    assert path.read_text() == changed


def test_refuses_effective_targets_outside_primary(
    primary: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    apt, path = primary
    original = apt._targets
    location = f"{path.parent}/elsewhere.list:1"

    def targets(*, configured: bool) -> list[dict[str, str]]:
        records = original(configured=configured)
        records.append({**records[0], "sourcesentry": location})
        return records

    monkeypatch.setattr(apt, "_targets", targets)
    with pytest.raises(DistroError, match=rf"effective APT source/layout conflict: {location}"):
        migration.plan_primary_migration(apt)
    assert not list(path.parent.glob("*.bak*"))
    assert path.read_text() == ORIGINAL


@pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("apt-get", "apt-config", "dpkg")),
    reason="requires local APT and dpkg executables",
)
@pytest.mark.parametrize("scoped", [False, True])
def test_refuses_apt_get_binary_sourceparts_override_hidden_by_indextargets(
    primary: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch, scoped: bool
) -> None:
    fixture, path = primary
    original = (
        ORIGINAL.replace("deb ", f"deb [signed-by={fixture.release.keyring}] ")
        if scoped
        else ORIGINAL
    )
    path.write_text(original)
    root = path.parent
    generic_parts = root / "sources.list.d"
    alternate_parts = root / "apt-get-parts"
    alternate_parts.mkdir()
    duplicate = alternate_parts / "base.list"
    duplicate.write_text(original.splitlines()[0] + "\n")
    config_parts = root / "conf.d"
    config_parts.mkdir()
    config = root / "apt.conf"
    config.write_text(
        f'Dir::Etc "{root}";\n'
        f'Dir::Etc::parts "{config_parts}";\n'
        f'Dir::Etc::main "{root / "absent.conf"}";\n'
        f'Dir::Etc::sourcelist "{path}";\n'
        f'Dir::Etc::sourceparts "{generic_parts}";\n'
        f'Binary::apt-get::Dir::Etc::sourceparts "{alternate_parts}";\n'
        'APT::Config::Dump::Format "%v%n";\n'
        'APT::Config::Dump::EmptyValue "false";\n'
    )
    monkeypatch.setenv("APT_CONFIG", str(config))
    apt = AptSecurity(Runner())
    generic = apt.runner.capture(["apt-config", "shell", "PARTS", "Dir::Etc::sourceparts/d"])
    assert str(generic_parts) in generic
    targets = apt._targets(configured=True)
    assert {target["sourcesentry"] for target in targets} == {f"{path}:1", f"{path}:2"}
    assert any(str(duplicate) in result.stderr for result in apt.runner.history)

    if scoped:
        assert migration.plan_primary_migration(apt) is None
    else:
        with pytest.raises(DistroError, match="Binary::apt-get::Dir::Etc::sourceparts"):
            migration.plan_primary_migration(apt)
    assert path.read_text() == original
    assert not list(root.glob("sources.list.bak*"))


def test_failed_postcondition_reports_backup(
    primary: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    apt, path = primary
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    original = apt._targets

    def targets(*, configured: bool) -> list[dict[str, str]]:
        records = original(configured=configured)
        if f" {SECURITY} " in path.read_text():
            records[-1]["repo-uri"] = f"{MIRROR}/debian-security/"
        return records

    monkeypatch.setattr(apt, "_targets", targets)
    backup = path.with_suffix(".list.bak")
    with pytest.raises(DistroError, match=rf"backup at {backup}; no upgrade"):
        migration.apply_primary_migration(apt, plan)
    assert backup.read_text() == ORIGINAL


def test_snippets_only_with_recognized_urls_is_not_a_migration(
    primary: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    apt, path = primary
    snippet = path.parent / "sources.list.d/official.list"
    signed = f"[signed-by={apt.release.keyring}]"
    path.write_text(
        f"deb {signed} {BASE} bookworm main\ndeb {signed} {SECURITY} bookworm-security main\n"
    )
    records = apt._targets(configured=True)
    path.rename(snippet)
    for target in records:
        target["sourcesentry"] = target["sourcesentry"].replace(str(path), str(snippet))
    monkeypatch.setattr(apt, "_targets", lambda *, configured: records)
    monkeypatch.setattr(migration, "_layout", lambda _: pytest.fail("snippets are out of scope"))
    assert migration.plan_primary_migration(apt) is None
    assert apt.sources() == {SECURITY}
    assert not path.exists() and not list(path.parent.glob("*.bak*"))


def test_unrelated_valid_sibling_does_not_block_migration(
    primary: tuple[AptSecurity, Path],
) -> None:
    apt, path = primary
    vendor = path.parent / "vendor.list"
    vendor.write_text('deb "https://vendor.invalid/deb" stable main\n')
    snippet = path.parent / "sources.list.d/vendor.list"
    snippet.symlink_to(vendor)
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    migration.apply_primary_migration(apt, plan)
    assert snippet.is_symlink() and vendor.read_text() == (
        'deb "https://vendor.invalid/deb" stable main\n'
    )


@pytest.fixture
def split_sources(
    primary: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch
) -> tuple[AptSecurity, Path, Path, list[dict[str, str]]]:
    apt, path = primary
    path.write_text(f"deb {MIRROR}/debian-security bookworm-security main\n")
    base = path.parent / "sources.list.d/base.list"
    base.write_text(f"deb [signed-by={apt.release.keyring}] {BASE} bookworm main\n")
    base.chmod(0o644)
    target = {
        "sourcesentry": f"{base}:1",
        "repo-uri": BASE,
        "release": "bookworm",
        "architecture": "amd64",
        "component": "main",
    }
    reports = [target]
    original = apt._targets
    monkeypatch.setattr(
        apt, "_targets", lambda *, configured: original(configured=configured) + reports
    )
    return apt, path, base, reports


@pytest.mark.parametrize(
    "other_uri", [BASE, f"{MIRROR}/debian/"], ids=["apt-deduplicates", "divergent-repository"]
)
def test_refuses_overlapping_base_snippets_during_security_migration(
    split_sources: tuple[AptSecurity, Path, Path, list[dict[str, str]]], other_uri: str
) -> None:
    apt, path, base, reports = split_sources
    other = base.with_name("other.sources")
    other.write_text(
        f"Types: deb deb-src\nURIs: {other_uri}\nSuites: bookworm\n"
        f"Components: main\nArchitectures: amd64\nSigned-By: {apt.release.keyring}\n"
    )
    other.chmod(0o644)
    if other_uri != BASE:
        reports.append({**reports[0], "sourcesentry": f"{other}:1", "repo-uri": other_uri})
    with pytest.raises(DistroError, match="overlapping Debian binary targets") as error:
        migration.plan_primary_migration(apt)
    assert f"{base}:1" in str(error.value) and f"{other}:1" in str(error.value)
    assert not list(path.parent.glob("*.bak*"))


@pytest.mark.parametrize(("architecture", "component"), [("arm64", "main"), ("amd64", "contrib")])
def test_accepts_nonoverlapping_base_snippets(
    split_sources: tuple[AptSecurity, Path, Path, list[dict[str, str]]],
    architecture: str,
    component: str,
) -> None:
    apt, path, base, reports = split_sources
    other = base.with_name("other.sources")
    other.write_text(
        f"Types: deb\nURIs: {MIRROR}/debian/\nSuites: bookworm\n"
        f"Components: {component}\nArchitectures: {architecture}\n"
        f"Signed-By: {apt.release.keyring}\n"
    )
    other.chmod(0o644)
    reports.append(
        {
            **reports[0],
            "sourcesentry": f"{other}:1",
            "repo-uri": f"{MIRROR}/debian/",
            "architecture": architecture,
            "component": component,
        }
    )
    before = base.read_bytes(), other.read_bytes()
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    backup_path, uris = migration.apply_primary_migration(apt, plan)
    assert backup_path.is_file() and uris == {SECURITY}
    assert SECURITY in path.read_text()
    assert (base.read_bytes(), other.read_bytes()) == before


@pytest.mark.parametrize("mode", [0o664, 0o646])
def test_refuses_writable_complementing_snippet(
    split_sources: tuple[AptSecurity, Path, Path, list[dict[str, str]]], mode: int
) -> None:
    apt, path, base, _ = split_sources
    base.chmod(mode)
    with pytest.raises(DistroError, match=rf"unsafe APT source file: {base}"):
        migration.plan_primary_migration(apt)
    assert not list(path.parent.glob("*.bak*"))


def test_refuses_complementing_snippet_symlink_into_writable_directory(
    split_sources: tuple[AptSecurity, Path, Path, list[dict[str, str]]],
) -> None:
    apt, path, base, _ = split_sources
    untrusted = path.parent / "untrusted"
    untrusted.mkdir()
    untrusted.chmod(0o777)
    target = untrusted / base.name
    base.rename(target)
    base.symlink_to(target)
    with pytest.raises(DistroError, match=rf"unsafe APT source link: {base}"):
        migration.plan_primary_migration(apt)
    assert not list(path.parent.glob("*.bak*"))


def test_revalidates_complementing_snippet_after_staging(
    split_sources: tuple[AptSecurity, Path, Path, list[dict[str, str]]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apt, path, base, _ = split_sources
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    configure = files.apply_access_acl

    def change(fd: int, acl: bytes | None) -> None:
        configure(fd, acl)
        base.chmod(0o664)

    monkeypatch.setattr(files, "apply_access_acl", change)
    saved = path.with_suffix(".list.bak")
    with pytest.raises(DistroError, match=rf"unsafe APT source file: {base}.*backup at {saved}"):
        migration.apply_primary_migration(apt, plan)
    assert path.read_text() == saved.read_text() == plan.source.text


@pytest.mark.parametrize("security_scoped", [True, False])
def test_only_migrates_security_mirror_rejected_by_original_policy(
    primary: tuple[AptSecurity, Path], security_scoped: bool
) -> None:
    apt, path = primary
    signed = f"[signed-by={apt.release.keyring}] "
    base_mirror = f"deb {signed}{MIRROR}/debian bookworm main\n"
    security_mirror = f"{MIRROR}/debian-security"
    path.write_text(
        base_mirror
        + f"deb {signed if security_scoped else ''}{security_mirror} bookworm-security main\n"
    )
    original = path.read_bytes()
    if security_scoped:
        assert apt.sources() == {f"{security_mirror}/"}
        assert migration.plan_primary_migration(apt) is None
        assert path.read_bytes() == original
        assert not list(path.parent.glob("*.bak*"))
    else:
        with pytest.raises(DistroError, match="unscoped APT security source"):
            apt.sources()
        plan = migration.plan_primary_migration(apt)
        assert plan is not None
        saved, uris = migration.apply_primary_migration(apt, plan)
        assert saved.read_bytes() == original
        assert path.read_text() == base_mirror + f"deb {signed}{SECURITY} bookworm-security main\n"
        assert uris == {SECURITY}


@pytest.fixture
def trixie(primary: tuple[AptSecurity, Path]) -> tuple[AptSecurity, Path]:
    apt, path = primary
    apt_security.OS_RELEASE.write_text("ID=debian\nVERSION_CODENAME=trixie\n")
    return AptSecurity(apt.runner), path


@pytest.mark.parametrize(
    "base_uri", [None, f"{MIRROR}/debian", BASE], ids=["component-only", "tencent", "official"]
)
def test_repairs_trixie_security_non_free_preserving_format(
    trixie: tuple[AptSecurity, Path], base_uri: str | None
) -> None:
    apt, path = trixie
    signed = f"signed-by={apt.release.keyring}"
    base = f"deb [{signed}] {BASE} trixie main non-free\r\n"
    base_input = f"deb {base_uri} trixie main non-free\r\n" if base_uri else base
    security_uri = SECURITY if base_uri else "https://deb.debian.org/debian-security/"
    security = (
        f"\tdeb\t[arch=amd64,arm64  {signed}]\t{security_uri}\ttrixie-security "
        " main\tnon-free-firmware \t# preserve non-free in comment\r\n"
    )
    security_input = (
        security.replace(f"  {signed}", "").replace(security_uri, f"{MIRROR}/debian-security")
        if base_uri
        else security
    )
    source_packages = f"deb-src [{signed}] {security_uri} trixie-security main"
    source_input = (
        f"deb-src {MIRROR}/debian-security trixie-security main" if base_uri else source_packages
    )
    original = (base_input + security_input + source_input).encode()
    path.write_bytes(original)
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    assert plan.consent().count("    Components: +non-free") == 1
    if not base_uri:
        assert plan.consent()[-2:] == [f"  {path}:2", "    Components: +non-free"]
    assert path.read_bytes() == original and not list(path.parent.glob("*.bak*"))

    saved, uris = migration.apply_primary_migration(apt, plan)
    if base_uri:
        security = security.replace(f"  {signed}", f" {signed}")
    expected = (
        base + security.replace("non-free-firmware", "non-free-firmware non-free") + source_packages
    )
    assert path.read_bytes() == expected.encode()
    assert saved.read_bytes() == original and stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert uris == {security_uri}
    assert migration.plan_primary_migration(apt) is None


@pytest.mark.parametrize("scenario", ["trusted", "foreign-keyring", "overlap", "writable"])
def test_trixie_non_free_evidence_from_effective_base_snippet(
    trixie: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch, scenario: str
) -> None:
    apt, path = trixie
    signed = f"signed-by={apt.release.keyring}"
    security = f"deb [{signed}] {SECURITY} trixie-security main\n"
    path.write_text(security)
    snippet = path.parent / "sources.list.d/base.sources"
    keyring = "/foreign.gpg" if scenario == "foreign-keyring" else apt.release.keyring
    base = f"Types: deb\nURIs: {BASE}\nSuites: trixie\nComponents: non-free\nSigned-By: {keyring}\n"
    snippet.write_text(base)
    snippet.chmod(0o664 if scenario == "writable" else 0o644)
    main = snippet.with_name("main.list")
    main.write_text(f"deb [{signed}] {BASE} trixie main\n")
    main.chmod(0o644)
    enumerate_targets = apt._targets
    report = {"repo-uri": BASE, "release": "trixie", "architecture": "amd64"}
    reports = [
        {**report, "sourcesentry": f"{snippet}:1", "component": "non-free"},
        {**report, "sourcesentry": f"{main}:1", "component": "main"},
    ]
    monkeypatch.setattr(
        apt, "_targets", lambda *, configured: enumerate_targets(configured=configured) + reports
    )
    if scenario == "overlap":
        duplicate = snippet.with_name("duplicate.sources")
        duplicate.write_text(base)
        duplicate.chmod(0o644)
        with pytest.raises(DistroError, match="overlapping Debian binary targets"):
            migration.plan_primary_migration(apt)
    elif scenario == "trusted":
        plan = migration.plan_primary_migration(apt)
        assert plan is not None
        migration.apply_primary_migration(apt, plan)
        assert path.read_text().endswith("trixie-security main non-free\n")
    else:
        monkeypatch.setattr(migration, "_layout", lambda _: pytest.fail("no trusted base evidence"))
        assert migration.plan_primary_migration(apt) is None
        if scenario == "foreign-keyring":
            assert apt.sources() == {SECURITY}
            assert apt.components == ("main",)
    if scenario != "trusted":
        assert path.read_text() == security and not list(path.parent.glob("*.bak*"))
    assert snippet.read_text() == base


@pytest.mark.parametrize(
    ("distro", "base_suffix", "security_uri", "security_components"),
    [
        ("debian:trixie", "main non-free-firmware", SECURITY, "main"),
        ("debian:trixie", "main # non-free", SECURITY, "main"),
        ("debian:trixie", "main\ndeb-src {base} trixie main non-free", SECURITY, "main"),
        ("debian:trixie", "main\ndeb {base} trixie-updates main non-free", SECURITY, "main"),
        ("debian:trixie", "main non-free", f"{MIRROR}/debian-security/", "main"),
        ("debian:trixie", "main non-free", SECURITY, "main non-free"),
        ("debian:bookworm", "main non-free", SECURITY, "main"),
        ("ubuntu:trixie", "main non-free", SECURITY, "main"),
    ],
)
def test_trixie_component_repair_is_not_broad_feature_enablement(
    trixie: tuple[AptSecurity, Path],
    distro: str,
    base_suffix: str,
    security_uri: str,
    security_components: str,
) -> None:
    apt, path = trixie
    distro_id, codename = distro.split(":")
    apt_security.OS_RELEASE.write_text(f"ID={distro_id}\nVERSION_CODENAME={codename}\n")
    apt = AptSecurity(apt.runner)
    base = f"[signed-by={apt.release.keyring}] {BASE}"
    text = (
        f"deb {base} {codename} {base_suffix.format(base=base)}\n"
        f"deb [signed-by={apt.release.keyring}] {security_uri} {codename}-security "
        f"{security_components}\n"
    )
    path.write_text(text)
    assert migration.plan_primary_migration(apt) is None
    assert path.read_text() == text and not list(path.parent.glob("*.bak*"))


def test_trixie_non_free_does_not_follow_foreign_only_base(
    trixie: tuple[AptSecurity, Path],
) -> None:
    apt, path = trixie
    signed = f"signed-by={apt.release.keyring}"
    path.write_text(
        f"deb [arch=arm64 {signed}] {BASE} trixie main non-free\n"
        f"deb [arch=amd64 {signed}] {BASE} trixie main\n"
        f"deb [{signed}] {SECURITY} trixie-security main\n"
    )
    assert migration.plan_primary_migration(apt) is None
    assert not list(path.parent.glob("*.bak*"))


def test_trixie_non_free_refuses_duplicate_security_declarations(
    trixie: tuple[AptSecurity, Path],
) -> None:
    apt, path = trixie
    signed = f"signed-by={apt.release.keyring}"
    security = f"deb [{signed}] {SECURITY} trixie-security main\n"
    path.write_text(f"deb [{signed}] {BASE} trixie main non-free\n{security}{security}")
    with pytest.raises(DistroError, match="duplicate Debian source"):
        migration.plan_primary_migration(apt)
    assert not list(path.parent.glob("*.bak*"))


@pytest.mark.parametrize(
    ("component", "message"),
    [("main", "migrated APT sources are not effective"), ("non-free", "non-free targets")],
)
def test_trixie_non_free_postcheck_requires_original_and_added_targets(
    trixie: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch, component: str, message: str
) -> None:
    apt, path = trixie
    signed = f"signed-by={apt.release.keyring}"
    original = (
        f"deb [{signed}] {BASE} trixie main non-free\n"
        f"deb [arch=amd64,arm64 {signed}] {SECURITY} trixie-security main\n"
    )
    path.write_text(original)
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    enumerate_targets = apt._targets

    def targets(*, configured: bool) -> list[dict[str, str]]:
        records = enumerate_targets(configured=configured)
        if path.read_text() == original:
            return records
        return [
            target
            for target in records
            if (target["architecture"], target["component"]) != ("arm64", component)
        ]

    monkeypatch.setattr(apt, "_targets", targets)
    saved = path.with_suffix(".list.bak")
    with pytest.raises(DistroError, match=rf"{message}.*backup at {saved}; no upgrade"):
        migration.apply_primary_migration(apt, plan)
    assert saved.read_text() == original


@pytest.mark.parametrize("distro", ["debian", "ubuntu"])
def test_dry_run_discloses_only_conditional_debian_migration(
    primary: tuple[AptSecurity, Path],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    distro: str,
) -> None:
    _, path = primary
    apt_security.OS_RELEASE.write_text(f"ID={distro}\n")
    monkeypatch.setattr(updates, "read_policy", lambda: None)
    monkeypatch.setattr(updates, "maintenance_timer_pending", lambda: False)
    monkeypatch.setattr(updates, "maintenance_timer_guarded", lambda: False)

    def unexpected(*_args: object) -> subprocess.CompletedProcess[str]:
        pytest.fail("dry-run executed a command")

    runner = Runner(dry_run=True, exec_fn=unexpected)
    results = updates.UpdatesModule().apply(runner)
    assert all(result.status is Status.PLANNED for result in results)
    out = capsys.readouterr().out
    assert ("if needed, preview Debian /etc/apt/sources.list migration" in out) == (
        distro == "debian"
    )
    assert ("private numbered backup" in out) == (distro == "debian")
    assert not runner.planned and not runner.history
    assert path.read_text() == ORIGINAL and not list(path.parent.glob("*.bak*"))


@pytest.mark.parametrize("edit", ["content", "mode", "inode"])
def test_rechecks_original_after_temp_is_prepared(
    primary: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch, edit: str
) -> None:
    apt, path = primary
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    configure = files.apply_access_acl
    edited = ORIGINAL + "# concurrent change\n"

    def change(fd: int, acl: bytes | None) -> None:
        configure(fd, acl)
        if edit == "content":
            path.write_text(edited)
        elif edit == "mode":
            path.chmod(0o640)
        else:
            new_inode = path.with_name("replacement")
            new_inode.write_text(ORIGINAL)
            new_inode.chmod(0o644)
            new_inode.replace(path)

    monkeypatch.setattr(files, "apply_access_acl", change)
    saved = path.with_suffix(".list.bak")
    with pytest.raises(DistroError, match=rf"changed since migration consent.*{saved}; no upgrade"):
        migration.apply_primary_migration(apt, plan)
    assert saved.read_text() == ORIGINAL
    assert path.read_text() == (edited if edit == "content" else ORIGINAL)
    assert stat.S_IMODE(path.stat().st_mode) == (0o640 if edit == "mode" else 0o644)
    assert not list(path.parent.glob(".lhm-*.tmp"))


def test_migration_preserves_uid_gid_and_mode(primary: tuple[AptSecurity, Path]) -> None:
    apt, path = primary
    alternate_groups = set(os.getgroups()) - {path.stat().st_gid}
    if os.geteuid() == 0:
        alternate_groups.add(65534)
    if not alternate_groups:
        pytest.skip("no alternate group for metadata-preservation test")
    owner = os.geteuid(), min(alternate_groups)
    os.chown(path, *owner)
    path.chmod(0o640)
    plan = migration.plan_primary_migration(apt)
    assert plan is not None
    saved, _ = migration.apply_primary_migration(apt, plan)
    source_info, backup_info = path.stat(), saved.stat()
    assert (source_info.st_uid, source_info.st_gid) == owner
    assert (backup_info.st_uid, backup_info.st_gid) == owner
    assert stat.S_IMODE(source_info.st_mode) == 0o640
    assert stat.S_IMODE(backup_info.st_mode) == 0o600


def test_access_acl_rejected_before_backup(primary: tuple[AptSecurity, Path]) -> None:
    apt, path = primary
    named_uid = 1 if os.geteuid() == 0 else 0
    acl = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, permission, uid)
        for tag, permission, uid in [
            (1, 6, 0xFFFFFFFF),
            (2, 4, named_uid),
            (4, 4, 0xFFFFFFFF),
            (16, 4, 0xFFFFFFFF),
            (32, 4, 0xFFFFFFFF),
        ]
    )
    try:
        os.setxattr(path, "system.posix_acl_access", acl)
    except OSError as exc:
        if exc.errno != errno.EOPNOTSUPP:
            raise
        pytest.skip("filesystem does not support POSIX ACLs")
    with pytest.raises(DistroError, match=rf"unsupported access ACL: {path}"):
        migration.plan_primary_migration(apt)
    assert path.read_text() == ORIGINAL
    assert os.getxattr(path, "system.posix_acl_access") == acl
    assert not list(path.parent.glob("*.bak*"))


@pytest.mark.parametrize("stage", ["backup", "replacement"])
def test_failed_directory_fsync_reports_published_backup_without_reenumerating_apt(
    primary: tuple[AptSecurity, Path], monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    apt, path = primary
    plan = migration.plan_primary_migration(apt)
    assert plan is not None

    def fail(directory: Path) -> None:
        assert directory == path.parent
        if stage == "replacement":
            assert path.read_text() == plan.updated
        raise OSError("directory fsync failed")

    monkeypatch.setattr(backup if stage == "backup" else files, "_fsync_dir", fail)
    original = apt._targets
    observed = 0

    def targets(*, configured: bool) -> list[dict[str, str]]:
        nonlocal observed
        observed += 1
        return original(configured=configured)

    monkeypatch.setattr(apt, "_targets", targets)
    saved = path.with_suffix(".list.bak")
    with pytest.raises(DistroError, match=rf"directory fsync failed.*{saved}; no upgrade"):
        migration.apply_primary_migration(apt, plan)
    assert saved.read_text() == ORIGINAL
    assert path.read_text() == (ORIGINAL if stage == "backup" else plan.updated)
    assert observed == 1  # Replan before writing, but no post-write APT enumeration.
