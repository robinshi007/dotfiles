"""An isolated APT view sharing only the host's package state and dpkg locks."""

import os
import re
import stat
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from lhm.core.apt_security import AptSecurity, _canonical_uri, _site
from lhm.core.distro import APT_TIMEOUT, DistroError
from lhm.core.restart_policy import NEEDRESTART_APT_ENV
from lhm.core.runner import CommandError

RUN = Path("/run")
DPKG_STATUS = "/var/lib/dpkg/status"
PYTHON = "/usr/bin/python3"
DPKG_LOCK_TIMEOUT = "5"
WINDOW_CLOSED = "maintenance window closed before dpkg admission"
DENIED_MARKER = "window-denied"
DPKG_AUDIT = """\
import subprocess
import sys

audit = subprocess.run(["/usr/bin/dpkg", "--audit"], capture_output=True, timeout=30)
if audit.returncode or audit.stdout.strip() or audit.stderr.strip():
    sys.exit("incomplete dpkg state; repair it explicitly before running lhm")
"""
MISSING_ONLY_HOOK = (
    DPKG_AUDIT
    + """\
if sys.stdin.readline().rstrip("\\n") != "VERSION 2":
    sys.exit("cannot verify APT's locked dpkg plan: expected protocol version 2")
for line in sys.stdin:
    if line == "\\n":
        break
else:
    sys.exit("incomplete APT hook header")
for line in sys.stdin:
    fields = line.rstrip("\\n").split(" ", 4)
    if len(fields) != 5:
        sys.exit("unrecognized APT dpkg action")
    package, old, direction, new, action = fields
    if not (old == "-" and direction == "<" and new != "-" and
            (action == "**CONFIGURE**" or (action.startswith("/") and action.endswith(".deb")))):
        sys.exit("security-only bootstrap refuses to change existing package: " + package)
"""
)
WINDOW_HOOK = """\
import os
from pathlib import Path
from time import time

if os.environ.get("DPKG_FRONTEND_LOCKED") != "true":
    sys.exit("cannot verify the locked APT dpkg admission")
if not start <= time() < end:
    Path(__file__).with_name(denied_marker).touch(mode=0o600, exist_ok=False)
    sys.exit(closed)
"""
READ_PLAN = """\
import sys

if sys.stdin.readline().rstrip("\\n") != "VERSION 2":
    sys.exit("cannot verify APT's locked dpkg admission: expected protocol version 2")
for _ in sys.stdin:
    pass
"""
SOURCE_FIELDS = """\
Types: deb
URIs: {uri}
Suites: {suite}
Components: {components}
Architectures: {architecture}
Signed-By: {keyring}
"""


class WindowClosed(DistroError):
    """The trusted APT hook positively refused admission outside the window."""


def _assert_run() -> None:
    if os.geteuid() != 0:
        raise DistroError("APT operations require a root-owned runtime directory")
    for directory in (RUN, *RUN.parents):
        mode = directory.lstat()
        if mode.st_uid != 0 or not stat.S_ISDIR(mode.st_mode) or mode.st_mode & 0o022:
            raise DistroError("APT operations require a root-owned runtime directory")


@dataclass(frozen=True)
class AptView:
    apt: AptSecurity
    root: Path
    uris: set[str]
    include_base: bool
    settings: dict[str, str]
    patterns: tuple[str, ...]
    probe: bool
    missing_only: bool
    windowed: bool

    @property
    def env(self) -> list[str]:
        return [
            "/usr/bin/env",
            "-i",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME=/root",
            "LC_ALL=C",
            "DEBIAN_FRONTEND=noninteractive",
            f"APT_CONFIG={self.root / 'view.conf'}",
        ]

    @property
    def apt_get(self) -> list[str]:
        return [*self.env, "/usr/bin/apt-get"]

    def config_dump(self) -> str:
        return self.apt.runner.capture([*self.env, "/usr/bin/apt-config", "dump"])

    def verify_config(self) -> str:
        dump = self.config_dump()
        lines = set(dump.splitlines())
        if not all(f'{key} "{value}";' in lines for key, value in self.settings.items()):
            raise DistroError("effective APT paths or trust settings are not isolated")
        if (
            self.missing_only
            and sum(line.startswith("DPkg::Pre-Install-Pkgs:: ") for line in dump.splitlines()) != 1
        ):
            raise DistroError("unexpected changes to the locked dpkg plan guard")
        if self.windowed or self.missing_only:
            hooks = re.compile(
                r"^DPkg::(?:Pre-Invoke|Pre-Install-Pkgs|Post-Invoke(?:-Success)?|Options)(?:::| )",
                re.IGNORECASE,
            )
            expected = {
                f'{key} "{value}";' for key, value in self.settings.items() if hooks.match(key)
            }
            observed = {line for line in lines if hooks.match(line) and not line.endswith(' "";')}
            if observed != expected:
                raise DistroError("unexpected effective APT hooks or dpkg options in guarded view")
        return dump

    def refresh(self) -> None:
        if self.probe:
            raise DistroError("read-only APT view cannot refresh or download")
        self.verify_config()
        self.apt.refresh(self.apt_get)
        self.apt.verify(
            self.uris,
            command=self.apt_get,
            lists=self.root / "lists",
            include_base=self.include_base,
        )

    def install(
        self, missing: list[str], *, environment: Sequence[str] = (), recommends: bool = True
    ) -> None:
        if self.probe or not self.include_base or not missing:
            raise DistroError("missing authenticated APT bootstrap view or package selection")
        self.verify_config()
        assert_dpkg_clean(self.apt, prefix=[*self.env, *environment] if environment else ())
        options = [] if recommends else ["--no-install-recommends"]
        self._mutate(
            "install",
            "--no-remove",
            "--no-upgrade",
            *options,
            "-y",
            "-q",
            "--",
            *missing,
            environment=environment,
        )

    def security_upgrade(self) -> None:
        if self.probe or self.include_base:
            raise DistroError("security-only upgrade cannot use a base repository")
        self.verify_config()
        assert_dpkg_clean(self.apt)
        self._mutate("upgrade", "--with-new-pkgs", "--no-remove", "-y", "-q")

    def _mutate(self, *args: str, environment: Sequence[str] = ()) -> None:
        marker = self.root / DENIED_MARKER
        if self.windowed and marker.exists():
            raise DistroError("windowed APT view already refused a transaction")
        suppression = NEEDRESTART_APT_ENV if self.windowed else ()
        try:
            # A window is an admission boundary, not a subprocess deadline.
            self.apt.runner.run(
                [*self.env, *suppression, *environment, "/usr/bin/apt-get", *args],
                timeout=None if self.windowed else APT_TIMEOUT,
            )
        except CommandError as exc:
            if self.windowed and marker.is_file():
                raise WindowClosed(WINDOW_CLOSED) from exc
            raise


def assert_dpkg_clean(apt: AptSecurity, *, prefix: Sequence[str] = ()) -> None:
    apt.runner.run([*prefix, PYTHON, "-I", "-c", DPKG_AUDIT], timeout=40.0)


@contextmanager
def isolated_view(
    apt: AptSecurity,
    uris: set[str],
    *,
    include_base: bool = False,
    probe: bool = False,
    missing_only: bool = False,
    window: tuple[datetime, datetime] | None = None,
    install_guard: str | None = None,
) -> Iterator[AptView]:
    """Create disposable trusted config; apt/pkgcache may only see these sources."""
    if not probe:
        _assert_run()
    if missing_only and not include_base:
        raise DistroError("missing-only policy requires a bootstrap view")
    if install_guard is not None and (probe or not missing_only or window is not None):
        raise DistroError("custom install guard requires a writable missing-only APT view")
    if window is None:
        window_epochs = None
    else:
        start, end = window
        if probe or start.utcoffset() is None or end.utcoffset() is None:
            raise DistroError("windowed APT requires a trusted interval and a writable view")
        start_epoch, end_epoch = start.timestamp(), end.timestamp()
        if start_epoch >= end_epoch:
            raise DistroError("invalid windowed APT interval")
        window_epochs = (start_epoch, end_epoch)
    if not uris or not apt.components:
        raise DistroError("cannot isolate APT without known security sources and components")
    all_sources = set()
    for uri in uris:
        canonical = _canonical_uri(uri)
        if canonical is None:
            raise DistroError("invalid URI in isolated APT view")
        all_sources.add((canonical, apt.release.suite))
    if include_base:
        all_sources.add((apt.release.base_uri, apt.release.codename))
    directory = None if probe else RUN
    with TemporaryDirectory(prefix="lhm-apt-", dir=directory) as temp:
        root = Path(temp)
        if not re.fullmatch(r"[/a-zA-Z0-9._-]+", temp):
            raise DistroError("unsafe isolated APT runtime path")
        # The root-owned namespace is writable only by root, but APT's _apt
        # sandbox must traverse it to reach its private download subdirectories.
        if not probe:
            root.chmod(0o711)
        for name in (
            "apt.conf.d",
            "sources.list.d",
            "trusted.gpg.d",
            "preferences.d",
            "auth.conf.d",
        ):
            (root / name).mkdir(mode=0o700)
        # APT, running as root, creates _apt-owned partial directories inside
        # these. mkdir's requested mode alone loses traversal under umask 077.
        for name in ("lists", "archives"):
            target = root / name
            target.mkdir(mode=0o700)
            if not probe:
                target.chmod(0o755)
        (root / "apt.conf").touch(mode=0o600)
        (root / "lhm.sources").write_text(
            "\n".join(
                SOURCE_FIELDS.format(
                    uri=uri,
                    suite=suite,
                    components=" ".join(apt.components),
                    architecture=apt.release.arch,
                    keyring=apt.release.keyring,
                )
                for uri, suite in sorted(all_sources)
            ),
            encoding="utf-8",
        )
        settings = {
            "Dir::Etc::parts": str(root / "apt.conf.d"),
            "Dir::Etc::main": str(root / "apt.conf"),
            "Dir::Etc::sourcelist": str(root / "lhm.sources"),
            "Dir::Etc::sourceparts": str(root / "sources.list.d"),
            "Dir::Etc::preferences": str(root / "preferences"),
            "Dir::Etc::preferencesparts": str(root / "preferences.d"),
            "Dir::Etc::trusted": str(root / "trusted.gpg"),
            "Dir::Etc::trustedparts": str(root / "trusted.gpg.d"),
            "Dir::Etc::netrc": str(root / "auth.conf"),
            "Dir::Etc::netrcparts": str(root / "auth.conf.d"),
            "Dir::State::lists": str(root / "lists"),
            "Dir::State::status": DPKG_STATUS,
            "Dir::Cache::archives": str(root / "archives"),
            "Dir::Cache::pkgcache": str(root / "pkgcache.bin"),
            "Dir::Cache::srcpkgcache": str(root / "srcpkgcache.bin"),
            "Dir::Bin::dpkg": "/usr/bin/dpkg",
            "Debug::NoLocking": "false",
            "APT::Architecture": apt.release.arch,
            "APT::Sandbox::User": "_apt",
            "APT::Get::AllowUnauthenticated": "false",
            "APT::Get::Fix-Broken": "false",
            "Acquire::AllowInsecureRepositories": "false",
            "Acquire::AllowWeakRepositories": "false",
            "Acquire::AllowDowngradeToInsecureRepositories": "false",
            "Acquire::Check-Date": "true",
            "Acquire::Check-Valid-Until": "true",
            "APT::Update::Error-Mode": "any",
        }
        audit_path = root / "clean-dpkg.py"
        audit_path.write_text(DPKG_AUDIT, encoding="utf-8")
        settings["DPkg::Pre-Invoke::"] = f"{PYTHON} -I {audit_path}"
        patterns = tuple(apt.release.pattern(site) for site in sorted({_site(uri) for uri in uris}))
        if missing_only or window is not None:
            hook_path = root / ("missing-only.py" if missing_only else "window-admission.py")
            # APT calls this after acquiring its frontend lock and preparing packages,
            # once before dpkg. The combined bootstrap guard checks time last.
            if install_guard is not None:
                script = install_guard
            else:
                script = MISSING_ONLY_HOOK if missing_only else READ_PLAN
            if window_epochs is not None:
                start_epoch, end_epoch = window_epochs
                script += (
                    f"start = {start_epoch!r}\nend = {end_epoch!r}\nclosed = {WINDOW_CLOSED!r}\n"
                    f"denied_marker = {DENIED_MARKER!r}\n"
                )
                script += WINDOW_HOOK
            hook_path.write_text(script, encoding="utf-8")
            hook_path.chmod(0o600)
            # /run can be mounted noexec. APT keys protocol options by the
            # first word of the configured command, not the script argument.
            settings["DPkg::Pre-Install-Pkgs::"] = f"{PYTHON} -I {hook_path}"
            settings[f"DPkg::Tools::Options::{PYTHON}::Version"] = "2"
        if window is not None:
            settings["DPkg::Lock::Timeout"] = DPKG_LOCK_TIMEOUT
        if not include_base:
            settings.update(
                {
                    "Unattended-Upgrade::Remove-Unused-Kernel-Packages": "false",
                    "Unattended-Upgrade::Remove-New-Unused-Dependencies": "false",
                    "Unattended-Upgrade::Remove-Unused-Dependencies": "false",
                }
            )
        config = "".join(f'{key} "{value}";\n' for key, value in settings.items())
        config += 'Acquire::http::Timeout "60";\nAcquire::https::Timeout "60";\n'
        config += 'APT::Architectures { "' + apt.release.arch + '"; };\n'
        if not include_base:
            config += "".join(
                f'Unattended-Upgrade::Origins-Pattern:: "{pattern}";\n' for pattern in patterns
            )
        config_path = root / "view.conf"
        config_path.touch(mode=0o600)
        config_path.write_text(config, encoding="utf-8")
        yield AptView(
            apt,
            root,
            uris,
            include_base,
            settings,
            patterns,
            probe,
            missing_only,
            windowed=window is not None,
        )
