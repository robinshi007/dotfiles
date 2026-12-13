"""The separately confirmed Debian 13 UFW package installation."""

import shutil
from pathlib import Path

from lhm.core.apt_security import AptSecurity
from lhm.core.apt_view import isolated_view
from lhm.core.distro import DistroError
from lhm.core.runner import Runner
from lhm.core.runner_embed import embed_runner
from lhm.modules import firewall_install_guard as guard

PLAN = [
    "Plan (UFW package only, if dpkg confirms absence):",
    f"  - install reviewed Debian 13 ufw={guard.VERSION} from authenticated isolated APT",
    "  - dependencies must already be installed; no other package changes",
    "  - Debian may enable the systemd unit for boot; do not start or enable the live firewall",
    "  - verify UFW is installed, disabled in its config and inactive",
    "  - review a separate firewall plan before writing any rules",
]


def package_state(runner: Runner) -> tuple[guard.State, str]:
    result = runner.run(
        ["/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", *guard.QUERY],
        check=False,
    )
    state, version = guard.package_state(result.returncode, result.stdout, result.stderr)
    if state == "absent":
        guard.require_database()
    return state, version


def install(runner: Runner) -> None:
    """Refresh an isolated view and admit only the pinned archive under the dpkg lock."""
    if package_state(runner)[0] != "absent" or shutil.which("ufw") is not None:
        raise DistroError("UFW is no longer explicitly absent or a UFW executable already exists")
    if guard.fresh_layout():
        result = runner.run(["/usr/bin/env", "-i", "LC_ALL=C", *guard.PROFILE_OWNER], check=False)
        if not guard.openssh_profile_owner(result.returncode, result.stdout, result.stderr):
            raise DistroError("cannot verify the OpenSSH UFW profile package owner")
    apt = AptSecurity(runner)
    if (apt.release.distro, apt.release.codename) != ("debian", "trixie"):
        raise DistroError("automatic UFW installation is supported only on Debian 13 (trixie)")
    apt.require_keyring()
    apt.components = ("main",)
    source = embed_runner(Path(guard.__file__).read_text(encoding="utf-8"))
    with isolated_view(
        apt, {apt.release.uri}, include_base=True, missing_only=True, install_guard=source
    ) as view:
        seed = view.root / "ufw-debconf.dat"
        seed.touch(mode=0o600, exist_ok=False)
        seed.write_text(guard.PRESEED, encoding="ascii")
        view.refresh()
        policy = runner.capture([*view.env, "/usr/bin/apt-cache", "policy", "ufw"])
        candidates = [line.strip() for line in policy.splitlines() if "Candidate:" in line]
        if candidates != [f"Candidate: {guard.VERSION}"]:
            raise DistroError(
                "the authenticated Debian 13 UFW candidate is not the reviewed version"
            )
        home = guard.private_home(view.root)
        home.mkdir(mode=0o700)
        view.install(
            [f"ufw={guard.VERSION}"],
            environment=(
                *(f"{key}={home}" for key in guard.HOME_KEYS),
                f"DEBCONF_DB_OVERRIDE={guard.override(view.root)}",
            ),
            recommends=False,
        )


def verify_package(runner: Runner) -> None:
    if package_state(runner) != ("installed", guard.VERSION):
        raise DistroError("the reviewed UFW package is not verified installed")
    binary = shutil.which("ufw")
    if binary is None or Path(binary).resolve(strict=True) != Path("/usr/sbin/ufw"):
        raise DistroError("UFW in PATH is not the installed Debian executable")
