"""Apply modules, with the default modules in DESIGN.md execution order.

``services`` (``apply cleanup-services``) is interactive, so ``apply all``
deliberately skips it. Caddy, app-service, and swap are resolved only when
requested explicitly.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from lhm.core.report import StepResult
from lhm.core.runner import Runner
from lhm.modules.alert import AlertModule
from lhm.modules.audit import AuditModule
from lhm.modules.backup import BackupModule
from lhm.modules.fail2ban import Fail2banModule
from lhm.modules.firewall import FirewallModule
from lhm.modules.logging import LoggingModule
from lhm.modules.sandbox import SandboxModule
from lhm.modules.services import ServicesModule
from lhm.modules.ssh import SshModule
from lhm.modules.sysctl import SysctlModule
from lhm.modules.updates import UpdatesModule

if TYPE_CHECKING:
    from lhm.modules.app_service import AppServiceModule


class Module(Protocol):
    """A module callable without required per-module options."""

    @property
    def name(self) -> str: ...

    @property
    def description(self) -> str: ...

    @property
    def implemented(self) -> bool: ...

    def apply(self, runner: Runner) -> list[StepResult]: ...


@dataclass(frozen=True)
class PlannedModule:
    name: str
    description: str
    implemented = False

    def apply(self, runner: Runner, **options: object) -> list[StepResult]:
        raise NotImplementedError(self.name)


MODULES: tuple[Module, ...] = (
    UpdatesModule(),
    SshModule(),
    FirewallModule(),
    Fail2banModule(),
    ServicesModule(),
    SysctlModule(),
    SandboxModule(),
    LoggingModule(),
    AuditModule(),
    AlertModule(),
    BackupModule(),
)

# ``apply all`` order: module table order minus the interactive cleanup-services.
APPLY_ALL_ORDER: tuple[str, ...] = tuple(
    module.name for module in MODULES if module.name != "services"
)


class _SwapModule:
    name = "swap"
    description = "add swap if below the host target"
    implemented = True

    def apply(self, runner: Runner) -> list[StepResult]:
        from lhm.modules import swap

        return swap.apply(runner)


def resolve(name: str) -> Module | AppServiceModule | None:
    if name == "caddy":
        from lhm.modules.caddy import CaddyModule

        return CaddyModule()
    if name == "app-service":
        from lhm.modules.app_service import AppServiceModule

        return AppServiceModule()
    if name == "swap":
        return _SwapModule()
    for module in MODULES:
        if module.name == name:
            return module
    return None
