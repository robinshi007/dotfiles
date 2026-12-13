"""Load the CLI registry only when requested, never for a standalone worker."""

from typing import TYPE_CHECKING

__all__ = ["APPLY_ALL_ORDER", "MODULES", "Module", "PlannedModule", "resolve"]

if TYPE_CHECKING:
    from lhm.modules._registry import APPLY_ALL_ORDER, MODULES, Module, PlannedModule, resolve


def __getattr__(name: str) -> object:
    if name not in __all__:
        raise AttributeError(name)
    from lhm.modules import _registry

    return getattr(_registry, name)
