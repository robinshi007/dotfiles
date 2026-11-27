"""Fail closed before touching Caddy when live WAF changes cannot be qualified."""

from typing import Literal, NoReturn

ACTIVATION_BLOCKER = (
    "WAF activation unavailable: no qualified fail-closed build or key delivery compatible "
    "with the managed Caddy unit (--environ). Offline adaptation and module checks cannot "
    "prove direct-peer production ingress or substitute for operator-bound disposable "
    "fail-closed evidence for the exact artifact and policy candidate."
)
RESTORE_BLOCKER = (
    "WAF disable/rollback unavailable: no supported activation record proves ownership "
    "of the active WAF configuration and identifies the prior verified Caddy configuration. "
    "No existing configuration was changed."
)


class WafActivationError(ValueError):
    """A live WAF change cannot safely proceed."""


def refuse_live_change(action: Literal["activate", "disable", "rollback"]) -> NoReturn:
    """Reject unsupported changes before confirmation, locking, or any host operation."""
    if action == "activate":
        raise WafActivationError(ACTIVATION_BLOCKER)
    if action in ("disable", "rollback"):
        raise WafActivationError(RESTORE_BLOCKER)
    raise WafActivationError("unsupported live WAF action")
