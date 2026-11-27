"""Unqualified WAF changes must never reach any host operation."""

import os
import subprocess
from typing import Literal, NoReturn

import pytest

from lhm.modules import waf_activation


@pytest.mark.parametrize(
    ("action", "blocker"),
    [
        ("activate", "no qualified fail-closed build"),
        ("disable", "no supported activation record proves ownership"),
        ("rollback", "no supported activation record proves ownership"),
    ],
)
def test_live_change_fails_before_any_host_operation(
    monkeypatch: pytest.MonkeyPatch,
    action: Literal["activate", "disable", "rollback"],
    blocker: str,
) -> None:
    def unexpected_operation(*_args: object, **_kwargs: object) -> NoReturn:
        pytest.fail("unexpected host access or confirmation")

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", unexpected_operation)
        patch.setattr(subprocess, "Popen", unexpected_operation)
        patch.setattr("builtins.open", unexpected_operation)
        patch.setattr("builtins.input", unexpected_operation)
        with pytest.raises(waf_activation.WafActivationError, match=blocker):
            waf_activation.refuse_live_change(action)
