"""Shared fakes: no test invokes a real system command."""

import os
import subprocess
from collections.abc import Iterable
from pathlib import Path

import pytest

from lhm.core import colors
from lhm.core.runner import Runner


@pytest.fixture
def trusted_ufw_config(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    from lhm.core import unit_paths
    from lhm.modules import docker_persistent, firewall

    root = tmp_path_factory.mktemp("ufw-root")
    monkeypatch.setattr(docker_persistent, "_ROOT", root)
    monkeypatch.setattr(docker_persistent, "_OWNER", os.geteuid())
    config = root / "etc/ufw/ufw.conf"
    config.parent.parent.mkdir(mode=0o755)
    config.parent.mkdir(mode=0o755)
    config.touch(mode=0o644)
    monkeypatch.setattr(firewall, "_UFW_ROOT", root)
    monkeypatch.setattr(unit_paths, "ROOT_UID", os.geteuid())
    return config


class FakeExec:
    """Records calls and answers from a prefix->result table (first match wins)."""

    def __init__(self, responses: Iterable[tuple[str, int, str, str]] = ()) -> None:
        self.responses = list(responses)
        self.calls: list[list[str]] = []
        self.timeouts: list[float | None] = []

    def __call__(self, cmd: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(cmd))
        self.timeouts.append(timeout)
        joined = " ".join(cmd)
        for prefix, rc, out, err in self.responses:
            if joined.startswith(prefix):
                return subprocess.CompletedProcess(cmd, rc, out, err)
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.fixture(autouse=True)
def _reset_colors() -> Iterable[None]:
    """Keep the module-level color policy from leaking between tests."""
    colors.configure("auto", verbose=False)
    colors.set_output(None)
    yield
    colors.configure("auto", verbose=False)
    colors.set_output(None)


@pytest.fixture
def fake_exec() -> FakeExec:
    return FakeExec()


@pytest.fixture
def runner(fake_exec: FakeExec) -> Runner:
    return Runner(exec_fn=fake_exec)
