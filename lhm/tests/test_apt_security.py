import hashlib
import subprocess
from pathlib import Path

import pytest
from conftest import FakeExec

from lhm.core import apt_security
from lhm.core.apt_security import AptSecurity
from lhm.core.distro import APT_TIMEOUT, DistroError
from lhm.core.mutations import mutation_mode
from lhm.core.runner import Runner, StreamRequest


@pytest.fixture
def security(fake_exec: FakeExec, monkeypatch: pytest.MonkeyPatch) -> AptSecurity:
    fake_exec.responses.extend(
        [("apt-get --version", 0, "apt 2.6", ""), ("dpkg --print-architecture", 0, "amd64", "")]
    )
    monkeypatch.setattr(
        apt_security, "_os_release", lambda: {"ID": "debian", "VERSION_CODENAME": "bookworm"}
    )
    return AptSecurity(Runner(exec_fn=fake_exec))


def test_compressed_index_bytes(security: AptSecurity, tmp_path: Path) -> None:
    path = tmp_path / "Packages copy.lz4"
    data = b"\xff\r\n\x00"
    requests: list[StreamRequest] = []

    def helper(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        requests.append(request)
        return subprocess.CompletedProcess(request.cmd, 0, data, b"")

    security.runner.stream_fn = helper
    assert security._measure_index(path, ".lz4") == (hashlib.sha256(data).hexdigest(), len(data))
    (request,) = requests
    assert request.cmd == ["/usr/lib/apt/apt-helper", "cat-file", str(path)]
    assert request.timeout == APT_TIMEOUT
    assert request.max_stdout == 512 << 20


@pytest.mark.parametrize("failure", ["timeout", "exit", "overflow", "dry-run", "guard"])
def test_compressed_index_fails_closed(
    security: AptSecurity, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    def helper(request: StreamRequest) -> subprocess.CompletedProcess[bytes]:
        if failure in {"dry-run", "guard"}:
            pytest.fail("unexpected helper execution")
        if failure == "timeout":
            raise subprocess.TimeoutExpired(request.cmd, request.timeout)
        return subprocess.CompletedProcess(request.cmd, int(failure == "exit"), b"partial", b"")

    if failure == "overflow":
        monkeypatch.setattr(apt_security, "MAX_DECOMPRESSED_BYTES", 6)
    security.runner.stream_fn = helper
    security.runner.dry_run = failure == "dry-run"
    with mutation_mode(dry_run=failure == "guard"), pytest.raises(DistroError, match="measure"):
        security._measure_index(Path("/offline/Packages.gz"), ".gz")
