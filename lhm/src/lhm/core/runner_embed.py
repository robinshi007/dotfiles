"""Inline the bounded process kernel for isolated distro Python scripts."""

from pathlib import Path

from lhm.core import runner_process

_IMPORT = "from lhm.core.runner_process import StreamError, StreamRequest, run_bounded"


def embed_runner(script: str) -> str:
    if script.count(_IMPORT) != 1:
        raise ValueError("expected one bounded runner import")
    return script.replace(_IMPORT, Path(runner_process.__file__).read_text(encoding="utf-8"))
