import tomllib
from pathlib import Path

import pytest
from packaging.specifiers import SpecifierSet


@pytest.mark.parametrize(
    ("version", "supported"),
    [
        ("3.12.9", False),
        ("3.13.0rc1", True),
        ("3.13.0", True),
        ("3.13.99", True),
        ("3.14.0a1", False),
        ("3.14.0", False),
    ],
)
def test_supported_python_versions(version: str, supported: bool) -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    with pyproject.open("rb") as file:
        requires_python = tomllib.load(file)["project"]["requires-python"]

    assert SpecifierSet(requires_python).contains(version, prereleases=True) is supported
