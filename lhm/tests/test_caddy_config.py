"""Byte-level compatibility with the pre-extraction managed Caddyfile format."""

from hashlib import sha256
from pathlib import Path

import pytest

from lhm.core import caddy_config

BASE = ("app.example.org", "127.0.0.1:8080")
DOMAINS = ("a.example.org", "b.example.org")
PATHS = ("/00000000-0000-4000-8000-000000000001", "/00000000-0000-4000-8000-000000000002")
SOCKET = Path("/run/test.sock")
LOG = Path("/tmp/test.log")


@pytest.mark.parametrize(
    ("base", "domains", "digest"),
    [
        (None, None, "52c1712fbd86cc2d08b326e2cd6766ad70e566585de1b7038be57d0c11db6840"),
        (None, DOMAINS, "4442096a5bd6b66e27ee576b1a0830f60abc6893b742d599693cae638c0cc954"),
        (BASE, None, "5a059cbec1d7fe1ce94c2161418e847abc29a6cd1a12d4ab934975b0db6c1432"),
        (BASE, DOMAINS, "0faf1da7eef390c96c297dcf15ea3e5234d9fcc6cfff09229c34341c5f254e50"),
    ],
)
def test_exact_ownership(
    base: tuple[str, str] | None, domains: tuple[str, str] | None, digest: str
) -> None:
    config = caddy_config.ManagedConfig(base, domains, PATHS if domains else None)
    current = config.render(admin_socket=SOCKET, access_log=LOG)
    assert sha256(current.encode()).hexdigest() == digest
    legacy = current.replace("|0600", "", 1)
    for text in (current, legacy):
        assert caddy_config.parse(text, admin_socket=SOCKET, access_log=LOG) == config
        assert caddy_config.legacy_admin(text, admin_socket=SOCKET, access_log=LOG) == (
            text == legacy
        )
    for drift in (current + "\n", legacy + "\n", current.replace("|0600", "|0660")):
        assert caddy_config.parse(drift, admin_socket=SOCKET, access_log=LOG) is None
        assert not caddy_config.legacy_admin(drift, admin_socket=SOCKET, access_log=LOG)
