"""Fixed HTTP probes; run only by the gated runner inside lhm-client."""

import sys
from http.client import HTTPConnection

ALLOW, DENY = "192.0.2.2", "192.0.2.3"


def connection(source: str, port: int = 18080) -> HTTPConnection:
    return HTTPConnection("192.0.2.1", port, timeout=2, source_address=(source, 0))


def request(client: HTTPConnection) -> None:
    client.request("GET", "/")
    response = client.getresponse()
    if response.status != 200 or response.read(4) not in (b"ok", b"ok\n"):
        raise RuntimeError("unexpected response")


def fresh(source: str, port: int = 18080) -> None:
    client = connection(source, port)
    try:
        request(client)
    finally:
        client.close()


def checkpoint() -> None:
    print("ok", flush=True)
    if sys.stdin.readline() != "next\n":
        raise RuntimeError("runner disconnected")


def main() -> None:
    fresh(ALLOW)
    fresh(DENY)
    fresh(DENY, 18081)
    existing = connection(DENY)
    try:
        request(existing)
        original = existing.sock
        checkpoint()
        fresh(ALLOW)
        fresh(DENY, 18081)
        if original is None or existing.sock is not original:
            raise RuntimeError("missing persistent connection")
        request(existing)
        if existing.sock is not original:
            raise RuntimeError("connection replaced")
        blocked = connection(DENY)
        try:
            blocked.connect()
        except TimeoutError:
            pass
        else:
            raise RuntimeError("denied TCP connection succeeded")
        finally:
            blocked.close()
        checkpoint()
    finally:
        existing.close()
    fresh(ALLOW)
    fresh(DENY)
