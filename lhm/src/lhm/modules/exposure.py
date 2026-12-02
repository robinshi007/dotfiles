"""Local evidence only: a bind, publication or firewall object is not reachability."""

import errno
import http.client
import io
import ipaddress
import json
import re
import socket
import stat
from pathlib import Path
from time import monotonic
from typing import Literal, TypedDict

from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.modules import caddy

Status = Literal["observed", "absent", "missing", "permission_denied", "unknown"]
FirewallBackend = Literal["iptables", "nftables", "unknown"]
_MAX_BYTES = 256 * 1024
_MAX_CONTAINERS = 32
_DOCKER_SOCKET = Path("/run/docker.sock")
_PORT = re.compile(r"[0-9]{1,5}")
_ID = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
_ZONE = re.compile(r"[\w.-]{1,15}", re.ASCII)
_COMMAND = [
    "/usr/bin/env",
    "-i",
    "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL=C",
    "/bin/bash",
    "--noprofile",
    "--norc",
    "-c",
    f'"$@" </dev/null 2>&1 | /usr/bin/head -c {_MAX_BYTES + 1}; exit "${{PIPESTATUS[0]}}"',
    "lhm-exposure",
]


class Binding(TypedDict):
    address: str
    family: Literal["ipv4", "ipv6"]
    scope: Literal["wildcard", "loopback", "link_local", "non_loopback"]
    proto: Literal["tcp", "udp"]
    port: int


class Listener(Binding):
    state: str
    process: str | None
    process_status: Literal["observed", "unknown"]


class DockerPort(TypedDict):
    container_port: int
    proto: Literal["tcp", "udp"]
    kind: Literal["published", "exposed_only", "routing_unknown"]
    host: Binding | None


class Container(TypedDict):
    name: str | None
    networking: Literal["host", "other", "unknown"]
    ports: list[DockerPort]


class Docker(TypedDict):
    status: Status
    firewall_backend: FirewallBackend
    containers: list[Container]
    routing: Literal["unknown"]


class Inventory(TypedDict):
    listeners_status: Status
    listeners: list[Listener]
    docker: Docker
    firewall: dict[str, dict[str, Status]]
    caddy: dict[str, object]
    internet_reachability: Literal["unknown"]


def _command(runner: Runner, *args: str) -> tuple[Status, str]:
    try:
        result = runner.run([*_COMMAND, *args], timeout=3, check=False)
    except PermissionError:
        return "permission_denied", ""
    except (OSError, UnicodeError):
        return "unknown", ""
    text = result.stdout
    if len(text.encode("utf-8")) > _MAX_BYTES:
        return "unknown", ""
    if result.ok:
        return "observed", text
    if result.returncode == 127:
        return "missing", ""
    error = f"{text}\n{result.stderr}".lower()
    if "permission denied" in error or "operation not permitted" in error:
        return "permission_denied", ""
    return "unknown", f"{text}\n{result.stderr}"


def _port(value: str) -> int | None:
    if _PORT.fullmatch(value) and 1 <= (port := int(value)) <= 65535:
        return port
    return None


def _binding(
    address: str, raw_port: str, proto: str, family: Literal["ipv4", "ipv6"] | None = None
) -> Binding | None:
    port = _port(raw_port)
    if port is None or proto not in ("tcp", "udp"):
        return None
    if address == "*" and family is not None:
        ip = ipaddress.ip_address("0.0.0.0" if family == "ipv4" else "::")
    else:
        bracketed = address.startswith("[") and address.endswith("]")
        host = address[1:-1] if bracketed else address
        numeric, zone, interface = host.partition("%")
        if len(numeric) > 45 or (zone and not _ZONE.fullmatch(interface)):
            return None
        try:
            ip = ipaddress.ip_address(numeric)
        except ValueError:
            return None
        if bracketed and ip.version != 6:
            return None
    actual = "ipv4" if ip.version == 4 else "ipv6"
    if family is not None and actual != family:
        return None
    scoped = ip.ipv4_mapped or ip if isinstance(ip, ipaddress.IPv6Address) else ip
    if ip.is_unspecified:
        scope = "wildcard"
    elif scoped.is_loopback:
        scope = "loopback"
    elif scoped.is_link_local:
        scope = "link_local"
    else:
        scope = "non_loopback"
    return {"address": address, "family": actual, "scope": scope, "proto": proto, "port": port}


def _listeners(runner: Runner) -> tuple[Status, list[Listener]]:
    records: list[Listener] = []
    statuses: list[Status] = []
    for flag, family in (("-4", "ipv4"), ("-6", "ipv6")):
        status, output = _command(runner, "ss", "-H", "-O", "-tulpn", flag)
        if status == "observed":
            for line in output.splitlines():
                fields = line.split(maxsplit=6)
                if not fields:
                    continue
                if len(fields) < 6:
                    status = "unknown"
                    continue
                proto, state, _, _, local, _ = fields[:6]
                address, _, port = local.rpartition(":")
                bound = _binding(address, port, proto, family)
                if bound is None or (proto, state) not in {("tcp", "LISTEN"), ("udp", "UNCONN")}:
                    status = "unknown"
                    continue
                owner = fields[6] if len(fields) == 7 else None
                # ss only supplies names and numeric IDs, never the process command line.
                process = (
                    owner
                    if owner and owner.startswith("users:((") and owner.isprintable()
                    else None
                )
                records.append(
                    {
                        **bound,
                        "state": state,
                        "process": process,
                        "process_status": "observed" if process else "unknown",
                    }
                )
        statuses.append(status)
    return (statuses[0] if statuses[0] == statuses[1] else "unknown"), records


class _ResponseBuffer:
    def __init__(self, data: bytearray) -> None:
        self.data = data

    def makefile(self, _mode: str) -> io.BytesIO:
        return io.BytesIO(self.data)


def _docker_json(path: str, deadline: float) -> tuple[Status, object]:
    """Read a bounded Engine GET directly; no Docker CLI, environment or plugins."""

    def remaining() -> float:
        budget = deadline - monotonic()
        if budget <= 0:
            raise TimeoutError
        return budget

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(remaining())
            conn.connect(str(_DOCKER_SOCKET))
            conn.settimeout(remaining())
            conn.sendall(f"GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode("ascii"))
            data = bytearray()
            while len(data) <= _MAX_BYTES:
                conn.settimeout(remaining())
                chunk = conn.recv(min(16384, _MAX_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
        if len(data) > _MAX_BYTES:
            return "unknown", None
        with http.client.HTTPResponse(_ResponseBuffer(data)) as response:
            response.begin()
            if response.status in (401, 403):
                return "permission_denied", None
            if response.status == 200:
                return "observed", json.loads(response.read())
    except PermissionError:
        return "permission_denied", None
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ECONNREFUSED):
            return "absent", None
    except (http.client.HTTPException, ValueError, RecursionError):
        pass
    return "unknown", None


def _docker_ready(runner: Runner) -> Status:
    try:
        metadata = _DOCKER_SOCKET.lstat()
    except FileNotFoundError:
        return "absent"
    except PermissionError:
        return "permission_denied"
    except OSError:
        return "unknown"
    if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != 0:
        return "unknown"

    # Never connect to a potentially activating socket, even when its service
    # appears active: it can exit between observation and the Engine GET.
    status, output = _command(
        runner, "systemctl", "show", "--property=LoadState,ActiveState,MainPID", "docker.service"
    )
    fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if status != "observed" and not (
        status == "unknown" and fields.get("LoadState") == "not-found"
    ):
        return "permission_denied" if status == "permission_denied" else "unknown"
    if fields.get("LoadState") == "loaded":
        if fields.get("ActiveState") in {"inactive", "failed"}:
            return "absent"
        if fields.get("ActiveState") != "active" or not re.fullmatch(
            r"[1-9][0-9]{0,9}", fields.get("MainPID", "")
        ):
            return "unknown"
    elif fields.get("LoadState") != "not-found":
        return "unknown"
    status, output = _command(
        runner, "systemctl", "show", "--property=LoadState,ActiveState", "docker.socket"
    )
    fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if fields.get("ActiveState") in {"inactive", "failed"} and (
        (status == "observed" and fields.get("LoadState") in {"masked", "loaded"})
        or (status in {"observed", "unknown"} and fields.get("LoadState") == "not-found")
    ):
        return "observed"
    return "permission_denied" if status == "permission_denied" else "unknown"


def _docker_ports(network: object) -> tuple[bool, list[DockerPort]]:
    ports: list[DockerPort] = []
    data = network.get("Ports") if isinstance(network, dict) else None
    if not isinstance(data, dict):
        return False, ports
    complete = True
    for endpoint, bindings in data.items():
        raw_port, _, proto = endpoint.partition("/")
        port = _port(raw_port)
        if port is None:
            complete = False
            continue
        if proto not in ("tcp", "udp"):
            continue
        if bindings is None:
            ports.append(
                {"container_port": port, "proto": proto, "kind": "exposed_only", "host": None}
            )
        elif isinstance(bindings, list) and bindings:
            for binding in bindings:
                address = binding.get("HostIp") if isinstance(binding, dict) else None
                host_port = binding.get("HostPort") if isinstance(binding, dict) else None
                if not isinstance(address, str) or not isinstance(host_port, str):
                    complete = False
                    continue
                host = _binding(address, host_port, proto)
                if host is None and host_port != "":
                    complete = False
                    continue
                ports.append(
                    {
                        "container_port": port,
                        "proto": proto,
                        "kind": "published" if host else "routing_unknown",
                        "host": host,
                    }
                )
        else:
            complete = False
    return complete, ports


def _firewall_backend(info: object) -> FirewallBackend:
    # Engine API >= 1.49 reports a FirewallInfo object, not a driver string.
    backend = info.get("FirewallBackend") if isinstance(info, dict) else None
    if not isinstance(backend, dict):
        return "unknown"
    pairs = backend.get("Info", [])
    if not isinstance(pairs, list) or any(
        not isinstance(pair, list)
        or len(pair) != 2
        or not all(isinstance(item, str) for item in pair)
        for pair in pairs
    ):
        return "unknown"
    driver = backend.get("Driver")
    if driver in ("iptables", "iptables+firewalld"):
        return "iptables"
    if driver == "nftables":
        return "nftables"
    return "unknown"


def _docker(runner: Runner) -> Docker:
    result: Docker = {
        "status": "unknown",
        "firewall_backend": "unknown",
        "containers": [],
        "routing": "unknown",
    }
    if runner.dry_run or not mutations_allowed():
        return result
    result["status"] = _docker_ready(runner)
    if result["status"] != "observed":
        return result
    deadline = monotonic() + 3.0
    status, info = _docker_json("/info", deadline)
    if status == "observed":
        result["firewall_backend"] = _firewall_backend(info)
    status, containers = _docker_json("/containers/json", deadline)
    if status != "observed" or not isinstance(containers, list):
        result["status"] = status if status != "observed" else "unknown"
        return result
    if len(containers) > _MAX_CONTAINERS:
        result["status"] = "unknown"
    for summary in containers[:_MAX_CONTAINERS]:
        cid = summary.get("Id") if isinstance(summary, dict) else None
        if not isinstance(cid, str) or _ID.fullmatch(cid) is None:
            result["status"] = "unknown"
            continue
        status, detail = _docker_json(f"/containers/{cid}/json", deadline)
        if status != "observed" or not isinstance(detail, dict):
            if status == "permission_denied" or result["status"] != "permission_denied":
                result["status"] = (
                    "permission_denied" if status == "permission_denied" else "unknown"
                )
            if monotonic() >= deadline:
                break
            continue
        # Never retain or emit the full response; inspect includes container environment.
        name = detail.get("Name")
        name = name.removeprefix("/") if isinstance(name, str) else ""
        config = detail.get("HostConfig")
        mode = config.get("NetworkMode") if isinstance(config, dict) else None
        networking = (
            "host" if mode == "host" else "other" if isinstance(mode, str) and mode else "unknown"
        )
        complete, ports = _docker_ports(detail.get("NetworkSettings"))
        if result["status"] != "permission_denied" and (
            networking == "unknown" or (networking != "host" and not complete)
        ):
            result["status"] = "unknown"
        result["containers"].append(
            {
                "name": name if _NAME.fullmatch(name) else None,
                "networking": networking,
                "ports": ports,
            }
        )
    return result


def _firewall(runner: Runner) -> dict[str, dict[str, Status]]:
    docker_user: dict[str, Status] = {}
    for family, tool in (("ipv4", "iptables"), ("ipv6", "ip6tables")):
        status, output = _command(runner, tool, "-w", "1", "-t", "filter", "-S", "DOCKER-USER")
        if status == "observed" and "-N DOCKER-USER" not in output.splitlines():
            status = "unknown"
        elif status == "unknown" and "No chain/target/match by that name" in output:
            status = "absent"
        docker_user[family] = status
    status, output = _command(runner, "nft", "list", "tables")
    tables = set(output.splitlines())
    if status == "observed" and any(not line.startswith("table ") for line in tables):
        status = "unknown"
    native_tables: dict[str, Status] = {}
    for family, nft_family in (("ipv4", "ip"), ("ipv6", "ip6")):
        native_tables[family] = (
            ("observed" if f"table {nft_family} docker-bridges" in tables else "absent")
            if status == "observed"
            else status
        )
    return {"docker_user": docker_user, "nft_docker_bridges": native_tables}


def _upstream_publications(upstream: object, docker: Docker) -> list[dict[str, object]]:
    if not isinstance(upstream, str):
        return []
    address, _, raw_port = upstream.rpartition(":")
    target = _binding(address, raw_port, "tcp")
    if target is None or target["scope"] != "loopback":
        return []
    matches: list[dict[str, object]] = []
    for container in docker["containers"]:
        for port in container["ports"]:
            host = port["host"]
            if (
                host is not None
                and host["proto"] == "tcp"
                and host["port"] == target["port"]
                and host["address"] == address.strip("[]")
            ):
                matches.append({"container": container["name"], **port})
    return matches


def inventory(runner: Runner) -> Inventory:
    """Return additive evidence for the ports/firewall queries, with no external probes."""
    status, listeners = _listeners(runner)
    try:
        caddy_state = caddy.inspect(runner, probe_package=False)
    except (OSError, ValueError):
        caddy_state = {}
    docker = _docker(runner)
    return {
        "listeners_status": status,
        "listeners": listeners,
        "docker": docker,
        "firewall": _firewall(runner),
        "caddy": {
            "managed": caddy_state.get("managed"),
            "active": caddy_state.get("active"),
            "site": caddy_state.get("site"),
            "upstream": caddy_state.get("upstream"),
            "upstream_publications": _upstream_publications(caddy_state.get("upstream"), docker),
            "process_listeners": [
                listener
                for listener in listeners
                if re.search(r'\("caddy",pid=[0-9]+,fd=[0-9]+\)', listener["process"] or "")
            ],
        },
        "internet_reachability": "unknown",
    }
