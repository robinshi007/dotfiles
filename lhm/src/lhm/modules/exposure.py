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
from typing import Literal, NamedTuple, NotRequired, TypedDict, cast

from lhm.core.mutations import mutations_allowed
from lhm.core.runner import Runner
from lhm.modules import caddy

Status = Literal["observed", "absent", "missing", "permission_denied", "unknown"]
FirewallBackend = Literal["iptables", "nftables", "mixed", "unknown"]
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
    "if [[ $1 == systemctl ]]; then "
    f'"$@" </dev/null 2> >(/usr/bin/head -c {_MAX_BYTES + 1} >&2); '
    'else "$@" </dev/null 2>&1; fi '
    f'| /usr/bin/head -c {_MAX_BYTES + 1}; exit "${{PIPESTATUS[0]}}"',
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
    networking: Literal["host", "other", "unknown", "bridge"]
    ports: list[DockerPort]


class Docker(TypedDict):
    status: Status
    firewall_backend: FirewallBackend
    containers: list[Container]
    routing: Literal["unknown", "nat_only", "routed", "mixed"]


class LocalInterfaces(TypedDict):
    status: Status
    addresses: dict[str, list[str]]


class Inventory(TypedDict):
    local_interfaces: NotRequired[LocalInterfaces]
    listeners_status: Status
    listeners: list[Listener]
    docker: Docker
    firewall: dict[str, dict[str, Status]]
    caddy: dict[str, object]
    internet_reachability: Literal["unknown"]


def _command(runner: Runner, *args: str, deadline: float | None = None) -> tuple[Status, str]:
    timeout = 3 if deadline is None else deadline - monotonic()
    if timeout <= 0:
        return "unknown", ""
    try:
        result = runner.run([*_COMMAND, *args], timeout=timeout, check=False)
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
    if args[0] == "systemctl":
        if len(result.stderr.encode("utf-8")) > _MAX_BYTES:
            return "unknown", ""
        return "unknown", text
    return "unknown", f"{text}\n{result.stderr}"


def _port(value: str) -> int | None:
    if _PORT.fullmatch(value) and 1 <= (port := int(value)) <= 65535:
        return port
    return None


def _binding(
    address: str, raw_port: str, proto: str, family: Literal["ipv4", "ipv6"] | None = None
) -> Binding | None:
    port = _port(raw_port)
    normalized = normalize_binding(address, port, proto, family)
    return normalized[0] if normalized else None


def normalize_binding(
    address: object, port: object, proto: object, family: Literal["ipv4", "ipv6"] | None = None
) -> tuple[Binding, ipaddress.IPv4Address | ipaddress.IPv6Address] | None:
    """Keep the reported spelling alongside the numeric address used for comparisons."""
    if not isinstance(address, str) or type(port) is not int or not 1 <= port <= 65535:
        return None
    if not isinstance(proto, str) or (proto != "tcp" and proto != "udp"):
        return None
    if family not in (None, "ipv4", "ipv6"):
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
    binding = Binding(address=address, family=actual, scope=scope, proto=proto, port=port)
    return binding, ip


def _listeners(runner: Runner) -> tuple[Status, list[Listener]]:
    records: list[Listener] = []
    statuses: list[Status] = []
    families: tuple[tuple[str, Literal["ipv4", "ipv6"]], ...] = (("-4", "ipv4"), ("-6", "ipv6"))
    for flag, family in families:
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


def _engine_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate Engine JSON field")
    return fields


def _engine_constant(_: str) -> None:
    raise ValueError("invalid Engine JSON constant")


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
        # CPython 3.13 HTTPResponse only calls sock.makefile("rb") on the bounded buffer.
        with http.client.HTTPResponse(cast(socket.socket, _ResponseBuffer(data))) as response:
            response.begin()
            if response.status in (401, 403):
                return "permission_denied", None
            if response.status == 200:
                return "observed", json.loads(
                    response.read(),
                    object_pairs_hook=_engine_fields,
                    parse_constant=_engine_constant,
                )
    except PermissionError:
        return "permission_denied", None
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ECONNREFUSED):
            return "absent", None
    except (http.client.HTTPException, ValueError, RecursionError):
        pass
    return "unknown", None


def _unit_fields(output: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in {"LoadState", "ActiveState", "SubState", "MainPID", "InvocationID"}:
            if key in fields:
                return {}
            fields[key] = value
    return fields


class _EngineIdentity(NamedTuple):
    device: int
    inode: int
    socket_unit: tuple[str, str, str]
    pid: str
    invocation: str


def _docker_ready(runner: Runner, deadline: float) -> tuple[Status, _EngineIdentity | None]:
    if monotonic() >= deadline:
        return "unknown", None
    try:
        metadata = _DOCKER_SOCKET.lstat()
    except FileNotFoundError:
        return "absent", None
    except PermissionError:
        return "permission_denied", None
    except OSError:
        return "unknown", None
    if (
        not stat.S_ISSOCK(metadata.st_mode)
        or metadata.st_uid != 0
        or type(metadata.st_dev) is not int
        or type(metadata.st_ino) is not int
        or metadata.st_dev < 0
        or metadata.st_ino <= 0
    ):
        return "unknown", None

    status, output = _command(
        runner,
        "systemctl",
        "show",
        "--property=LoadState,ActiveState,SubState",
        "docker.socket",
        deadline=deadline,
    )
    fields = _unit_fields(output)
    load = fields.get("LoadState", "")
    active = fields.get("ActiveState", "")
    sub = fields.get("SubState", "")
    if status in {"permission_denied", "missing"}:
        return status, None
    if status == "observed" and (load, active) == ("loaded", "active"):
        if sub not in {"running", "listening"}:
            return "unknown", None
        # Both substates describe the same active socket during normal use.
        sub = "ready"
    elif not (
        active in {"inactive", "failed"}
        and (load == "not-found" or (status == "observed" and load in {"masked", "loaded"}))
    ):
        return "unknown", None

    # Check the service last. Exit before connect can still cause socket activation.
    status, output = _command(
        runner,
        "systemctl",
        "show",
        "--property=LoadState,ActiveState,SubState,MainPID,InvocationID",
        "docker.service",
        deadline=deadline,
    )
    fields = _unit_fields(output)
    if status != "observed":
        return status, None
    if fields.get("LoadState") != "loaded":
        return "unknown", None
    if fields.get("ActiveState") in {"inactive", "failed"}:
        return "absent", None
    pid = fields.get("MainPID", "")
    invocation = fields.get("InvocationID", "")
    if (
        fields.get("ActiveState") != "active"
        or fields.get("SubState") != "running"
        or not re.fullmatch(r"[1-9][0-9]{0,6}", pid)
        or int(pid) >= 4_194_304  # Linux pid_max is exclusive.
        or not re.fullmatch(r"[0-9a-f]{32}", invocation)
        or invocation == "0" * 32
    ):
        return "unknown", None
    return "observed", _EngineIdentity(
        metadata.st_dev, metadata.st_ino, (load, active, sub), pid, invocation
    )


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
    deadline = monotonic() + 3.0
    identity: _EngineIdentity | None = None

    def ready() -> bool:
        nonlocal identity
        status, current = _docker_ready(runner, deadline)
        if status == "permission_denied":
            result["status"] = status
            return False
        if monotonic() >= deadline:
            return False
        if status != "observed" or current is None:
            if identity is None and status in {"absent", "missing"}:
                result["status"] = status
            return False
        if identity is None:
            identity = current
        return current == identity

    def get(path: str) -> object:
        if not ready():
            return None
        status, value = _docker_json(path, deadline)
        if status == "permission_denied":
            result["status"] = status
        return value if status == "observed" and monotonic() < deadline else None

    info = get("/info")
    if not isinstance(info, dict):
        return result
    backend = _firewall_backend(info)
    containers = get("/containers/json")
    if not isinstance(containers, list) or len(containers) > _MAX_CONTAINERS:
        return result
    records: list[Container] = []
    for summary in containers:
        cid = summary.get("Id") if isinstance(summary, dict) else None
        if not isinstance(cid, str) or _ID.fullmatch(cid) is None:
            return result
        detail = get(f"/containers/{cid}/json")
        if not isinstance(detail, dict):
            return result
        # Never retain or emit the full response; inspect includes container environment.
        name = detail.get("Name")
        name = name.removeprefix("/") if isinstance(name, str) else ""
        config = detail.get("HostConfig")
        mode = config.get("NetworkMode") if isinstance(config, dict) else None
        networking = (
            "host" if mode == "host" else "other" if isinstance(mode, str) and mode else "unknown"
        )
        complete, ports = _docker_ports(detail.get("NetworkSettings"))
        if networking == "unknown" or (networking != "host" and not complete):
            return result
        records.append(
            {
                "name": name if _NAME.fullmatch(name) else None,
                "networking": networking,
                "ports": ports,
            }
        )
    if ready():
        result["status"] = "observed"
        result["firewall_backend"] = backend
        result["containers"] = records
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
        caddy_state = (
            {}
            if runner.dry_run or not mutations_allowed()
            else caddy.inspect(runner, probe_package=False)
        )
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
