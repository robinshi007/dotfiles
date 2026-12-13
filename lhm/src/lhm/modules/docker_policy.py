"""Plan endpoint-scoped Docker ingress restrictions from supplied local evidence only."""

import ctypes
import ipaddress
import json
import os
import re
import stat
import sys
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal, NoReturn, TypedDict, TypeGuard, cast, get_args

from lhm.core.fs_trust import open_dir
from lhm.modules.exposure import (
    Binding,
    Container,
    Docker,
    DockerPort,
    FirewallBackend,
    Inventory,
    Status,
    normalize_binding,
)

_MAX_POLICY_BYTES = 65_536
_MAX_EXPOSURE_BYTES = 1_048_576
_MAX_RULES = 64
_MAX_SOURCES = 32
_IFACE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}")
_CIDR = re.compile(r"([0-9A-Fa-f:.]{1,45})/([0-9]{1,3})")
_RULE_FIELDS = {"ingress_iface", "published_ip", "published_port", "proto", "source_cidrs"}
_PATH_FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW
_READ_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
_PROCFS = 0x9FA0
_AT_EMPTY_PATH = 0x1000
_STATX_MNT_ID = 0x1000
_FILE_SYSTEMS = {
    0xEF53,  # ext2/3/4
    0x58465342,  # XFS
    0x9123683E,  # Btrfs
    0x794C7630,  # OverlayFS
    0x01021994,  # tmpfs
}
_FAMILIES = ("ipv4", "ipv6")

type _IP = ipaddress.IPv4Address | ipaddress.IPv6Address
type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network
type _Endpoint = tuple[_IP, int, str]


class PolicyError(ValueError):
    """Invalid or untrusted policy or snapshot input."""


@dataclass(frozen=True)
class Rule:
    ingress_iface: str
    published_ip: str
    published_port: int
    proto: Literal["tcp", "udp"]
    source_cidrs: tuple[str, ...]


type Policy = tuple[Rule, ...]


class RuleReport(TypedDict):
    rule: dict[str, object]
    matched_publications: int
    status: Literal["intended_restriction", "blocked"]
    blockers: list[str]


class Plan(TypedDict):
    version: Literal[1]
    status: Literal["planned", "blocked", "no_rules"]
    dry_run: Literal[True]
    scope: str
    intended_effect: str
    unrelated_endpoints: str
    enforcement_verified: Literal[False]
    internet_reachability: Literal["unknown"]
    recommendation: str
    rules: list[RuleReport]


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise PolicyError("duplicate JSON object key")
    return fields


def _invalid_constant(_: str) -> NoReturn:
    raise PolicyError("invalid JSON constant")


def _decode(data: bytes, limit: int) -> object:
    if len(data) > limit:
        raise PolicyError("JSON input is too large")
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique_fields,
            parse_constant=_invalid_constant,
        )
    except PolicyError:
        raise
    except (ValueError, RecursionError) as exc:
        raise PolicyError("invalid UTF-8 JSON input") from exc


def _object(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _ip(value: object) -> _IP | None:
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _unicast(ip: _IP) -> bool:
    return not (
        ip.is_unspecified
        or ip.is_multicast
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None)
    )


def _sources(value: object, ip: _IP) -> tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= _MAX_SOURCES:
        raise PolicyError("expected a nonempty, bounded source_cidrs list")
    networks: list[_Network] = []
    for source in value:
        try:
            if not isinstance(source, str) or not _CIDR.fullmatch(source):
                raise ValueError
            network = ipaddress.ip_network(source)
        except ValueError:
            raise PolicyError("expected a numeric source CIDR with no host bits") from None
        if network.version != ip.version or network.prefixlen == 0:
            raise PolicyError("source CIDRs must restrict sources in the endpoint address family")
        networks.append(network)
    if len(set(networks)) != len(networks):
        raise PolicyError("source CIDRs must be distinct and must not allow all sources")
    # Every network passed the endpoint family check above.
    collapsed = (
        ipaddress.collapse_addresses(cast(list[ipaddress.IPv4Network], networks))
        if ip.version == 4
        else ipaddress.collapse_addresses(cast(list[ipaddress.IPv6Network], networks))
    )
    if any(network.prefixlen == 0 for network in collapsed):
        raise PolicyError("source CIDRs must be distinct and must not allow all sources")
    return tuple(map(str, networks))


def _port(value: object) -> TypeGuard[int]:
    return type(value) is int and 1 <= value <= 65535


def parse_policy(data: bytes) -> Policy:
    """Parse a bounded version-1 UTF-8 JSON document; perform no I/O."""
    fields = _object(_decode(data, _MAX_POLICY_BYTES))
    if fields.keys() != {"version", "rules"}:
        raise PolicyError("expected exactly version and rules")
    if type(fields["version"]) is not int or fields["version"] != 1:
        raise PolicyError("expected integer policy version 1")
    rules = fields["rules"]
    if not isinstance(rules, list) or len(rules) > _MAX_RULES:
        raise PolicyError("expected a bounded rules list")
    result: list[Rule] = []
    selectors: set[tuple[str, _IP, int, str]] = set()
    for item in rules:
        rule = _object(item)
        if rule.keys() != _RULE_FIELDS:
            raise PolicyError("unexpected or missing ingress rule fields")
        iface, ip = rule["ingress_iface"], _ip(rule["published_ip"])
        port, proto = rule["published_port"], rule["proto"]
        if not isinstance(iface, str) or not _IFACE.fullmatch(iface) or iface == "lo":
            raise PolicyError("expected a literal non-loopback ingress interface name")
        if ip is None or not _unicast(ip):
            raise PolicyError("expected a concrete non-loopback, non-link-local unicast IP")
        if not _port(port) or (proto != "tcp" and proto != "udp"):
            raise PolicyError("expected an integer published port and tcp or udp")
        proto = cast(Literal["tcp", "udp"], proto)
        selector = (iface, ip, port, proto)
        if selector in selectors:
            raise PolicyError("duplicate ingress rule selector")
        selectors.add(selector)
        result.append(Rule(iface, str(ip), port, proto, _sources(rule["source_cidrs"], ip)))
    return tuple(result)


def _trusted(info: os.stat_result) -> bool:
    return info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022


def _check_directory(_depth: int, info: os.stat_result) -> None:
    if not _trusted(info):
        raise PolicyError("untrusted JSON input directory")


def _filesystem_type(fd: int) -> int:
    if sys.platform != "linux":
        raise PolicyError("cannot verify JSON input filesystem type")
    try:
        fstatfs = ctypes.CDLL(None, use_errno=True).fstatfs
    except (AttributeError, OSError) as exc:
        raise PolicyError("cannot verify JSON input filesystem type") from exc
    fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
    fstatfs.restype = ctypes.c_int
    # Linux statfs starts with a native word f_type. The remaining aligned
    # storage is larger than the struct on both 32-bit and 64-bit Linux.
    result = (ctypes.c_long * 32)()
    if fstatfs(fd, ctypes.byref(result)) != 0:
        raise PolicyError("cannot verify JSON input filesystem type")
    return result[0] & 0xFFFFFFFF


class _Statx(ctypes.Structure):
    # The 256-byte Linux statx ABI places the result mask at 0 and mount ID at 144.
    _fields_ = (
        ("mask", ctypes.c_uint32),
        ("padding", ctypes.c_byte * 140),
        ("mount_id", ctypes.c_uint64),
        ("tail", ctypes.c_byte * 104),
    )


def _mount_id(fd: int) -> int:
    try:
        statx = ctypes.CDLL(None, use_errno=True).statx
    except (AttributeError, OSError) as exc:
        raise PolicyError("cannot verify proc descriptor mount") from exc
    statx.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p)
    statx.restype = ctypes.c_int
    result = _Statx()
    if statx(fd, b"", _AT_EMPTY_PATH, _STATX_MNT_ID, ctypes.byref(result)) != 0 or not (
        result.mask & _STATX_MNT_ID and result.mount_id
    ):
        raise PolicyError("cannot verify proc descriptor mount")
    return result.mount_id


def _reopen_pinned(fd: int, dir_flags: int) -> int:
    proc = os.open("/proc", dir_flags)
    try:
        if not _trusted(os.fstat(proc)) or _filesystem_type(proc) != _PROCFS:
            raise PolicyError("untrusted proc filesystem")
        # Follow procfs's own self link, but reject a replaced or bind-mounted fd directory.
        proc_fds = os.open("self/fd", dir_flags, dir_fd=proc)
        try:
            if not _trusted(os.fstat(proc_fds)) or _mount_id(proc) != _mount_id(proc_fds):
                raise PolicyError("untrusted proc descriptor directory")
            # Only this kernel-generated link may acquire a read-capable handle.
            return os.open(str(fd), _READ_FLAGS, dir_fd=proc_fds)
        finally:
            os.close(proc_fds)
    finally:
        os.close(proc)


def _read_input(path: Path | str, limit: int) -> bytes:
    path = Path(path).absolute()
    if path.anchor != "/" or ".." in path.parts or not path.name:
        raise PolicyError("invalid JSON input path")
    if path.parts[1] in ("proc", "sys", "dev"):
        raise PolicyError("special filesystem paths are not JSON inputs")
    path_flag = getattr(os, "O_PATH", 0)
    if sys.platform != "linux" or not path_flag:
        raise PolicyError("cannot safely open JSON input without Linux O_PATH")
    path_flags = path_flag | _PATH_FLAGS
    dir_flags = path_flags | os.O_DIRECTORY
    try:
        with ExitStack() as stack:
            root = os.open("/", dir_flags)
            stack.callback(os.close, root)
            parent, _ = stack.enter_context(
                open_dir(root, path.parts[1:-1], check=_check_directory, path_only=True)
            )
            pinned = os.open(path.name, path_flags, dir_fd=parent)
            try:
                before = os.fstat(pinned)
                if not stat.S_ISREG(before.st_mode) or not _trusted(before) or before.st_nlink != 1:
                    raise PolicyError("untrusted or non-regular JSON input file")
                if before.st_size > limit:
                    raise PolicyError("JSON input is too large")
                if _filesystem_type(pinned) not in _FILE_SYSTEMS:
                    raise PolicyError("unsupported JSON input filesystem type")
                fd = _reopen_pinned(pinned, dir_flags)
                try:
                    reopened = os.fstat(fd)
                    if (
                        not os.path.samestat(before, reopened)
                        or not stat.S_ISREG(reopened.st_mode)
                        or before.st_ctime_ns != reopened.st_ctime_ns
                    ):
                        raise PolicyError("JSON input changed during reopen")
                    with os.fdopen(fd, "rb", closefd=False) as handle:
                        data = handle.read(limit + 1)
                    if os.fstat(fd).st_ctime_ns != before.st_ctime_ns:
                        raise PolicyError("JSON input changed during read")
                    return data
                finally:
                    os.close(fd)
            finally:
                os.close(pinned)
    except PolicyError:
        raise
    except (OSError, ValueError) as exc:
        raise PolicyError("cannot safely read JSON input file") from exc


def load_policy(path: Path | str) -> Policy:
    """Read a regular, non-linked policy under root/effective-user-owned safe directories."""
    return parse_policy(_read_input(path, _MAX_POLICY_BYTES))


def _offline_port(value: object) -> tuple[DockerPort, _Endpoint | None]:
    record = _object(value)
    port, proto = record.get("container_port"), record.get("proto")
    kind, host = record.get("kind"), record.get("host")
    if (
        record.keys() != DockerPort.__required_keys__
        or not _port(port)
        or not isinstance(proto, str)
        or (proto != "tcp" and proto != "udp")
        or not isinstance(kind, str)
    ):
        raise PolicyError("invalid Docker port")
    if (kind == "exposed_only" or kind == "routing_unknown") and host is None:
        return DockerPort(container_port=port, proto=proto, kind=kind, host=None), None
    if kind == "published" and isinstance(host, dict):
        address = host.get("address")
        normalized = normalize_binding(address, host.get("port"), proto, host.get("family"))
        if normalized and normalized[0] == host and "%" not in normalized[0]["address"]:
            binding, ip = normalized
            return (
                DockerPort(container_port=port, proto=proto, kind=kind, host=binding),
                (ip, binding["port"], proto),
            )
    raise PolicyError("invalid Docker publication")


def _offline_ports(ports: list[object]) -> list[DockerPort]:
    records: list[DockerPort] = []
    published: set[_Endpoint] = set()
    kinds: dict[tuple[int, str], set[str]] = {}
    for value in ports:
        record, endpoint = _offline_port(value)
        seen = kinds.setdefault((record["container_port"], record["proto"]), set())
        kind = record["kind"]
        if seen and (kind == "exposed_only" or "exposed_only" in seen):
            raise PolicyError("conflicting Docker port records")
        if endpoint is not None:
            if endpoint in published:
                raise PolicyError("duplicate Docker publication")
            published.add(endpoint)
        elif kind == "routing_unknown" and kind in seen:
            # Empty HostPort drops the address, making dual-stack records identical.
            continue
        seen.add(kind)
        records.append(record)
    return records


def load_exposure(path: Path | str) -> Inventory:
    """Project query JSON onto bindings only; never import proof of prerequisites."""
    report = _object(_decode(_read_input(path, _MAX_EXPOSURE_BYTES), _MAX_EXPOSURE_BYTES))
    docker = _object(report.get("docker"))
    containers = docker.get("containers")
    if (
        not Inventory.__required_keys__
        <= report.keys()
        <= Inventory.__required_keys__ | {"ufw", "local_interfaces"}
        or report.get("internet_reachability") != "unknown"
        or report.get("listeners_status") not in get_args(Status)
        or not isinstance(report.get("listeners"), list)
        or any(
            not isinstance(report.get(k, {}), dict)
            for k in ("firewall", "caddy", "ufw", "local_interfaces")
        )
        or docker.keys() != Docker.__required_keys__
        or docker.get("status") not in get_args(Status)
        or docker.get("firewall_backend") not in get_args(FirewallBackend)
        or docker.get("routing") not in ("unknown", "nat_only", "routed", "mixed")
        or not isinstance(containers, list)
        or len(containers) > 32
        or (docker.get("status") in ("absent", "missing") and containers)
    ):
        raise PolicyError("invalid or unsupported exposure report")

    projected: list[Container] = []
    names: set[str] = set()
    for item in containers:
        container = _object(item)
        name, ports = container.get("name"), container.get("ports")
        mode = container.get("networking")
        if (
            container.keys() != Container.__required_keys__
            or mode not in ("host", "other", "unknown", "bridge")
            or (docker["status"] == "observed" and mode == "unknown")
            or not isinstance(ports, list)
            or len(ports) > 256
        ):
            raise PolicyError("invalid Docker container")
        if name is not None:
            if not isinstance(name, str) or not 1 <= len(name) <= 128 or name in names:
                raise PolicyError("invalid or duplicate Docker container name")
            names.add(name)
        projected.append(
            {
                "name": None,
                "networking": "host" if mode == "host" else "unknown",
                "ports": _offline_ports(ports),
            }
        )
    return {
        "listeners_status": "unknown",
        "listeners": [],
        "caddy": {},
        "firewall": {},
        "internet_reachability": "unknown",
        "docker": {
            "status": "unknown",
            "firewall_backend": "unknown",
            "routing": "unknown",
            "containers": projected,
        },
    }


def _published_host(record: DockerPort) -> Binding | None:
    host = record.get("host")
    if (
        record.get("kind") != "published"
        or not isinstance(host, dict)
        or not _port(host.get("port"))
        or host.get("proto") not in ("tcp", "udp")
        or host.get("proto") != record.get("proto")
    ):
        return None
    return host


def _publications(
    docker: Docker | None, blockers: set[str]
) -> tuple[dict[_Endpoint, list[bool]], set[tuple[str, int, str]], set[tuple[int, str]]]:
    published: dict[_Endpoint, list[bool]] = {}
    wildcard: set[tuple[str, int, str]] = set()
    mapped: set[tuple[int, str]] = set()
    containers = docker.get("containers") if isinstance(docker, dict) else None
    if not isinstance(containers, list) or len(containers) > 128:
        blockers.add("docker_inventory_unverified")
        return published, wildcard, mapped
    for container in containers:
        if not isinstance(container, dict):
            blockers.add("docker_inventory_unverified")
            continue
        mode = container.get("networking")
        if mode == "host":
            blockers.add("host_network_observed")
        elif mode not in ("bridge", "other"):
            blockers.add("network_mode_unverified")
        ports = container.get("ports")
        if not isinstance(ports, list) or len(ports) > 256:
            blockers.add("docker_inventory_unverified")
            continue
        for record in ports:
            if not isinstance(record, dict):
                blockers.add("docker_inventory_unverified")
                continue
            kind = record.get("kind")
            if kind in ("routing_unknown", "routed"):
                blockers.add("routed_or_unknown_publication")
                continue
            if not _port(record.get("container_port")) or record.get("proto") not in ("tcp", "udp"):
                blockers.add("docker_inventory_unverified")
                continue
            if kind == "exposed_only" and "host" in record and record["host"] is None:
                continue
            host = _published_host(record)
            if host is None:
                blockers.add("docker_inventory_unverified")
                continue
            port, proto = host["port"], host["proto"]
            address = host.get("address")
            family = host.get("family")
            scope = host.get("scope")
            if isinstance(address, str) and "%" in address:
                blockers.add("docker_inventory_unverified")
                continue
            # TypedDict evidence may come from JSON; verify reported family and scope
            # against the numeric address rather than trusting the supplied labels.
            normalized = normalize_binding(address, port, proto, family if address == "*" else None)
            binding, ip = normalized if normalized else (None, None)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                # Even mapped zero cannot prove which family accepts this publication.
                mapped.add((port, proto))
                continue
            consistent = (
                binding is not None and family == binding["family"] and scope == binding["scope"]
            )
            wildcard_address = address == "*" or (ip is not None and ip.is_unspecified)
            if scope == "wildcard" or wildcard_address:
                families = (binding["family"],) if binding and consistent else _FAMILIES
                wildcard.update((f, port, proto) for f in families)
                continue
            if ip is None or not consistent:
                blockers.add("docker_inventory_unverified")
                continue
            published.setdefault((ip, port, proto), []).append(mode == "bridge")
    return published, wildcard, mapped


def _interface_ips(addresses: object) -> set[_IP]:
    if not isinstance(addresses, list) or len(addresses) > 256:
        return set()
    ips: set[_IP] = set()
    for address in addresses:
        ip = _ip(address)
        if ip is None:
            return set()
        ips.add(ip)
    return ips


def _family(ip: _IP) -> Literal["ipv4", "ipv6"]:
    return "ipv4" if ip.version == 4 else "ipv6"


def _backend_blockers(firewall: dict[str, object], backend: object, family: str) -> set[str]:
    docker_user = _object(firewall.get("docker_user"))
    nft_bridges = _object(firewall.get("nft_docker_bridges"))
    blockers: set[str] = set()
    if backend == "mixed" or (
        (backend == "iptables" or any(docker_user.get(f) == "observed" for f in _FAMILIES))
        and (backend == "nftables" or any(nft_bridges.get(f) == "observed" for f in _FAMILIES))
    ):
        blockers.add("mixed_firewall_backend")
    if backend == "nftables":
        blockers.add("native_nftables_unsupported")
    elif backend not in ("iptables", "mixed"):
        blockers.add("firewall_backend_unverified")
    elif backend == "iptables" and not all(nft_bridges.get(f) == "absent" for f in _FAMILIES):
        blockers.add("exclusive_iptables_backend_unverified")
    hooks = _object(firewall.get("docker_user_forward_hook"))
    if docker_user.get(family) != "observed" or hooks.get(family) != "observed":
        blockers.add("forward_hook_unverified")
    return blockers


def plan(policy: Policy, inventory: Inventory | None = None) -> Plan:
    """Summarize parsed policy and a supplied local snapshot; never assert enforcement.

    Supplemental evidence fields are assertions from the caller, not inferred:
    local_interfaces={"status":"observed","addresses":{"interface":["IP"]}};
    docker.routing="nat_only" means bridge DNAT with no alternate routed or proxy
    path; a matched container must explicitly have networking="bridge".
    firewall.docker_user_forward_hook[family]="observed" means matching new
    forwarded traffic traverses the intended hook before any bypass, with its
    original published destination available. Chain/table existence alone is
    insufficient. No evidence is collected and no snapshot proves the restriction works.
    """
    snapshot = inventory if isinstance(inventory, dict) else None
    docker = snapshot.get("docker") if snapshot else None
    firewall = _object(snapshot.get("firewall")) if snapshot else {}
    local = _object(snapshot.get("local_interfaces")) if snapshot else {}
    interfaces = _object(local.get("addresses"))
    baseline: set[str] = set()
    if not isinstance(docker, dict):
        docker = None
    if not docker or docker.get("status") != "observed":
        baseline.add("docker_inventory_unverified")
    routing = docker.get("routing") if docker else None
    if routing in ("routed", "mixed"):
        baseline.add("non_nat_routing")
    elif routing != "nat_only":
        baseline.add("nat_only_routing_unverified")
    publications, wildcard, mapped = _publications(docker, baseline)
    backend = docker.get("firewall_backend") if docker else None
    by_family = {f: baseline | _backend_blockers(firewall, backend, f) for f in _FAMILIES}
    # JSON-compatible policy and interface addresses are strings. Convert each
    # distinct policy IP and each requested interface once for numeric comparisons.
    targets = {ip: ipaddress.ip_address(ip) for ip in {r.published_ip for r in policy}}
    local_ips = {
        iface: _interface_ips(interfaces.get(iface))
        for iface in {r.ingress_iface for r in policy}
        if local.get("status") == "observed"
    }
    rules: list[RuleReport] = []
    for rule in policy:
        ip = targets[rule.published_ip]
        family = _family(ip)
        blockers = by_family[family].copy()
        if ip not in local_ips.get(rule.ingress_iface, ()):
            blockers.add("local_interface_ip_unverified")
        matches = publications.get((ip, rule.published_port, rule.proto), [])
        if (family, rule.published_port, rule.proto) in wildcard:
            blockers.add("wildcard_publication")
        if not matches:
            blockers.add("no_exact_publication")
        if len(matches) > 1 or (rule.published_port, rule.proto) in mapped:
            blockers.add("ambiguous_publication")
        if matches and not all(matches):
            blockers.add("bridge_publication_unverified")
        rules.append(
            {
                "rule": {**asdict(rule), "source_cidrs": list(rule.source_cidrs)},
                "matched_publications": len(matches),
                "status": "blocked" if blockers else "intended_restriction",
                "blockers": sorted(blockers),
            }
        )
    status: Literal["blocked", "planned", "no_rules"] = "no_rules"
    if rules:
        status = "blocked" if any(r["blockers"] for r in rules) else "planned"
    return {
        "version": 1,
        "status": status,
        "dry_run": True,
        "scope": (
            "Only new ingress on each listed interface and exact published IP, port and protocol."
        ),
        "intended_effect": (
            "For unblocked rules, exempt the listed source CIDRs from the intended restriction "
            "and deny other new sources at that endpoint only; this is not blanket default-deny."
        ),
        "unrelated_endpoints": "Unaffected by this plan.",
        "enforcement_verified": False,
        "internet_reachability": "unknown",
        "recommendation": (
            "Prefer a loopback binding for host-only access or a specific private address "
            "for private-network access; a binding alone does not establish isolation."
        ),
        "rules": rules,
    }
