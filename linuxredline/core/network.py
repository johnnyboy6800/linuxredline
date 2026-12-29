"""Network connection enumeration and local interface information."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Iterable

import psutil

from .logger import logger
from .models import ConnectionInfo

_PROTOCOL = {socket.SOCK_STREAM: "TCP", socket.SOCK_DGRAM: "UDP", socket.SOCK_RAW: "RAW"}


def _addr_text(addr: tuple) -> str:
    if not addr:
        return ":0"
    ip = str(addr[0])
    port = int(addr[1]) if len(addr) > 1 and addr[1] is not None else 0
    return f"{ip}:{port}"


def _family_text(addr_family: int) -> str:
    try:
        if addr_family == socket.AF_INET6:
            return "IPv6"
        if addr_family == socket.AF_INET:
            return "IPv4"
    except (TypeError, ValueError):
        pass
    return "other"


def _protocol_text(kind: int) -> str:
    return _PROTOCOL.get(kind, "OTHER")


def connection_from_psutil(connection, names: dict[int, str] | None = None) -> ConnectionInfo:
    names = names or {}
    pid = connection.pid
    return ConnectionInfo(
        family=_family_text(connection.family),
        protocol=_protocol_text(connection.type),
        local_address=_addr_text(connection.laddr),
        remote_address=_addr_text(connection.raddr),
        status=connection.status or "NONE",
        pid=pid,
        process_name=names.get(pid, "") if pid is not None else "",
        uid=getattr(connection, "uid", None),
    )


def _process_names() -> dict[int, str]:
    names: dict[int, str] = {}
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            names[proc.info["pid"]] = proc.info["name"] or ""
    except (psutil.Error, KeyError):
        pass
    return names


def collect_connections() -> list[ConnectionInfo]:
    names = _process_names()
    result: list[ConnectionInfo] = []
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, psutil.Error) as exc:
        raise RuntimeError(f"Could not read network connections: {exc}") from exc
    for connection in connections:
        try:
            result.append(connection_from_psutil(connection, names))
        except (AttributeError, TypeError, ValueError):
            continue
    result.sort(
        key=lambda c: (
            c.protocol,
            c.pid if c.pid is not None else -1,
            c.remote_address,
            c.local_address,
        )
    )
    return result


def collect_connections_privileged() -> list[ConnectionInfo]:
    """Collect connections system-wide with ``ss`` through ``pkexec``.

    Non-root users can see other users' sockets only with elevated privileges.
    The call is best effort: when ``pkexec`` is unavailable or the user
    cancels the authentication dialog, an empty list is returned so the UI can
    show its normal empty state instead of crashing.
    """

    from .env import PrivilegeManager  # local import: env builds Config at import time

    try:
        result = PrivilegeManager.run_privileged(["ss", "-tunap"])
    except Exception as exc:  # pkexec missing, cancelled, or not permitted
        logger.warning(f"Privileged network scan unavailable: {exc}")
        return []

    lines = (result.stdout or "").strip().splitlines()
    if len(lines) < 2:
        return []

    names = _process_names()
    connections: list[ConnectionInfo] = []
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        try:
            netid, state, local_addr, peer_addr = parts[0], parts[1], parts[4], parts[5]
            process_info = " ".join(parts[6:])
            match = re.search(r"pid=(\d+)", process_info)
            pid = int(match.group(1)) if match else None
            family = "IPv6" if ":" in local_addr else "IPv4"
            # `ss` reports the netid in lowercase (tcp/udp).
            protocol = "TCP" if netid.lower() == "tcp" else "UDP" if netid.lower() == "udp" else "OTHER"
            connections.append(
                ConnectionInfo(
                    family=family,
                    protocol=protocol,
                    local_address=local_addr,
                    remote_address=peer_addr,
                    status=state,
                    pid=pid,
                    process_name=names.get(pid, "") if pid is not None else "",
                    uid=None,
                )
            )
        except (ValueError, IndexError):
            continue

    connections.sort(
        key=lambda c: (
            c.protocol,
            c.pid if c.pid is not None else -1,
            c.remote_address,
            c.local_address,
        )
    )
    return connections


def external_connections(connections: Iterable[ConnectionInfo]) -> list[ConnectionInfo]:
    return [connection for connection in connections if connection.is_external]


def listening_connections(connections: Iterable[ConnectionInfo]) -> list[ConnectionInfo]:
    return [connection for connection in connections if connection.status == "LISTEN"]


def local_ips() -> list[dict[str, str | bool]]:
    """Return interface addresses without requiring root privileges."""
    result: list[dict[str, str | bool]] = []
    try:
        interfaces = psutil.net_if_addrs()
    except psutil.Error:
        return result
    for name, addresses in interfaces.items():
        for address in addresses:
            kind = getattr(address, "family", None)
            try:
                family = "IPv6" if kind == socket.AF_INET6 else "IPv4" if kind == socket.AF_INET else "other"
            except Exception:
                family = "other"
            if family == "other":  # link-layer (MAC) entries are not IP addresses
                continue
            ip = str(address.address)
            result.append(
                {
                    "interface": name,
                    "address": ip,
                    "family": family,
                    "loopback": ip.startswith("127.") or ip == "::1",
                }
            )
    return result


def format_bytes(value: int) -> str:
    value = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} TB"


def is_private_or_local(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return not address.is_global