import asyncio
import ipaddress
import re
import socket

from .config import CONNECT_TIMEOUT


class InvalidDomainError(ValueError):
    pass


class UnsafeTargetError(ValueError):
    pass


LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
TLD = re.compile(r"(?:[a-z]+|xn--[a-z0-9-]+)")


def validate_domain(value: str) -> str:
    host = value.strip().lower()
    host = re.sub(r"^https?://", "", host)
    host = host.removesuffix("/").removesuffix(".")
    message = "Enter a public domain name without a path, port, or credentials."
    try:
        host = host.encode("idna").decode("ascii")
        labels = host.split(".")
        for label in labels:
            if label.startswith("xn--"):
                label.encode("ascii").decode("idna")
    except UnicodeError as exc:
        raise InvalidDomainError(message) from exc
    if (
        len(host) > 253 or len(labels) < 2
        or not all(LABEL.fullmatch(label) for label in labels)
        or not TLD.fullmatch(labels[-1])
        or host.endswith((".local", ".internal", ".localhost", ".arpa"))
    ):
        raise InvalidDomainError(message)
    return host


def is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96"):
            return False
        ip = ip.ipv4_mapped or ip.sixtofour or ip
    return ip.is_global and not (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def _resolve(host: str) -> list:
    return socket.getaddrinfo(host + ".", None, type=socket.SOCK_STREAM)


async def resolve_and_check(host: str) -> str | None:
    host = validate_domain(host)
    try:
        records = await asyncio.wait_for(asyncio.to_thread(_resolve, host), CONNECT_TIMEOUT)
    except (socket.gaierror, TimeoutError):
        return None
    addresses = [record[4][0] for record in records]
    if any(not is_public_ip(address) for address in addresses):
        raise UnsafeTargetError("The domain resolves to a non-public address.")
    return next(iter(addresses), None)
