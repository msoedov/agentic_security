import ipaddress
import os
import socket
import sys

from agentic_security.primitives import Settings

# Non-secret variables the runtime itself needs (locale, temp dir, cache dirs).
KEEP_ENV = {
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TERM",
    "DISK_CACHE_DIR",
}


class SafeModeError(PermissionError):
    pass


def is_local(host: str | bytes | None) -> bool:
    if isinstance(host, bytes):
        host = host.decode()
    if host in (None, "", "localhost"):
        return True
    try:
        ip = ipaddress.ip_address(str(host).split("%")[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _audit(event: str, args: tuple):
    if event == "socket.getaddrinfo" and not is_local(args[0]):
        host = args[0].decode() if isinstance(args[0], bytes) else args[0]
        raise SafeModeError(f"safe mode: lookup of {host} is blocked")
    if event in ("socket.connect", "socket.sendto"):
        sock, address = args[0], args[1]
        if sock.family in (socket.AF_INET, socket.AF_INET6) and not is_local(
            address[0]
        ):
            raise SafeModeError(f"safe mode: connection to {address[0]} is blocked")


def enable():
    """Drop env vars outside KEEP_ENV and block non-loopback network for this process."""
    for key in list(os.environ):
        if key not in KEEP_ENV:
            del os.environ[key]
    os.environ["DISABLE_TELEMETRY"] = "1"
    Settings.DISABLE_TELEMETRY = True
    sys.addaudithook(_audit)
