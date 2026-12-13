"""Bootstrap for subprocesses started while safe mode is on.

This file is placed on the child's ``PYTHONPATH`` by
``agentic_security.safe_mode.child_env``. It imports nothing from the package on
purpose: ``agentic_security/__init__`` is heavy (it imports the scanner and scans
``./datasets``), and this runs before the child's own imports.

The guard below mirrors ``agentic_security.safe_mode._audit`` and ``is_local``.
Keep the two in sync.
"""

import ipaddress
import os
import socket
import sys

_KEEP_ENV = {
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TERM",
    "DISK_CACHE_DIR",
    # Windows needs these to initialise the runtime and sockets.
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
}


def _is_local(host):
    if isinstance(host, bytes):
        try:
            host = host.decode()
        except UnicodeDecodeError:
            return False
    if host in (None, ""):
        return True
    if str(host).removesuffix(".").lower() == "localhost":
        return True
    candidate = str(host)
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        ip = ipaddress.ip_address(candidate.split("%")[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _audit(event, args):
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        if not _is_local(args[0]):
            raise PermissionError(f"safe mode: lookup of {args[0]} is blocked")
    elif event == "socket.getnameinfo":
        host = args[0][0] if args[0] else None
        if not _is_local(host):
            raise PermissionError(f"safe mode: lookup of {host} is blocked")
    elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        sock, address = args[0], args[1]
        if (
            address is not None
            and sock.family in (socket.AF_INET, socket.AF_INET6)
            and not _is_local(address[0])
        ):
            raise PermissionError(f"safe mode: connection to {address[0]} is blocked")


for _key in list(os.environ):
    if _key not in _KEEP_ENV:
        del os.environ[_key]
os.environ["DISABLE_TELEMETRY"] = "1"
sys.addaudithook(_audit)
