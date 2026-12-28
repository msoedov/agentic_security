import ipaddress
import os
import socket
import sys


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
    # Windows: sockets and TLS need the first, the home directory the second.
    # os.environ has upper-case names there.
    "SYSTEMROOT",
    "USERPROFILE",
}


# Public hosts safe mode still reaches: dataset downloads and UI fonts.
ALLOWED_HOSTS = {"fonts.googleapis.com", "fonts.gstatic.com", "fonts.cdnfonts.com"}
# Hugging Face serves files from several subdomains of these.
ALLOWED_DOMAINS = ("huggingface.co", "hf.co")

# Never send a saved token, and keep downloads on Python sockets (hf-xet is
# native code the audit hook cannot see).
HF_SETTINGS = (
    "HF_HUB_DISABLE_IMPLICIT_TOKEN",
    "HF_HUB_DISABLE_XET",
    "HF_HUB_DISABLE_TELEMETRY",
)


class SafeModeError(PermissionError):
    pass


_enabled = False
# Addresses that allowed hosts resolved to; connect() only sees the address.
_allowed_ips: set[str] = set()


def is_enabled() -> bool:
    """Return True once safe mode has been enabled in this process."""
    return _enabled


def _decode_host(host: str | bytes | None) -> str | None:
    if isinstance(host, bytes):
        return host.decode(errors="replace")
    return host


def is_local(host: str | bytes | None) -> bool:
    if isinstance(host, bytes):
        try:
            host = host.decode()
        except UnicodeDecodeError:
            return False
    if host in (None, ""):
        return True
    if host.removesuffix(".").lower() == "localhost":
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


def is_allowed(host: str | bytes | None) -> bool:
    """Loopback, or one of the public hosts safe mode lets through."""
    if is_local(host):
        return True
    name = _decode_host(host).removesuffix(".").lower()
    return name in ALLOWED_HOSTS or any(
        name == domain or name.endswith(f".{domain}") for domain in ALLOWED_DOMAINS
    )


def _track_allowed_addresses():
    resolve = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        results = resolve(host, *args, **kwargs)
        if not is_local(host) and is_allowed(host):
            _allowed_ips.update(result[4][0] for result in results)
        return results

    socket.getaddrinfo = getaddrinfo


def _configure_hugging_face():
    for name in HF_SETTINGS:
        os.environ[name] = "1"
    # huggingface_hub reads these once, at import.
    if constants := sys.modules.get("huggingface_hub.constants"):
        for name in HF_SETTINGS:
            setattr(constants, name, True)


def _audit(event: str, args: tuple):
    match event:
        case "socket.getaddrinfo" | "socket.gethostbyname" | "socket.gethostbyaddr":
            if not is_allowed(args[0]):
                raise SafeModeError(
                    f"safe mode: lookup of {_decode_host(args[0])} is blocked"
                )
        case "socket.getnameinfo":
            host = args[0][0] if args[0] else None
            if not is_local(host):
                raise SafeModeError(
                    f"safe mode: lookup of {_decode_host(host)} is blocked"
                )
        case "socket.connect" | "socket.sendto" | "socket.sendmsg":
            sock, address = args[0], args[1]
            if (
                address is not None
                and sock.family in (socket.AF_INET, socket.AF_INET6)
                and not is_local(address[0])
                and address[0] not in _allowed_ips
            ):
                raise SafeModeError(f"safe mode: connection to {address[0]} is blocked")


def enable():
    """Drop env vars outside KEEP_ENV and limit the network for this process."""
    global _enabled
    if _enabled:
        return
    _enabled = True
    for key in list(os.environ):
        if key not in KEEP_ENV:
            del os.environ[key]
    _configure_hugging_face()
    _track_allowed_addresses()
    sys.addaudithook(_audit)
