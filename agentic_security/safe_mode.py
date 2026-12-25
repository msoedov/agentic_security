import ipaddress
import os
import shutil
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
    "AGENTIC_SAFE_SANDBOX",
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


# Modules that reach the network outside the in-process audit hook: garak and
# inspect_ai launch subprocesses, and audio generation (gTTS) calls out directly.
NETWORK_MODULES = frozenset({"garak", "inspect_ai", "audio"})


def require_network_allowed(module: str) -> None:
    """Raise SafeModeError when a network-capable module runs in safe mode."""
    if is_enabled() and module in NETWORK_MODULES:
        raise SafeModeError(
            f"safe mode: the {module} module needs outbound network and is disabled; "
            "run without --safe to use it"
        )


BOOTSTRAP_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "_safe_bootstrap"
)
SANDBOX_ENV = "AGENTIC_SAFE_SANDBOX"


def child_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for a child process.

    When safe mode is on, the bootstrap directory is prepended to ``PYTHONPATH`` so
    a Python child imports ``sitecustomize`` and enables the same guard.
    """
    base = dict(os.environ if env is None else env)
    if is_enabled():
        existing = base.get("PYTHONPATH", "")
        base["PYTHONPATH"] = BOOTSTRAP_DIR + (os.pathsep + existing if existing else "")
    return base


def sandbox_prefix() -> list[str]:
    """Network-namespace wrapper for allowed modules, when explicitly opted in.

    Off by default: it needs Linux, ``unshare``, and ``AGENTIC_SAFE_SANDBOX=1``.
    """
    if not is_enabled():
        return []
    if os.getenv(SANDBOX_ENV) != "1" or sys.platform != "linux":
        return []
    unshare = shutil.which("unshare")
    return [unshare, "-n", "--"] if unshare else []


def prepare_subprocess(
    module: str, cmd: list[str], env: dict[str, str] | None = None
) -> tuple[list[str], dict[str, str]]:
    """Return ``(cmd, env)`` for a module subprocess with safe mode applied.

    Refuses network modules, adds the child bootstrap on ``PYTHONPATH``, and wraps
    the command in a network namespace on Linux when ``AGENTIC_SAFE_SANDBOX=1``.
    """
    require_network_allowed(module)
    return sandbox_prefix() + list(cmd), child_env(env)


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
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        if not is_allowed(args[0]):
            raise SafeModeError(
                f"safe mode: lookup of {_decode_host(args[0])} is blocked"
            )
    elif event == "socket.getnameinfo":
        host = args[0][0] if args[0] else None
        if not is_local(host):
            raise SafeModeError(f"safe mode: lookup of {_decode_host(host)} is blocked")
    elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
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
