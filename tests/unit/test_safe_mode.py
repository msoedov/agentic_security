import json
import os
import subprocess
import sys

import pytest

from agentic_security.safe_mode import HF_SETTINGS, KEEP_ENV, is_allowed, is_local


@pytest.mark.parametrize(
    "host,local",
    [
        ("127.0.0.1", True),
        ("127.5.5.5", True),
        ("::1", True),
        ("[::1]", True),
        ("::ffff:127.0.0.1", True),
        ("[::ffff:127.0.0.1]", True),
        ("[::1", False),
        ("::1]", False),
        ("localhost", True),
        ("LOCALHOST", True),
        ("localhost.", True),
        ("LOCALHOST.", True),
        (b"localhost", True),
        (None, True),
        (".", False),
        (b"\xff", False),
        ("10.0.0.1", False),
        ("8.8.8.8", False),
        ("::ffff:8.8.8.8", False),
        ("example.com", False),
        ("localhost.evil.com", False),
        ("127.0.0.1.nip.io", False),
    ],
)
def test_is_local(host, local: bool):
    assert is_local(host) is local


# Audit hooks are permanent, so safe mode runs in a child process.
CHILD = """
import json, os, socket, subprocess, sys, threading
from agentic_security import safe_mode

safe_mode.enable()
out = {"env": sorted(os.environ)}

def attempt(name, fn):
    try:
        fn()
        out[name] = "ok"
    except safe_mode.SafeModeError:
        out[name] = "blocked"
    except OSError:
        out[name] = "ok"  # got past the guard, failed for an unrelated reason

srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen()
port = srv.getsockname()[1]
attempt("connect_loopback", lambda: socket.create_connection(("127.0.0.1", port), 1).close())
attempt("connect_localhost", lambda: socket.create_connection(("localhost", port), 1).close())
attempt("connect_ip", lambda: socket.create_connection(("8.8.8.8", 53), 1).close())
attempt("lookup_host", lambda: socket.getaddrinfo("example.com", 443))
attempt("udp_sendto", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("8.8.8.8", 53)))
child = subprocess.run(
    [sys.executable, "-c", "import os; print(chr(10).join(os.environ))"],
    capture_output=True,
    text=True,
).stdout
out["child_has_secret"] = "SECRET_API_KEY" in child
print(json.dumps(out))
"""


def test_enable_blocks_remote_network_and_env():
    env = {**os.environ, "SECRET_API_KEY": "x", "OPENAI_API_KEY": "x"}
    proc = subprocess.run(
        [sys.executable, "-c", CHILD],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])

    assert set(out.pop("env")) <= KEEP_ENV | {*HF_SETTINGS}
    assert out == {
        "connect_loopback": "ok",
        "connect_localhost": "ok",
        "connect_ip": "blocked",
        "lookup_host": "blocked",
        "udp_sendto": "blocked",
        "child_has_secret": False,
    }


CHILD_WINDOWS_ENV = """
import asyncio, json, os, pathlib
from agentic_security import safe_mode

safe_mode.enable()
asyncio.run(asyncio.sleep(0))
print(json.dumps({"env": sorted(os.environ), "home": str(pathlib.Path.home())}))
"""


def test_enable_keeps_what_windows_needs(tmp_path):
    # On Windows, sockets fail without SYSTEMROOT, and Path.home() without USERPROFILE.
    env = {"SYSTEMROOT": "x", **os.environ, "USERPROFILE": str(tmp_path)}
    proc = subprocess.run(
        [sys.executable, "-c", CHILD_WINDOWS_ENV],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])

    assert {"SYSTEMROOT", "USERPROFILE"} <= set(out["env"])
    if sys.platform == "win32":
        assert out["home"] == str(tmp_path)


CHILD_EXTRA_SOCKETS = """
import json, socket
from agentic_security import safe_mode

safe_mode.enable()
out = {}

def attempt(name, fn):
    try:
        fn()
        out[name] = "ok"
    except safe_mode.SafeModeError:
        out[name] = "blocked"
    except OSError:
        out[name] = "ok"

attempt("gethostbyname_remote", lambda: socket.gethostbyname("example.com"))
attempt("gethostbyname_ex_remote", lambda: socket.gethostbyname_ex("example.com"))
attempt("gethostbyaddr_remote", lambda: socket.gethostbyaddr("8.8.8.8"))
attempt("getnameinfo_remote", lambda: socket.getnameinfo(("8.8.8.8", 80), 0))
attempt("gethostbyname_local", lambda: socket.gethostbyname("localhost"))
attempt("getaddrinfo_localhost_dot", lambda: socket.getaddrinfo("localhost.", 80))
attempt("getnameinfo_local", lambda: socket.getnameinfo(("127.0.0.1", 80), 0))

if hasattr(socket.socket, "sendmsg"):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        attempt("sendmsg_remote", lambda: udp.sendmsg([b"x"], [], 0, ("8.8.8.8", 53)))
        attempt("sendmsg_local", lambda: udp.sendmsg([b"x"], [], 0, ("127.0.0.1", 9)))
    finally:
        udp.close()

print(json.dumps(out))
"""


def test_enable_blocks_legacy_dns_and_sendmsg():
    proc = subprocess.run(
        [sys.executable, "-c", CHILD_EXTRA_SOCKETS],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])

    expected = {
        "gethostbyname_remote": "blocked",
        "gethostbyname_ex_remote": "blocked",
        "gethostbyaddr_remote": "blocked",
        "getnameinfo_remote": "blocked",
        "gethostbyname_local": "ok",
        "getaddrinfo_localhost_dot": "ok",
        "getnameinfo_local": "ok",
    }
    if "sendmsg_remote" in out:
        expected["sendmsg_remote"] = "blocked"
        expected["sendmsg_local"] = "ok"

    assert out == expected


@pytest.mark.parametrize(
    "host,allowed",
    [
        ("huggingface.co", True),
        ("cdn-lfs.huggingface.co", True),
        ("cas-bridge.xethub.hf.co", True),
        ("fonts.googleapis.com", True),
        ("fonts.gstatic.com.", True),
        ("fonts.cdnfonts.com", True),
        ("cdnfonts.com.evil.example", False),
        ("api.openai.com", False),
        ("evilhuggingface.co", False),
        ("huggingface.co.evil.example", False),
        ("www.googleapis.com", False),
    ],
)
def test_is_allowed(host, allowed: bool):
    assert is_allowed(host) is allowed


@pytest.mark.parametrize(
    "host,local",
    [
        ("app.localhost", True),
        ("APP.LOCALHOST.", True),
        ("127.1", True),
        ("0177.0.0.1", True),
        ("0x7f.0.0.1", True),
        ("2130706433", True),
        ("0x7f000001", True),
        ("134744072", False),  # 8.8.8.8 as a single number
        ("0x08080808", False),
        ("999.1", False),
        ("localhost.evil.example", False),
    ],
)
def test_is_local_alternate_loopback_forms(host, local: bool):
    assert is_local(host) is local
    assert is_allowed(host) is local
