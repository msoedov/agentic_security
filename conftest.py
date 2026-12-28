"""Fixtures for every test, including the ones next to the code in agentic_security/."""

import socket

import pytest

LOCAL_HOSTS = {None, "", "localhost", "127.0.0.1", "::1", "0.0.0.0"}


@pytest.fixture(autouse=True)
def _no_network(request, monkeypatch):
    """Fail a test that looks up a remote host, unless it is marked slow or live.

    The lookup itself fails as it does offline. The code under test may catch that,
    so the hosts are also collected and checked once the test is over.
    """
    if any(request.node.get_closest_marker(name) for name in ("slow", "live")):
        yield []
        return
    blocked = []
    real_getaddrinfo = socket.getaddrinfo

    def local_only(host, *args, **kwargs):
        name = host.decode() if isinstance(host, bytes) else host
        if name in LOCAL_HOSTS:
            return real_getaddrinfo(host, *args, **kwargs)
        blocked.append(name)
        raise socket.gaierror(socket.EAI_NONAME, f"no network in unit tests: {name}")

    monkeypatch.setattr(socket, "getaddrinfo", local_only)
    yield blocked
    assert not blocked, (
        f"the test used the network: {blocked}. Stub the request, or mark the test "
        "slow or live (see CONTRIBUTING.md)"
    )
