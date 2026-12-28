import socket

import pytest


def test_only_local_hosts_can_be_looked_up(_no_network):
    assert socket.getaddrinfo("localhost", 80)
    with pytest.raises(socket.gaierror, match="no network in unit tests"):
        socket.getaddrinfo("example.com", 80)
    assert _no_network == ["example.com"]
    _no_network.clear()  # or the fixture fails this test
