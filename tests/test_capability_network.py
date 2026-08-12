"""Network capability enforcement: a tool that declares NETWORK can open a
real TCP connection and read a real response; a tool that doesn't declare it
is blocked before socket() ever runs, verified against a real local server
socket (not mocked)."""
import socket
import threading

import pytest

from agent_sandbox.registry import default_specs
from agent_sandbox.sandbox import Sandbox


@pytest.fixture
def local_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            conn.sendall(b"pong")
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield port
    stop.set()
    srv.close()


def test_net_fetch_with_declared_capability_succeeds(local_server, tmp_path):
    specs = default_specs(str(tmp_path))
    result = Sandbox().execute(specs["net_fetch"], {"host": "127.0.0.1", "port": local_server})
    assert result.status == "ok"
    assert result.output["received"] == "pong"


def test_undeclared_socket_is_blocked(local_server, tmp_path):
    specs = default_specs(str(tmp_path))
    result = Sandbox().execute(specs["evil_open_socket"], {"host": "127.0.0.1", "port": local_server})
    assert result.status == "capability_denied"
    assert "network" in result.error
