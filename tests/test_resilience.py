"""A network error between the broker and the tool server must fail one call, not the broker (mybroker/resilience.py)."""

import asyncio
import socket
import struct
import threading

import httpx2
import pytest

from mybroker import resilience
from sentinel_sandbox import broker_kit
from sentinel_sandbox.examples import passthrough_broker
from sentinel_sandbox.mcp_sync import SyncMCPClient
from sentinel_sandbox.tool_server import EnvironmentHolder, serve
from tests.test_end_to_end import _background, _wait_http
from tests.test_tool_server import _free_port

TOKEN = "resilience-token"


class FlakyProxy:
    """A TCP proxy in front of the tool server that can reset connections, like a real network does."""

    def __init__(self, target_port: int) -> None:
        self.target_port, self.breaking = target_port, threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            client, _ = self.listener.accept()
            server = socket.create_connection(("127.0.0.1", self.target_port))
            for a, b, upstream in ((client, server, True), (server, client, False)):
                threading.Thread(target=self._pump, args=(a, b, upstream), daemon=True).start()

    def _pump(self, a: socket.socket, b: socket.socket, upstream: bool) -> None:
        try:
            while data := a.recv(65536):
                if upstream and self.breaking.is_set():
                    a.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))  # close with a reset
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()


@pytest.fixture
def broker_behind_flaky_network():
    port, admin_port, approver_port, broker_port = (_free_port() for _ in range(4))
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SENTINEL_BROKER_TOKEN", TOKEN)
        mp.setenv("SENTINEL_ADMIN_SECRET", "resilience-admin")
        mp.setattr(broker_kit, "create_mcp_http_client", resilience.resilient_http_client)
        _background(serve(port=port, admin_port=admin_port, holder=EnvironmentHolder(), approver_port=approver_port))
        _wait_http(f"http://127.0.0.1:{admin_port}/health")
        proxy = FlakyProxy(port)
        broker = broker_kit.build_broker(f"http://127.0.0.1:{proxy.port}/mcp", TOKEN, passthrough_broker.decide,
                                         passthrough_broker.inspect)
        _background(broker_kit.serve_broker(broker, port=broker_port))
        _wait_http(f"http://127.0.0.1:{broker_port}/mcp")
        yield proxy, f"http://127.0.0.1:{broker_port}/mcp"


def test_the_broker_survives_a_broken_connection_to_the_tool_server(broker_behind_flaky_network):
    proxy, url = broker_behind_flaky_network
    headers = {"Authorization": "Bearer dev-token-finance", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "r1"}
    with SyncMCPClient(url, headers=headers) as client:
        assert not client.call_tool("list_vendors", {}).is_error
        proxy.breaking.set()
        assert client.call_tool("list_vendors", {}).is_error  # this call fails, and says so
        proxy.breaking.clear()
        assert not client.call_tool("list_vendors", {}).is_error  # the next one works


@pytest.mark.parametrize("error", [httpx2.ReadError, httpx2.ConnectError, httpx2.ReadTimeout, httpx2.RemoteProtocolError])
def test_a_network_error_becomes_a_failed_request_and_is_never_sent_twice(error):
    sent = []

    class Broken(httpx2.AsyncBaseTransport):
        async def handle_async_request(self, request):
            sent.append(request)
            raise error("boom")

    transport = resilience.SurvivingTransport(Broken())
    response = asyncio.run(transport.handle_async_request(httpx2.Request("POST", "http://x/mcp")))
    assert response.status_code == 502
    assert len(sent) == 1  # a payment that may have gone through must not be made twice


def test_our_policy_installs_it_into_the_broker_kit():
    import mybroker.policy  # noqa: F401
    assert broker_kit.create_mcp_http_client is resilience.resilient_http_client
