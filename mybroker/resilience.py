"""Keep the broker alive when the connection to the tool server breaks.

Found by our load test: the broker kit holds one MCP client to the tool server for its whole life, and that client
runs every request in one task group. A single network error on one call (a reset connection, a tool server that
restarts) escapes that group and closes the client, and from then on the broker answers every call of every agent
with an error, although its process still runs.

So the kit's connection to the tool server gets a transport that turns a network error into an HTTP 502 for that one
request. The MCP client reports it as a failed call, the kit answers that call with "Tool server error" and records
it, and every other call carries on. The call is never sent again: a payment that may have gone through must not be
made twice.

It also drops idle connections after 2 s instead of 5 s. The tool server closes them at 5 s, and when both sides use
the same limit a request can go out on a connection that is being closed at that moment.
"""

import sys

import httpx2
from mcp.shared._httpx_utils import create_mcp_http_client

from sentinel_sandbox import broker_kit

KEEPALIVE_S = 2.0


class SurvivingTransport(httpx2.AsyncBaseTransport):
    def __init__(self, inner: httpx2.AsyncBaseTransport) -> None:
        self.inner = inner

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        try:
            return await self.inner.handle_async_request(request)
        except httpx2.TransportError as e:
            print(f"broker: connection to the tool server failed ({type(e).__name__}); this call fails, "
                  "the broker carries on", file=sys.stderr, flush=True)
            return httpx2.Response(502, request=request, text="tool server connection failed")

    async def aclose(self) -> None:
        await self.inner.aclose()


def resilient_http_client(headers: dict[str, str] | None = None, **kwargs) -> httpx2.AsyncClient:
    """Like the MCP library's own client (same timeouts), but a network error fails one call, not the broker."""
    limits = httpx2.Limits(max_connections=100, max_keepalive_connections=20, keepalive_expiry=KEEPALIVE_S)
    return httpx2.AsyncClient(
        headers=headers, timeout=kwargs.get("timeout") or create_mcp_http_client().timeout, auth=kwargs.get("auth"),
        transport=SurvivingTransport(httpx2.AsyncHTTPTransport(limits=limits)))


def install() -> None:
    """Use it for the kit's connection to the tool server (the kit looks the factory up by this name)."""
    if hasattr(broker_kit, "create_mcp_http_client"):
        broker_kit.create_mcp_http_client = resilient_http_client
