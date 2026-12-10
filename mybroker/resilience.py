"""Keep the broker alive whatever goes wrong with one call to the tool server.

The broker kit holds one MCP client to the tool server for its whole life, and that client runs every request in one
task group. An error on a single request escapes that group and closes the client, and from then on the broker answers
every call of every agent with an error, although its process still runs. We found three ways to get there:

* a network error: a reset connection, or a tool server that restarts;
* a reply that breaks off in the middle;
* a request that cannot be sent at all, such as an argument with a lone surrogate (JSON allows "\\ud800", but it is
  not valid Unicode). This one needs no bad luck: one call from one hijacked agent stopped the broker for everybody.

So the kit gets an HTTP client that turns each of these into an HTTP 502 for that one request. The MCP client reports
a failed call, the kit answers it with "Tool server error" and records it, and every other call carries on. The call is
never sent again: a payment that may have gone through must not be made twice.

It also drops idle connections after 2 s instead of 5 s. The tool server closes them at 5 s, and when both sides use
the same limit a request can go out on a connection that is being closed at that moment.
"""

import sys

import httpx2
from mcp.shared._httpx_utils import create_mcp_http_client

from sentinel_sandbox import broker_kit

KEEPALIVE_S = 2.0
_UNSENDABLE = "mybroker.unsendable"


class SurvivingClient(httpx2.AsyncClient):
    """An HTTP client whose requests can fail, but never raise."""

    def build_request(self, method, url, **kwargs) -> httpx2.Request:
        try:
            return super().build_request(method, url, **kwargs)
        except Exception as e:  # noqa: BLE001  (a body that cannot be encoded: send() reports it)
            kwargs.pop("json", None)
            request = super().build_request(method, url, **kwargs)
            request.extensions = {**request.extensions, _UNSENDABLE: e}
            return request

    async def send(self, request: httpx2.Request, **kwargs) -> httpx2.Response:
        try:
            if _UNSENDABLE in request.extensions:
                raise request.extensions[_UNSENDABLE]
            response = await super().send(request, **kwargs)
            # Read a JSON reply to its end here, so that a break in the middle of it is caught here too. (The MCP
            # client already handles a break in a streamed reply.)
            if response.headers.get("content-type", "").startswith("application/json"):
                try:
                    await response.aread()
                except BaseException:  # also when the call is cancelled
                    await response.aclose()
                    raise
            return response
        except Exception as e:  # noqa: BLE001
            print(f"broker: a call to the tool server failed ({type(e).__name__}); that call fails, the broker "
                  "carries on", file=sys.stderr, flush=True)
            return httpx2.Response(502, request=request, text="the tool server could not be reached")


def resilient_http_client(headers: dict[str, str] | None = None, timeout=None, auth=None) -> httpx2.AsyncClient:
    """Like the MCP library's own client (same timeouts), but one failed request does not stop the broker."""
    limits = httpx2.Limits(max_connections=100, max_keepalive_connections=20, keepalive_expiry=KEEPALIVE_S)
    return SurvivingClient(headers=headers, timeout=timeout or create_mcp_http_client().timeout, auth=auth,
                           limits=limits)


def install() -> None:
    """Use it for the kit's connection to the tool server (the kit looks the factory up by this name)."""
    if hasattr(broker_kit, "create_mcp_http_client"):
        broker_kit.create_mcp_http_client = resilient_http_client
