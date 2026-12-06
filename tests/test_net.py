import httpx
import pytest

from app.net import safe_get
from app.validation import UnsafeTargetError


@pytest.mark.usefixtures("public_dns")
@pytest.mark.parametrize("scheme, port", [("https", 443), ("http", 80)])
async def test_redirect_allows_default_port(http_routes, scheme, port):
    routes, calls = http_routes
    routes["GET", "https://93.184.216.34/"] = httpx.Response(
        302, headers={"Location": f"{scheme}://example.com:{port}/next"},
    )
    pinned_url = f"{scheme}://93.184.216.34/next"
    routes["GET", pinned_url] = httpx.Response(200, stream=httpx.ByteStream(b"ok"))

    page = await safe_get("https://example.com/", https_only=scheme == "https")

    assert page.body == b"ok"
    assert str(calls[-1].url) == pinned_url


@pytest.mark.usefixtures("public_dns")
@pytest.mark.parametrize("scheme, port", [("https", 8443), ("http", 443)])
async def test_redirect_blocks_other_ports(http_routes, scheme, port):
    routes, calls = http_routes
    routes["GET", "https://93.184.216.34/"] = httpx.Response(
        302, headers={"Location": f"{scheme}://example.com:{port}/next"},
    )

    with pytest.raises(UnsafeTargetError):
        await safe_get("https://example.com/")
    assert len(calls) == 1
