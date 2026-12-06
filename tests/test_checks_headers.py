import httpx
import pytest

from app.checks.http_headers import check_http_headers
from app.config import MAX_BODY
from app.net import safe_get


@pytest.mark.usefixtures("public_dns")
async def test_headers_and_blocked_redirect(http_routes):
    routes, calls = http_routes
    def response(request):
        assert request.headers["host"] == "example.com"
        assert request.extensions["sni_hostname"] == "example.com"
        return httpx.Response(200, headers=[
            ("Set-Cookie", "a=b; SameSite=None"),
            ("Set-Cookie", "b=c; Secure; HttpOnly; SameSite=Lax"),
        ], stream=httpx.ByteStream(b""))
    routes["GET", "https://93.184.216.34/"] = response
    routes["GET", "http://93.184.216.34/"] = httpx.Response(302, headers={"Location": "http://127.0.0.1/"})
    result = await check_http_headers("example.com")
    hsts = next(f for f in result.findings if f.id == "hsts")
    assert hsts.status == "fail"
    assert hsts.owasp == ["A02:2021", "A05:2021"]
    assert "A.8.24" in hsts.iso
    assert [f.status for f in result.findings if f.id == "cookies"] == ["fail", "pass"]
    assert any(f.id == "blocked_redirect" for f in result.findings)
    assert len(calls) == 2


@pytest.mark.usefixtures("public_dns")
async def test_body_limit(http_routes):
    routes, _ = http_routes
    routes["GET", "https://93.184.216.34/"] = httpx.Response(200, stream=httpx.ByteStream(b"a" * (MAX_BODY + 1)))
    assert len((await safe_get("https://example.com/")).body) == MAX_BODY


@pytest.mark.usefixtures("public_dns")
async def test_timeout_is_informational(http_routes):
    routes, _ = http_routes
    def timeout(request):
        raise httpx.ReadTimeout("timed out", request=request)

    routes["GET", "https://93.184.216.34/"] = timeout
    routes["GET", "http://93.184.216.34/"] = timeout
    result = await check_http_headers("example.com")
    assert [f.status for f in result.findings] == ["info", "info"]
