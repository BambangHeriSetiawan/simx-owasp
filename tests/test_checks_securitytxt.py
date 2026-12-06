import httpx
import pytest

from app.checks.security_txt import check_security_txt


@pytest.mark.usefixtures("public_dns")
@pytest.mark.parametrize(("date", "status"), [("2099-01-01", "pass"), ("2000-01-01", "warn")])
async def test_fallback_and_expiry(date, status, http_routes):
    routes, _ = http_routes
    routes["GET", "https://93.184.216.34/.well-known/security.txt"] = httpx.Response(404, stream=httpx.ByteStream(b""))
    document = f"Contact: mailto:security@example.com\nExpires: {date}T00:00:00Z\n"
    routes["GET", "https://93.184.216.34/security.txt"] = httpx.Response(200, stream=httpx.ByteStream(document.encode()))
    result = await check_security_txt("example.com")
    assert result.findings[0].status == status
