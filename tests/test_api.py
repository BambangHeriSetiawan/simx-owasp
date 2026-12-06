import httpx
import pytest
from conftest import addresses

from app import validation
from app.models import ScanResult


def test_index_and_health(client):
    response = client.get("/")
    assert response.status_code == 200
    assert 'name="domain"' in response.text
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert client.get("/healthz").json() == {"status": "ok"}


@pytest.mark.parametrize("domain", ["127.0.0.1", "localhost", "http://foo/bar", "a..com", "a" * 250 + ".com"])
def test_invalid_input(client, domain):
    assert client.post("/api/scan", json={"domain": domain}).status_code == 422


@pytest.mark.parametrize("ip", ["10.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1"])
def test_ssrf(client, monkeypatch, ip, http_routes):
    _routes, calls = http_routes
    monkeypatch.setattr(validation, "_resolve", lambda host: addresses(ip))
    assert client.post("/api/scan", json={"domain": "example.com"}).status_code == 400
    assert not calls


@pytest.mark.usefixtures("public_dns", "tls_ok", "dns_records")
def test_scan_and_downloads(client, http_routes):
    routes, calls = http_routes
    routes["GET", "https://93.184.216.34/"] = lambda request: httpx.Response(200, stream=httpx.ByteStream(b""))
    routes["GET", "http://93.184.216.34/"] = httpx.Response(301, headers={"Location": "https://example.com/"})
    routes["GET", "https://93.184.216.34/.well-known/security.txt"] = httpx.Response(200, stream=httpx.ByteStream(
            b"Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n"
        ))
    response = client.post("/api/scan", json={"domain": "Example.com."})
    assert response.status_code == 200
    result = ScanResult.model_validate(response.json())
    assert result.domain == "example.com"
    assert {check.check for check in result.checks} == {"tls", "http_headers", "dns", "security_txt"}
    assert all(f.owasp and f.iso for check in result.checks for f in check.findings)
    markdown = client.get("/api/scan/example.com/report.md")
    assert markdown.headers["Content-Type"].startswith("text/markdown")
    assert markdown.headers["Content-Disposition"].startswith('attachment; filename="ciso-report-example.com-')
    assert markdown.text.startswith("# CISO Report Template")
    assert "example.com" in markdown.text
    json_report = client.get("/api/scan/example.com/report.json")
    assert json_report.headers["Content-Disposition"].endswith('.json"')
    assert ScanResult.model_validate(json_report.json()) == result
    assert len(calls) == 4


@pytest.mark.usefixtures("dns_records")
def test_mail_only(client, monkeypatch):
    monkeypatch.setattr(validation, "_resolve", lambda host: [])
    response = client.post("/api/scan", json={"domain": "example.com"})
    assert response.status_code == 200
    checks = {check["check"]: check["findings"] for check in response.json()["checks"]}
    assert checks["dns"][0]["status"] == "pass"
    assert all(f["status"] == "info" for f in checks["tls"] + checks["http_headers"] + checks["security_txt"])


def test_scan_deadline(client, monkeypatch):
    from app import checks

    monkeypatch.setattr(checks, "SCAN_TIMEOUT", 0)

    async def stalled_resolution(domain):
        import asyncio
        await asyncio.Event().wait()

    monkeypatch.setattr(checks, "resolve_and_check", stalled_resolution)
    assert client.post("/api/scan", json={"domain": "example.com"}).status_code == 504
