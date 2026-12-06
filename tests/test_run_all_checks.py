import pytest

from app import checks
from app.models import CheckResult


async def test_run_all_checks_skips_http_without_address(monkeypatch):
    resolved = []

    async def resolve(domain):
        resolved.append(domain)
        return None

    async def check_dns(domain):
        return CheckResult(check="dns", findings=[])

    async def unexpected_http(domain):
        pytest.fail("HTTP checks must be skipped when no address resolves")

    monkeypatch.setattr(checks, "resolve_and_check", resolve)
    monkeypatch.setattr(checks, "check_dns", check_dns)
    monkeypatch.setattr(checks, "check_http_headers", unexpected_http)
    monkeypatch.setattr(checks, "check_security_txt", unexpected_http)

    result = await checks.run_all_checks("example.com")

    assert resolved == ["example.com"]
    assert result.score == 100
    assert [check.check for check in result.checks] == ["tls", "http_headers", "dns", "security_txt"]
    for check in (result.checks[1], result.checks[3]):
        (finding,) = check.findings
        assert finding.status == "info"
        assert finding.evidence == "Skipped: domain has no A/AAAA record."
