import ssl

import pytest

from app.checks import tls


async def test_tls_ok(tls_ok):
    result = await tls.check_tls("example.com", "93.184.216.34")
    assert [f.status for f in result.findings] == ["pass", "pass"]


async def test_invalid_certificate(monkeypatch):
    async def handshake(*args):
        raise ssl.SSLCertVerificationError("Certificate verification failed")
    monkeypatch.setattr(tls, "_tls_handshake", handshake)
    result = await tls.check_tls("example.com", "93.184.216.34")
    assert result.findings[0].status == "fail"
    assert result.findings[0].title == "TLS certificate"


@pytest.mark.parametrize("protocol", ["TLSv1", "TLSv1.1"])
async def test_legacy_protocol(monkeypatch, protocol):
    async def handshake(domain, ip, *, minimum_version=None):
        if minimum_version is None:
            raise ssl.SSLError("unsupported protocol")
        assert minimum_version == ssl.TLSVersion.TLSv1
        return {}, protocol

    monkeypatch.setattr(tls, "_tls_handshake", handshake)
    result = await tls.check_tls("example.com", "93.184.216.34")
    (finding,) = result.findings
    assert (finding.title, finding.status, finding.severity) == ("Negotiated TLS protocol", "fail", "high")
    assert protocol in finding.evidence


@pytest.mark.parametrize("error, status", [
    (ssl.SSLError("handshake failure"), "fail"),
    (ConnectionRefusedError("connection refused"), "info"),
    (TimeoutError("connection timed out"), "info"),
])
async def test_handshake_error(monkeypatch, error, status):
    calls = []

    async def handshake(domain, ip, *, minimum_version=None):
        calls.append(minimum_version)
        raise error

    monkeypatch.setattr(tls, "_tls_handshake", handshake)
    result = await tls.check_tls("example.com", "93.184.216.34")
    (finding,) = result.findings
    assert (finding.title, finding.status, finding.evidence) == ("TLS handshake", status, str(error))
    assert calls == ([None, ssl.TLSVersion.TLSv1] if status == "fail" else [None])
