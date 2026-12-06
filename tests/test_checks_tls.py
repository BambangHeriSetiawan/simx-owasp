import ssl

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
