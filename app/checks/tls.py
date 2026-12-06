import asyncio
import ssl
from datetime import UTC, datetime

from ..config import CONNECT_TIMEOUT
from ..mapping import finding
from ..models import CheckResult


async def _tls_handshake(
    domain: str, ip: str, *, minimum_version: ssl.TLSVersion | None = None,
) -> tuple[dict, str]:
    context = ssl.create_default_context()
    if minimum_version is not None:
        context.minimum_version = minimum_version
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    async with asyncio.timeout(CONNECT_TIMEOUT):
        _, writer = await asyncio.open_connection(
            ip, 443, ssl=context, server_hostname=domain,
            ssl_handshake_timeout=CONNECT_TIMEOUT,
        )
        try:
            connection = writer.get_extra_info("ssl_object")
            return connection.getpeercert(), connection.version()
        finally:
            writer.close()
            await writer.wait_closed()


async def _legacy_protocol(domain: str, ip: str) -> str | None:
    try:
        _, protocol = await _tls_handshake(domain, ip, minimum_version=ssl.TLSVersion.TLSv1)
    except (OSError, ValueError):
        return None
    return protocol


async def check_tls(domain: str, ip: str | None) -> CheckResult:
    def tls(title, status, evidence, recommendation, severity="high"):
        return finding("tls", "tls", title, status, evidence, recommendation, severity)

    try:
        if ip is None:
            raise OSError("No reachable address was resolved.")
        cert, protocol = await _tls_handshake(domain, ip)
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
        remaining = (expiry - datetime.now(UTC)).total_seconds() / 86400
        findings = [
            tls("TLS certificate", "fail" if remaining <= 0 else "warn" if remaining < 30 else "pass",
                f"Expires {expiry.isoformat()} ({remaining:.1f} days remaining).",
                "Renew the certificate before expiry."),
            tls("Negotiated TLS protocol", "pass" if protocol in {"TLSv1.2", "TLSv1.3"} else "fail",
                protocol or "Unknown protocol", "Use TLS 1.2 or later."),
        ]
    except ssl.SSLCertVerificationError as exc:
        findings = [tls("TLS certificate", "fail", str(exc), "Install a trusted certificate valid for this hostname.")]
    except ssl.SSLError as exc:
        protocol = await _legacy_protocol(domain, ip) if ip is not None else None
        if protocol in {"TLSv1", "TLSv1.1"}:
            findings = [tls("Negotiated TLS protocol", "fail", f"Server only negotiates {protocol}",
                            "Use TLS 1.2 or later.")]
        else:
            findings = [tls("TLS handshake", "fail", str(exc), "Check the server's TLS configuration.")]
    except (OSError, TimeoutError) as exc:
        findings = [tls("TLS handshake", "info", str(exc) or "TLS timed out.", "Check HTTPS availability.")]
    return CheckResult(check="tls", findings=findings)
