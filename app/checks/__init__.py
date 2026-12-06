import asyncio
from datetime import UTC, datetime

from ..config import SCAN_TIMEOUT
from ..mapping import finding
from ..models import CheckResult, ScanResult
from ..validation import resolve_and_check, validate_domain
from .dns_hygiene import check_dns
from .http_headers import check_http_headers
from .security_txt import check_security_txt
from .tls import check_tls


async def run_all_checks(domain: str) -> ScanResult:
    domain = validate_domain(domain)
    async with asyncio.timeout(SCAN_TIMEOUT):
        ip = await resolve_and_check(domain)
        if ip is None:
            tls_result, dns_result = await asyncio.gather(check_tls(domain, None), check_dns(domain))
            evidence = "Skipped: domain has no A/AAAA record."
            checks = [
                tls_result,
                CheckResult(check="http_headers", findings=[
                    finding("http_headers", "headers", "HTTP headers", "info", evidence, ""),
                ]),
                dns_result,
                CheckResult(check="security_txt", findings=[
                    finding("security_txt", "security_txt", "security.txt", "info", evidence, ""),
                ]),
            ]
        else:
            checks = await asyncio.gather(
                check_tls(domain, ip), check_http_headers(domain), check_dns(domain), check_security_txt(domain),
            )
    findings = [item for check in checks for item in check.findings]
    if any(f.status == "fail" and f.severity == "high" for f in findings):
        rating = "🔴"
    elif any(f.status == "warn" or (f.status == "fail" and f.severity == "medium") for f in findings):
        rating = "🟡"
    else:
        rating = "🟢"
    weights = {"high": 20, "medium": 10, "low": 5, "info": 0}
    score = max(0, 100 - sum(weights[f.severity] for f in findings if f.status in {"warn", "fail"}))
    return ScanResult(domain=domain, scanned_at=datetime.now(UTC), overall_rating=rating, score=score, checks=checks)
