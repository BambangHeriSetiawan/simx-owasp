import re
from datetime import UTC, datetime

import httpx

from ..mapping import finding
from ..models import CheckResult
from ..net import safe_get
from ..validation import UnsafeTargetError


async def check_security_txt(domain: str) -> CheckResult:
    def result(status, evidence, id="security_txt"):
        return CheckResult(check="security_txt", findings=[finding(
            "security_txt", id, "Security contact policy", status, evidence,
            "Publish an HTTPS security.txt with a Contact URI and future Expires timestamp.", "low",
        )])

    try:
        page = await safe_get(f"https://{domain}/.well-known/security.txt", https_only=True)
        if page.status in {404, 410}:
            page = await safe_get(f"https://{domain}/security.txt", https_only=True)
    except UnsafeTargetError as exc:
        return result("warn", str(exc), "blocked_redirect")
    except (httpx.HTTPError, OSError) as exc:
        return result("info", str(exc) or "Request timed out.")
    if page.status != 200:
        return result("warn", f"HTTP {page.status}")
    text = page.body.decode("utf-8", errors="replace")
    contact = re.search(r"^Contact:[ \t]*[a-zA-Z][a-zA-Z0-9+.-]*:\S+", text, re.MULTILINE)
    expiry = re.search(r"^Expires:[ \t]*(\S+)", text, re.MULTILINE)
    try:
        expires = datetime.fromisoformat(expiry[1]) if expiry else None
        current = bool(expires and expires.tzinfo and expires > datetime.now(UTC))
    except ValueError:
        current = False
    if contact and current and page.url.scheme == "https":
        return result("pass", f"Contact published over HTTPS. Expires {expires.isoformat()}.")
    return result("warn", "Contact is missing or invalid, Expires is missing or expired, or HTTPS was unavailable.")
