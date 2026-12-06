import httpx

from ..mapping import finding
from ..models import CheckResult
from ..net import safe_get
from ..validation import UnsafeTargetError

HEADERS = {
    "Content-Security-Policy": "Deploy a policy appropriate for the application.",
    "X-Content-Type-Options": "Set X-Content-Type-Options to nosniff.",
    "Referrer-Policy": "Set an explicit referrer policy.",
    "Permissions-Policy": "Restrict browser features to those the application uses.",
}


def http_finding(*args):
    return finding("http_headers", *args)


def inspect_headers(headers: httpx.Headers):
    hsts = headers.get("strict-transport-security", "")
    enabled = any(part.strip().lower().startswith("max-age=") and
                  part.strip()[8:].isascii() and part.strip()[8:].isdigit() and
                  part.strip()[8:].strip("0") for part in hsts.split(";"))
    yield http_finding("hsts", "Strict Transport Security", "pass" if enabled else "fail",
                       hsts or "Missing", "Set a positive HSTS max-age on HTTPS responses.")
    for name, recommendation in HEADERS.items():
        value = headers.get(name, "")
        enabled = value.lower().strip() == "nosniff" if name == "X-Content-Type-Options" else bool(value.strip())
        yield http_finding("headers", name, "pass" if enabled else "warn",
                           value or "Missing", recommendation, "low")
    csp = headers.get("content-security-policy", "")
    frame = headers.get("x-frame-options", "").strip().lower() in {"deny", "sameorigin"} or any(
        directive.strip().lower().startswith("frame-ancestors ") for directive in csp.split(";")
    )
    yield http_finding("headers", "Framing protection", "pass" if frame else "warn",
                       "Framing directive present" if frame else "Missing",
                       "Set CSP frame-ancestors or X-Frame-Options.")
    disclosed = [name for name in ("Server", "X-Powered-By") if name in headers]
    yield http_finding("disclosure", "Server disclosure", "warn" if disclosed else "pass",
                       ", ".join(disclosed) or "Disclosure headers absent", "Remove unnecessary server headers.", "low")
    cookies = headers.get_list("set-cookie")
    if not cookies:
        yield http_finding("cookies", "Cookie attributes", "info", "No cookies observed", "")
    for index, cookie in enumerate(cookies, 1):
        attributes = {part.strip().lower() for part in cookie.split(";")[1:]}
        missing = {"secure", "httponly"} - attributes
        if not attributes.intersection({"samesite=lax", "samesite=strict", "samesite=none"}):
            missing.add("samesite")
        insecure_none = "samesite=none" in attributes and "secure" in missing
        yield http_finding(
            "cookies", f"Cookie {index} attributes", "fail" if insecure_none else "warn" if missing else "pass",
            "Missing " + ", ".join(sorted(missing)) if missing else "Secure, HttpOnly and SameSite present",
            "Set Secure, HttpOnly and an explicit SameSite policy as appropriate.",
        )


async def check_http_headers(domain: str) -> CheckResult:
    findings = []
    for scheme in ("https", "http"):
        try:
            page = await safe_get(f"{scheme}://{domain}/", https_only=scheme == "https")
            if scheme == "https":
                findings.extend(inspect_headers(page.headers))
            else:
                secure = page.url.scheme == "https"
                findings.append(http_finding("https_redirect", "HTTP redirects to HTTPS", "pass" if secure else "fail",
                                             f"Final scheme is {page.url.scheme}", "Redirect HTTP requests to HTTPS."))
        except UnsafeTargetError as exc:
            findings.append(http_finding("blocked_redirect", "Blocked HTTP destination", "warn", str(exc),
                                         "Review the redirect destination."))
        except (httpx.HTTPError, OSError) as exc:
            findings.append(http_finding("headers", f"{scheme.upper()} request", "info",
                                         str(exc) or "Request timed out.", "Check site availability."))
    return CheckResult(check="http_headers", findings=findings)
