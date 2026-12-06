from .models import Finding

OWASP_LINKS = {
    "A02:2021": "docs/owasp-top-10/A02-cryptographic-failures.md",
    "A05:2021": "docs/owasp-top-10/A05-security-misconfiguration.md",
    "A07:2021": "docs/owasp-top-10/A07-identification-and-authentication-failures.md",
    "A10:2021": "docs/owasp-top-10/A10-server-side-request-forgery.md",
}

MAPPINGS = {
    "tls": (("A02",), ("A.8.24", "A.8.21")),
    "hsts": (("A02", "A05"), ("A.8.24", "A.8.9")),
    "https_redirect": (("A02", "A05"), ("A.8.24", "A.8.20")),
    "headers": (("A05",), ("A.8.9", "A.8.26")),
    "disclosure": (("A05",), ("A.8.12",)),
    "cookies": (("A05", "A07"), ("A.8.9", "A.8.26")),
    "spf": (("A05",), ("A.5.14",)),
    "dmarc": (("A05",), ("A.5.14", "A.8.16")),
    "caa": (("A05",), ("A.8.24", "A.8.9")),
    "security_txt": (("A05",), ("A.5.5", "A.5.6")),
    "blocked_redirect": (("A10",), ("A.8.20",)),
}


def enrich(finding: Finding) -> Finding:
    owasp, iso = MAPPINGS[finding.id]
    return finding.model_copy(update={"owasp": [f"{code}:2021" for code in owasp], "iso": list(iso)})


def finding(check, id, title, status, evidence, recommendation, severity="medium"):
    return enrich(Finding(
        check=check, id=id, title=title, status=status, evidence=evidence[:1000],
        recommendation=recommendation, severity=severity if status in {"fail", "warn"} else "info",
    ))
