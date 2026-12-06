import asyncio

import dns.asyncresolver
import dns.exception

from ..config import READ_TIMEOUT
from ..mapping import finding
from ..models import CheckResult


async def _lookup(name, kind):
    try:
        return list(await dns.asyncresolver.resolve(name + ".", kind, lifetime=READ_TIMEOUT))
    except (dns.asyncresolver.NXDOMAIN, dns.asyncresolver.NoAnswer):
        return []


def _txt(records):
    return [b"".join(record.strings).decode("utf-8", errors="replace") for record in records]


async def _check(domain, id):
    name = f"_dmarc.{domain}" if id == "dmarc" else domain
    try:
        records = await _lookup(name, "CAA" if id == "caa" else "TXT")
    except (dns.exception.DNSException, OSError) as exc:
        return finding("dns", id, id.upper(), "info", str(exc) or "DNS request timed out.", "Check DNS availability.")
    if id == "spf":
        spf = [value for value in _txt(records) if value.lower().split()[:1] == ["v=spf1"]]
        status = "fail" if len(spf) != 1 else "warn" if set(spf[0].lower().split()) & {"all", "+all", "?all"} else "pass"
        evidence = f"{len(spf)} SPF records" + (" with a permissive all mechanism" if status == "warn" else "")
        recommendation = "Publish one SPF policy with a restrictive all mechanism."
    elif id == "dmarc":
        policies = []
        for value in _txt(records):
            tags = dict(part.strip().lower().partition("=")[::2] for part in value.split(";"))
            if tags.get("v") == "dmarc1":
                policies.append(tags.get("p", "missing"))
        status = "fail" if len(policies) != 1 else "pass" if policies[0] in {"reject", "quarantine"} else "warn"
        evidence = "Policies: " + (", ".join(policies) or "none published")
        recommendation = "Publish one enforcing DMARC policy and review aggregate reports."
    else:
        status = "pass" if records else "warn"
        evidence = f"{len(records)} CAA records at the queried name"
        recommendation = "Review inherited CAA policy and authorize the intended certificate authorities."
    return finding("dns", id, id.upper(), status, evidence, recommendation)


async def check_dns(domain: str) -> CheckResult:
    findings = await asyncio.gather(*(_check(domain, id) for id in ("spf", "dmarc", "caa")))
    return CheckResult(check="dns", findings=findings)
