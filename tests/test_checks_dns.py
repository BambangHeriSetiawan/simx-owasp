from types import SimpleNamespace

from app.checks import dns_hygiene


async def test_dns_records(dns_records):
    result = await dns_hygiene.check_dns("example.com")
    assert [f.status for f in result.findings] == ["pass", "pass", "pass"]


async def test_dns_policy_gaps(monkeypatch):
    async def resolve(name, kind, **kwargs):
        if kind == "CAA":
            raise dns_hygiene.dns.asyncresolver.NoAnswer
        records = [b"v=DMARC1; p=none"] if name.startswith("_dmarc.") else [b"v=spf1 +all", b"v=spf1 -all"]
        return [SimpleNamespace(strings=[value]) for value in records]
    monkeypatch.setattr(dns_hygiene.dns.asyncresolver, "resolve", resolve)
    result = await dns_hygiene.check_dns("example.com")
    assert [f.status for f in result.findings] == ["fail", "warn", "warn"]
