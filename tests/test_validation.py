import pytest
from conftest import addresses

from app import validation


@pytest.mark.parametrize(("value", "expected"), [
    (" EXAMPLE.com. ", "example.com"), ("https://example.com/", "example.com"),
    ("bücher.de", "xn--bcher-kva.de"), ("xn--bcher-kva.de", "xn--bcher-kva.de"),
])
def test_domain(value, expected):
    assert validation.validate_domain(value) == expected


@pytest.mark.parametrize("value", [
    "127.0.0.1", "::1", "localhost", "http://foo/bar", "a..com", "a.local", "a.home.arpa",
    "*.com", "a.com:80", "a@b.com", "a b.com", "example.com//", "foo_bar.com",
    ".".join(["a" * 63] * 3 + ["a" * 62]), "a" * 64 + ".com",
])
def test_invalid_domain(value):
    with pytest.raises(validation.InvalidDomainError):
        validation.validate_domain(value)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1",
    "100.64.0.1", "::ffff:127.0.0.1", "2002:7f00:1::1", "224.0.0.1",
])
async def test_mixed_dns(monkeypatch, ip):
    monkeypatch.setattr(validation, "_resolve", lambda host: addresses("93.184.216.34", ip))
    with pytest.raises(validation.UnsafeTargetError):
        await validation.resolve_and_check("example.com")
