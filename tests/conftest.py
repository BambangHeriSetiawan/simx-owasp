import socket
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app import net, validation
from app.checks import dns_hygiene, tls
from app.main import create_app


@pytest.fixture(autouse=True)
def prevent_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("Unexpected network access")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


def addresses(*ips):
    return [(0, 0, 0, "", (ip, 0)) for ip in ips]


@pytest.fixture
def public_dns(monkeypatch):
    monkeypatch.setattr(validation, "_resolve", lambda host: addresses("93.184.216.34"))


@pytest.fixture
def tls_ok(monkeypatch):
    async def handshake(domain, ip):
        assert ip == "93.184.216.34"
        return {"notAfter": "Jan  1 00:00:00 2099 GMT"}, "TLSv1.3"
    monkeypatch.setattr(tls, "_tls_handshake", handshake)


@pytest.fixture
def dns_records(monkeypatch):
    async def resolve(name, kind, *, lifetime):
        assert lifetime > 0
        if kind == "CAA":
            return [object()]
        if name.startswith("_dmarc."):
            return [SimpleNamespace(strings=[b"v=DMARC1; p=reject"])]
        return [SimpleNamespace(strings=[b"v=spf1 ", b"-all"])]
    monkeypatch.setattr(dns_hygiene.dns.asyncresolver, "resolve", resolve)


@pytest.fixture
def client():
    with TestClient(create_app()) as client:
        yield client


@pytest.fixture
def http_routes(monkeypatch):
    routes = {}
    calls = []
    client_class = httpx.AsyncClient

    def handle(request):
        calls.append(request)
        route = routes[(request.method, str(request.url))]
        return route(request) if callable(route) else route

    def client(**kwargs):
        return client_class(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(net, "httpx", SimpleNamespace(
        AsyncClient=client, URL=httpx.URL, Timeout=httpx.Timeout, InvalidURL=httpx.InvalidURL,
    ))
    return routes, calls
