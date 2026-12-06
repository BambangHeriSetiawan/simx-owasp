from dataclasses import dataclass

import httpx

from . import config, validation

DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass
class Page:
    url: httpx.URL
    status: int
    headers: httpx.Headers
    body: bytes


async def safe_get(url: str, *, https_only: bool = False) -> Page:
    try:
        target = httpx.URL(url)
        for hop in range(config.MAX_REDIRECTS + 1):
            if (
                target.scheme not in {"http", "https"}
                or (https_only and target.scheme != "https")
                or target.userinfo
                or target.port not in (None, DEFAULT_PORTS.get(target.scheme))
            ):
                raise validation.UnsafeTargetError("Blocked redirect or unsupported URL.")
            host = validation.validate_domain(target.host)
            ip = await validation.resolve_and_check(host)
            if ip is None:
                raise OSError("No reachable address was resolved.")
            pinned = target.copy_with(host=ip, port=None)
            timeout = httpx.Timeout(config.READ_TIMEOUT, connect=config.CONNECT_TIMEOUT)
            # Each hop has its own connection and receives no cookies from earlier hops.
            async with (
                httpx.AsyncClient(timeout=timeout, trust_env=False) as client,
                client.stream(
                    "GET", pinned, follow_redirects=False,
                    headers={"Host": host, "User-Agent": config.USER_AGENT, "Accept-Encoding": "identity"},
                    extensions={"sni_hostname": host},
                ) as response,
            ):
                    if response.is_redirect and "location" in response.headers:
                        if hop == config.MAX_REDIRECTS:
                            raise OSError("Redirect limit reached.")
                        target = target.join(response.headers["location"])
                        continue
                    body = bytearray()
                    async for chunk in response.aiter_raw():
                        body.extend(chunk[:config.MAX_BODY - len(body)])
                        if len(body) >= config.MAX_BODY:
                            break
                    return Page(target, response.status_code, response.headers, bytes(body))
    except (httpx.InvalidURL, validation.InvalidDomainError) as exc:
        raise validation.UnsafeTargetError("Blocked invalid host or redirect.") from exc
    raise OSError("Redirect limit reached.")
