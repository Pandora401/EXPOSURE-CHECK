"""The only path out of the machine for HTTP.

Safety properties:
  * Generic User-Agent, no cookies kept between requests, no system proxy
    auto-discovery (trust_env=False). Nothing about the host (hostname,
    username, OS, files) is ever placed in a request.
  * Optional proxy (SOCKS5/HTTP, e.g. a VPN client's SOCKS port or Tor) and
    a kill switch (`require_proxy`) that refuses to send anything without it.
  * Every response is written to the evidence vault verbatim (decoded body),
    with API keys redacted from the stored request metadata.
  * Response size caps so a hostile server cannot exhaust disk or memory.
  * Page JavaScript is never executed anywhere in this tool.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from .config import Settings
from .vault import Artifact, Vault, utcnow

REDACT_HEADERS = {"hibp-api-key", "x-key", "key", "api-key", "x-otx-api-key", "authorization",
                  "x-subscription-token", "cookie", "x-apikey"}


class EgressBlocked(RuntimeError):
    pass


@dataclass
class Fetched:
    status: int | None
    headers: dict
    body: bytes
    url: str
    artifact: Artifact | None = None
    truncated: bool = False
    error: str | None = None
    meta: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    def json(self) -> Any:
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def redact_url(url: str, params: tuple[str, ...]) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    q = [(k, "REDACTED" if k in params else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))


def _redact_mapping(d: dict | None, keys: tuple[str, ...] | set[str]) -> dict | None:
    if d is None:
        return None
    lowered = {k.lower() for k in keys}
    return {k: ("REDACTED" if k.lower() in lowered else v) for k, v in d.items()}


def _peer_cert_sha256(resp: httpx.Response) -> str | None:
    try:
        stream = resp.extensions.get("network_stream")
        ssl_obj = stream.get_extra_info("ssl_object") if stream else None
        der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
        return hashlib.sha256(der).hexdigest() if der else None
    except Exception:
        return None


def build_client(settings: Settings, timeout: float = 30.0) -> httpx.AsyncClient:
    if settings.require_proxy and not settings.proxy:
        raise EgressBlocked("Kill switch on: 'require_proxy' is set but no proxy is configured. Nothing was sent.")
    return httpx.AsyncClient(
        proxy=settings.proxy or None,
        timeout=httpx.Timeout(timeout, connect=15.0),
        follow_redirects=True,
        max_redirects=5,
        trust_env=False,
        headers={"User-Agent": settings.user_agent},
    )


class SafeClient:
    def __init__(self, settings: Settings, vault: Vault | None = None, run_id: str | None = None,
                 transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self.vault = vault
        self.run_id = run_id or "adhoc"
        if transport is not None:  # tests
            self._client = httpx.AsyncClient(transport=transport, headers={"User-Agent": settings.user_agent},
                                             follow_redirects=True)
        else:
            self._client = build_client(settings)
        self._rate: dict[str, float] = {}
        self._last: dict[str, float] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def __aenter__(self) -> "SafeClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self._client.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def set_rate(self, source: str, per_minute: float) -> None:
        self._rate[source] = 60.0 / max(per_minute, 0.1)

    async def _throttle(self, source: str) -> None:
        interval = self._rate.get(source)
        if not interval:
            return
        lock = self._locks.setdefault(source, asyncio.Lock())
        async with lock:
            wait = self._last.get(source, 0) + interval - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last[source] = time.monotonic()

    async def fetch(self, source: str, url: str, *, method: str = "GET", label: str = "",
                    headers: dict | None = None, params: dict | None = None, json_body: Any = None,
                    content: bytes | None = None, redact_params: tuple[str, ...] = (),
                    redact_json: tuple[str, ...] = (), max_bytes: int = 20 * 1024 * 1024,
                    store: bool = True, store_transform: Callable[[bytes], tuple[bytes, dict]] | None = None,
                    extra_meta: dict | None = None) -> Fetched:
        await self._throttle(source)
        start = utcnow()
        meta: dict[str, Any] = {
            "method": method,
            "url": redact_url(url, redact_params),
            "params": _redact_mapping(params, set(redact_params)),
            "request_headers": _redact_mapping({**dict(self._client.headers), **(headers or {})}, REDACT_HEADERS),
            "json_body": _redact_mapping(json_body, set(redact_json)) if isinstance(json_body, dict) else None,
            **(extra_meta or {}),
        }
        status, rheaders, body, final_url, cert, truncated, error = None, {}, b"", url, None, False, None
        try:
            async with self._client.stream(method, url, headers=headers, params=params, json=json_body,
                                           content=content) as resp:
                cert = _peer_cert_sha256(resp)
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > max_bytes:
                        truncated = True
                        break
                    chunks.append(chunk)
                body = b"".join(chunks)
                status, rheaders, final_url = resp.status_code, dict(resp.headers), str(resp.url)
                meta["redirects"] = [redact_url(str(h.url), redact_params) for h in resp.history]
        except httpx.HTTPError as exc:
            error = f"{type(exc).__name__}: {exc}"
        meta.update({"final_url": redact_url(final_url, redact_params), "truncated": truncated, "error": error})
        stored = body
        if store_transform is not None and body:
            stored, tmeta = store_transform(body)
            meta.update(tmeta)
            meta["full_body_sha256"] = hashlib.sha256(body).hexdigest()
            meta["full_body_size"] = len(body)
            meta["stored_body"] = "transformed (excerpt only; full body discarded)"
        artifact = None
        if store and self.vault is not None:
            rh = _redact_mapping(rheaders, {"set-cookie"}) or {}
            artifact = self.vault.add_artifact(
                run_id=self.run_id, source=source, kind="http", label=label, meta=meta, status=status,
                response_headers=rh, body=stored, tls_cert_sha256=cert, utc_start=start, utc_end=utcnow())
        return Fetched(status=status, headers=rheaders, body=body, url=final_url, artifact=artifact,
                       truncated=truncated, error=error, meta=meta)

    def record(self, source: str, label: str, meta: dict, body: bytes, kind: str = "local") -> Artifact | None:
        """Store a non-HTTP observation (DNS answer, local tool output, upload)."""
        if self.vault is None:
            return None
        return self.vault.add_artifact(run_id=self.run_id, source=source, kind=kind, label=label,
                                       meta=meta, body=body)


async def egress_ip(settings: Settings) -> dict:
    """Show which public IP the queried services will see (to confirm a VPN/proxy is active)."""
    async with build_client(settings, timeout=15) as c:
        r = await c.get("https://api.ipify.org", params={"format": "json"})
        return {"ip": r.json().get("ip"), "via_proxy": bool(settings.proxy)}
