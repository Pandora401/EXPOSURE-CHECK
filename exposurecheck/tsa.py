"""RFC 3161 trusted timestamps over a run manifest digest.

Only the SHA-256 digest leaves the machine. Tokens are stored as DER and
exported in the evidence bundle so they can be checked independently:
    openssl ts -verify -digest <hex> -in run.tsr -CAfile <tsa-ca.pem>
"""
from __future__ import annotations

import secrets

from asn1crypto import algos, core, tsp

from .config import Settings
from .net import build_client


def build_request(digest: bytes) -> tuple[bytes, int]:
    nonce = secrets.randbits(63)
    req = tsp.TimeStampReq({
        "version": 1,
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
            "hashed_message": digest,
        }),
        "nonce": core.Integer(nonce),
        "cert_req": True,
    })
    return req.dump(), nonce


def parse_response(der: bytes, digest: bytes, nonce: int) -> tuple[bytes, str]:
    """Return (token_der, gen_time) after checking status, imprint and nonce."""
    resp = tsp.TimeStampResp.load(der)
    status = resp["status"]["status"].native
    if status not in ("granted", "granted_with_mods"):
        raise ValueError(f"TSA refused: {status}")
    token = resp["time_stamp_token"]
    tst = token["content"]["encap_content_info"]["content"].parsed
    if tst["message_imprint"]["hashed_message"].native != digest:
        raise ValueError("TSA token imprint does not match the manifest digest")
    if tst["nonce"].native != nonce:
        raise ValueError("TSA nonce mismatch")
    return token.dump(), str(tst["gen_time"].native)


async def timestamp(settings: Settings, digest: bytes) -> list[dict]:
    out = []
    async with build_client(settings, timeout=20) as client:
        for url in settings.tsa_urls:
            try:
                body, nonce = build_request(digest)
                r = await client.post(url, content=body, headers={"Content-Type": "application/timestamp-query"})
                r.raise_for_status()
                token, gen_time = parse_response(r.content, digest, nonce)
                out.append({"tsa_url": url, "token": token, "gen_time": gen_time})
            except Exception as exc:  # a TSA being down must not fail the run
                out.append({"tsa_url": url, "error": f"{type(exc).__name__}: {exc}"})
    return out
