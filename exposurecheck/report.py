"""Report building and the exportable evidence bundle (zip)."""
from __future__ import annotations

import io
import json
import zipfile

from . import __version__, linkage, scoring
from .vault import Vault, utcnow

VERIFY_TXT = """Evidence bundle: how to check it independently
=================================================

1. manifest.json is the exact byte sequence that was signed. Verify the signature
   (Ed25519, key in public_key.pem), e.g. in Python:

     from cryptography.hazmat.primitives.serialization import load_pem_public_key
     key = load_pem_public_key(open('public_key.pem','rb').read())
     key.verify(bytes.fromhex(open('manifest.sig').read().strip()), open('manifest.json','rb').read())

2. Every file in artifacts/ must hash (SHA-256) to the body_sha256 in its .meta.json,
   and that value appears in manifest.json. record_hash/chain_hash link each artifact
   to the previous one (global chain, so gaps belong to other runs).

3. tsa/*.tsr are RFC 3161 timestamp tokens over SHA-256(manifest.json):

     openssl dgst -sha256 manifest.json
     openssl ts -reply -in tsa/1.tsr -token_in -text      (shows the time and imprint)

4. evidence.warc.gz holds the HTTP responses in WARC (ISO 28500) for replay tools.

A clean result means "not found in the queried sources at the time shown", not "never exposed".
"""


def build_report(vault: Vault, run_id: str) -> dict:
    run = vault.get_run(run_id) or {}
    findings = vault.findings_for_run(run_id)
    options = run.get("params", {}).get("options", {})
    scored = scoring.score(findings, options)
    conns = linkage.connections(findings)
    counts: dict[str, int] = {}
    for s in scored:
        if s["finding"].category not in ("clear", "error"):
            counts[s["severity"]] = counts.get(s["severity"], 0) + 1
    arts = vault.artifacts_for_run(run_id)
    return {
        "tool_version": __version__, "generated": utcnow(), "run": {k: run.get(k) for k in
                                                                    ("id", "email", "aliases", "started", "finished", "status", "level", "head_hash", "params")},
        "statement": f"Results reflect only the sources queried between {run.get('started')} and {run.get('finished')} (UTC). "
                     "Absence of a finding means 'not found in those sources at that time', not 'never exposed'.",
        "summary": counts,
        "findings": [{
            "id": s["finding"].id, "title": s["finding"].title, "source": s["finding"].source, "tier": s["finding"].tier,
            "category": s["finding"].category, "severity": s["severity"], "confidence": s["confidence"],
            "notes": s["notes"], "detail": s["finding"].detail, "dates": s["finding"].dates, "url": s["finding"].url,
            "locator": s["finding"].locator, "evidence_ids": s["finding"].evidence_ids,
        } for s in scored],
        "identity_connections": conns,
        "top5": conns[:5],
        "timeline": scoring.timeline(findings, options),
        "evidence": {"artifacts": len(arts), "tsa_tokens": [{"tsa_url": t["tsa_url"], "gen_time": t["gen_time"]}
                                                            for t in vault.tsa_tokens(run_id)]},
    }


def _warc(vault: Vault, run_id: str) -> bytes:
    from warcio.statusandheaders import StatusAndHeaders
    from warcio.warcwriter import WARCWriter
    buf = io.BytesIO()
    writer = WARCWriter(buf, gzip=True)
    for a in vault.artifacts_for_run(run_id):
        if a.kind != "http" or a.status is None:
            continue
        url = a.meta.get("final_url") or a.meta.get("url") or "urn:unknown"
        headers = [(k, str(v)) for k, v in a.response_headers.items()
                   if k.lower() not in ("content-encoding", "transfer-encoding", "content-length")]
        http_headers = StatusAndHeaders(f"{a.status} -", headers, protocol="HTTP/1.1")
        rec = writer.create_warc_record(url, "response", payload=io.BytesIO(a.body()), http_headers=http_headers,
                                        warc_headers_dict={"WARC-Date": a.utc_end[:19] + "Z",
                                                           "WARC-Record-ID": f"<urn:uuid:{a.id[:8]}-{a.id[8:12]}-{a.id[12:16]}-{a.id[16:20]}-{a.id[20:]}>"})
        writer.write_record(rec)
    return buf.getvalue()


def export_bundle(vault: Vault, run_id: str, report_html: str) -> bytes:
    run = vault.get_run(run_id) or {}
    report = build_report(vault, run_id)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("report.json", json.dumps(report, indent=2, default=str))
        z.writestr("report.html", report_html)
        z.writestr("manifest.json", run.get("manifest") or "")
        z.writestr("manifest.sig", run.get("signature") or "")
        z.writestr("public_key.pem", vault.public_key_pem())
        z.writestr("VERIFY.txt", VERIFY_TXT)
        for i, t in enumerate(vault.tsa_tokens(run_id), start=1):
            z.writestr(f"tsa/{i}.tsr", bytes(t["token"]))
            z.writestr(f"tsa/{i}.json", json.dumps({"tsa_url": t["tsa_url"], "gen_time": t["gen_time"],
                                                     "imprint_sha256": t["imprint"]}, indent=2))
        for a in vault.artifacts_for_run(run_id):
            stem = f"artifacts/{a.seq:06d}_{a.source}_{(a.label or 'item').replace(':', '-')[:40]}"
            z.writestr(stem + ".bin", a.body())
            z.writestr(stem + ".meta.json", json.dumps({
                "seq": a.seq, "id": a.id, "source": a.source, "kind": a.kind, "label": a.label, "meta": a.meta,
                "status": a.status, "response_headers": a.response_headers, "body_sha256": a.body_sha256,
                "body_size": a.body_size, "tls_cert_sha256": a.tls_cert_sha256, "utc_start": a.utc_start,
                "utc_end": a.utc_end, "record_hash": a.record_hash, "prev_hash": a.prev_hash,
                "chain_hash": a.chain_hash}, indent=2, default=str))
        z.writestr("evidence.warc.gz", _warc(vault, run_id))
    return buf.getvalue()
