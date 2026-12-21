"""Tier 1: official sanctions publications, downloaded raw and searched locally.

Nothing about you is sent: the full public files are downloaded and the search
runs on this machine. Each file is kept in the vault with its SHA-256, so a
"not listed" result is itself evidence (which exact file was checked).
"""
from __future__ import annotations

import re

from ..identity import Identity
from ..vault import Artifact, Finding
from . import Collector, Context

LISTS = {
    "ofac": ("OFAC SDN list (US Treasury)",
             "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_ADVANCED.XML"),
    "un": ("UN Security Council Consolidated List", "https://scsanctions.un.org/resources/xml/en/consolidated.xml"),
    "uk": ("UK Sanctions List (FCDO)", "https://docs.fcdo.gov.uk/docs/UK-Sanctions-List.xml"),
    "eu": ("EU Financial Sanctions Files",
           "https://webgate.ec.europa.eu/fsd/fsf/public/files/xmlFullSanctionsList_1_1/content"),
}


class Sanctions(Collector):
    name = "sanctions"
    title = "Sanctions lists: OFAC SDN, UN, UK, EU (raw official files, searched locally)"
    tier = 1
    privacy = "Downloads public files only; your address never leaves the machine."

    async def collect(self, ctx: Context) -> None:
        for key in ctx.settings.sanctions_lists:
            if key not in LISTS:
                continue
            title, url = LISTS[key]
            params, redact = None, ()
            if key == "eu":
                token = ctx.secret("EU_FSF_TOKEN")
                if not token:
                    ctx.http.record(self.name, f"{key}:skipped", {"list": key, "reason": "EU_FSF_TOKEN not set"}, b"")
                    continue
                params, redact = {"token": token}, ("token",)
            await ctx.http.fetch(self.name, url, params=params, redact_params=redact, label=key,
                                 max_bytes=500 * 1024 * 1024, extra_meta={"list": key, "title": title})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            key = a.meta.get("list")
            title = LISTS.get(key, (key, ""))[0]
            if a.kind != "http":
                out.append(Finding(source=self.name, tier=1, category="error", severity="info",
                                   title=f"{title}: not checked ({a.meta.get('reason')})", evidence_ids=[a.id]))
                continue
            if a.status != 200 or a.meta.get("truncated"):
                out.append(Finding(source=self.name, tier=1, category="error", severity="info",
                                   title=f"{title}: could not be checked (HTTP {a.status}, {a.meta.get('error') or 'see evidence'})",
                                   evidence_ids=[a.id]))
                continue
            body = a.body()
            hits = []
            for alias in identity.query_set:
                for m in re.finditer(re.escape(alias.encode()), body, re.IGNORECASE):
                    s, e = max(0, m.start() - 600), min(len(body), m.end() + 600)
                    hits.append({"alias": alias, "offset": m.start(), "context": body[s:e].decode("utf-8", "replace")})
            if hits:
                out.append(Finding(source=self.name, tier=1, category="sanctions", severity="critical",
                                   confidence="high", title=f"Address appears in {title}",
                                   detail={"hits": hits[:10], "file_sha256": a.body_sha256, "file_size": a.body_size},
                                   evidence_ids=[a.id],
                                   locator={"kind": "file_offsets", "artifact_id": a.id,
                                            "offsets": [h["offset"] for h in hits[:10]]}))
            else:
                out.append(Finding(source=self.name, tier=1, category="clear", severity="info", confidence="high",
                                   title=f"Not present in {title}",
                                   detail={"file_sha256": a.body_sha256, "file_size": a.body_size,
                                           "last_modified": a.response_headers.get("last-modified"),
                                           "etag": a.response_headers.get("etag"), "aliases_checked": identity.query_set},
                                   evidence_ids=[a.id]))
        return out
