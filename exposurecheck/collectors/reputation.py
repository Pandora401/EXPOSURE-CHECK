"""Reputation / abuse / targeting signals (Tier 4)."""
from __future__ import annotations

import base64
import hashlib
import json
from urllib.parse import quote

from ..identity import Identity
from ..matching import encoded_forms
from ..vault import Artifact, Finding
from . import Collector, Context, platform_key


class SpamhausHBL(Collector):
    name = "spamhaus_hbl"
    title = "Spamhaus HBL: address used in spam/fraud/malware campaigns (DNS)"
    tier = 4
    requires = ("SPAMHAUS_DQS_KEY",)
    privacy = "DNS query containing only a SHA-1 hash of the address, via your system DNS resolver."

    @staticmethod
    def qname(email: str, key: str) -> str:
        # HBL email lookups: lowercase -> SHA-1 -> Base32 (per Spamhaus HBL documentation)
        h = base64.b32encode(hashlib.sha1(email.strip().lower().encode()).digest()).decode().rstrip("=")
        return f"{h}._email.{key}.hbl.dq.spamhaus.net"

    async def collect(self, ctx: Context) -> None:
        import dns.asyncresolver
        import dns.exception
        import dns.resolver
        key = ctx.secret("SPAMHAUS_DQS_KEY") or ""
        res = dns.asyncresolver.Resolver()
        for alias in ctx.queries():
            q = self.qname(alias, key)
            answer: dict = {"alias": alias}
            try:
                ans = await res.resolve(q, "A", lifetime=10)
                answer.update(rcode="NOERROR", answers=[r.to_text() for r in ans])
            except dns.resolver.NXDOMAIN:
                answer.update(rcode="NXDOMAIN", answers=[])
            except dns.exception.DNSException as exc:
                answer.update(rcode="ERROR", error=f"{type(exc).__name__}: {exc}")
            ctx.http.record(self.name, "dns", {"qname": q.replace(key, "REDACTED"), "rdtype": "A", "alias": alias},
                            json.dumps(answer).encode(), kind="dns")

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            d = a.json() or {}
            answers = d.get("answers") or []
            if any(x.startswith("127.255.255.") for x in answers):
                out.append(Finding(source=self.name, tier=4, category="error", severity="info",
                                   title="Spamhaus refused the query (check DQS key / resolver)",
                                   detail=d, evidence_ids=[a.id]))
            elif any(x.startswith("127.") for x in answers):
                out.append(Finding(source=self.name, tier=4, category="reputation", severity="high",
                                   title=f"Listed on Spamhaus HBL ({', '.join(answers)})",
                                   detail=d, evidence_ids=[a.id]))
        return out


class StopForumSpam(Collector):
    name = "stopforumspam"
    title = "StopForumSpam: registration/forum abuse"
    tier = 4
    privacy = "Sends only an MD5 hash of the address to stopforumspam.org."

    async def collect(self, ctx: Context) -> None:
        for alias in ctx.queries():
            md5 = hashlib.md5(alias.encode()).hexdigest()
            await ctx.http.fetch(self.name, f"https://api.stopforumspam.org/api?emailhash={md5}&json",
                                 label="emailhash", extra_meta={"alias": alias})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            d = (a.json() or {}).get("emailhash") or {}
            if d.get("appears"):
                out.append(Finding(source=self.name, tier=4, category="reputation", severity="medium",
                                   title=f"Reported to StopForumSpam {d.get('frequency', '?')} times (last {d.get('lastseen', '?')})",
                                   detail={**d, "alias": a.meta.get("alias")}, evidence_ids=[a.id],
                                   dates={"last_seen": d.get("lastseen")}))
        return out


class EmailRep(Collector):
    name = "emailrep"
    title = "EmailRep: reputation, leak and abuse flags, linked profiles"
    tier = 4
    requires = ("EMAILREP_API_KEY",)
    privacy = "Sends the address to emailrep.io (TLS)."

    async def collect(self, ctx: Context) -> None:
        await ctx.http.fetch(self.name, f"https://emailrep.io/{quote(ctx.identity.email, safe='@')}",
                             headers={"Key": ctx.secret("EMAILREP_API_KEY") or ""}, label="query")

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            d = a.json() if a.status == 200 else None
            if not isinstance(d, dict):
                continue
            det = d.get("details") or {}
            flags = [("malicious_activity", "high", "Seen in malicious activity"),
                     ("malicious_activity_recent", "high", "Seen in malicious activity recently"),
                     ("blacklisted", "medium", "Listed on an abuse blocklist"),
                     ("credentials_leaked_recent", "high", "Credentials leaked recently"),
                     ("credentials_leaked", "medium", "Credentials leaked"),
                     ("spam", "low", "Associated with spam"),
                     ("spoofable", "low", "Address domain is spoofable (weak SPF/DMARC)")]
            for key, sev, title in flags:
                if det.get(key):
                    out.append(Finding(source=self.name, tier=4, category="reputation", severity=sev,
                                       title=f"EmailRep: {title}", detail={"flag": key, "reputation": d.get("reputation"),
                                                                           "first_seen": det.get("first_seen"),
                                                                           "last_seen": det.get("last_seen")},
                                       evidence_ids=[a.id]))
            for prof in det.get("profiles") or []:
                out.append(Finding(source=self.name, tier=4, category="identity", severity="low",
                                   title=f"Public profile linked to this address: {platform_key(prof)}",
                                   detail={"profile": prof}, evidence_ids=[a.id], identity_attrs=["account"],
                                   accessibility="public", connection=platform_key(prof)))
        return out


class URLScan(Collector):
    name = "urlscan"
    title = "urlscan.io: phishing/scanned URLs embedding your address"
    tier = 4
    requires = ("URLSCAN_API_KEY",)
    privacy = "Sends the address (plain, URL-encoded, base64) as search terms to urlscan.io (TLS)."

    async def collect(self, ctx: Context) -> None:
        ctx.http.set_rate(self.name, 20)
        h = {"API-Key": ctx.secret("URLSCAN_API_KEY") or ""}
        email = ctx.identity.email
        forms = {"plain": email, **encoded_forms(email)}
        for form, term in forms.items():
            await ctx.http.fetch(self.name, "https://urlscan.io/api/v1/search/", headers=h,
                                 params={"q": f'"{term}"', "size": 100}, label="search", extra_meta={"form": form})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out, seen = [], set()
        for a in artifacts:
            for r in ((a.json() or {}).get("results") or []) if a.status == 200 else []:
                uid = r.get("_id") or (r.get("task") or {}).get("uuid")
                if not uid or uid in seen:
                    continue
                seen.add(uid)
                task, page = r.get("task") or {}, r.get("page") or {}
                out.append(Finding(
                    source=self.name, tier=4, category="phishing", severity="high",
                    title=f"Scanned URL embeds your address ({page.get('domain') or 'unknown domain'}, {str(task.get('time', ''))[:10]})",
                    detail={"task_url": task.get("url"), "page_url": page.get("url"), "domain": page.get("domain"),
                            "ip": page.get("ip"), "country": page.get("country"), "time": task.get("time"),
                            "form": a.meta.get("form")},
                    evidence_ids=[a.id], dates={"scanned": task.get("time")},
                    locator={"kind": "urlscan", "uuid": uid, "screenshot": r.get("screenshot"),
                             "result": f"https://urlscan.io/result/{uid}/"}))
        return out


class OTX(Collector):
    name = "otx"
    title = "AlienVault OTX: address as an indicator in threat reports"
    tier = 4
    requires = ("OTX_API_KEY",)
    privacy = "Sends the address as a search term to otx.alienvault.com (TLS)."

    async def collect(self, ctx: Context) -> None:
        await ctx.http.fetch(self.name, "https://otx.alienvault.com/api/v1/search/pulses",
                             headers={"X-OTX-API-KEY": ctx.secret("OTX_API_KEY") or ""},
                             params={"q": ctx.identity.email, "limit": 20}, label="pulses")

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            for p in ((a.json() or {}).get("results") or []) if a.status == 200 else []:
                url = f"https://otx.alienvault.com/pulse/{p.get('id')}"
                out.append(Finding(source=self.name, tier=4, category="reputation", severity="medium",
                                   title=f"Mentioned in threat-intel pulse: {p.get('name')}",
                                   detail={k: p.get(k) for k in ("id", "name", "created", "modified", "tags", "author_name")},
                                   evidence_ids=[a.id], url=url, dates={"created": p.get("created")},
                                   locator={"kind": "live_web", "url": url}))
        return out
