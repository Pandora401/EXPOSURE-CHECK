"""Breach and credential-theft sources: HIBP (Tier 3), Hudson Rock and Intelligence X (Tier 2)."""
from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import quote

from ..identity import Identity
from ..vault import Artifact, Finding
from . import Collector, Context

DATA_CLASS_ATTRS = {
    "Names": "name", "Phone numbers": "phone", "Physical addresses": "address", "Dates of birth": "dob",
    "Employers": "employer", "Job titles": "employer", "Profile photos": "photo", "Usernames": "username",
    "Social media profiles": "social", "Geographic locations": "location", "Genders": "gender",
    "IP addresses": "ip",
}
SECRET_CLASSES = {"Passwords", "Password hints", "Auth tokens", "Security questions and answers",
                  "Historical passwords", "Partial credit card data", "Credit cards", "Bank account numbers"}


def _strip_html(s: str) -> str:
    return re.sub(r"<[^>]+>", "", s or "")


class HIBP(Collector):
    name = "hibp"
    title = "Have I Been Pwned: verified breaches, pastes, stealer logs"
    tier = 3
    requires = ("HIBP_API_KEY",)
    privacy = "Sends the address to haveibeenpwned.com (TLS)."

    async def collect(self, ctx: Context) -> None:
        ctx.http.set_rate(self.name, ctx.settings.hibp_rpm)
        headers = {"hibp-api-key": ctx.secret("HIBP_API_KEY") or ""}
        base = "https://haveibeenpwned.com/api/v3"
        for alias in ctx.queries():
            q = quote(alias, safe="")
            for label, path in (("breachedaccount", f"breachedaccount/{q}?truncateResponse=false"),
                                ("pasteaccount", f"pasteaccount/{q}"),
                                ("stealerlogsbyemail", f"stealerlogsbyemail/{q}")):
                for attempt in range(3):
                    r = await ctx.http.fetch(self.name, f"{base}/{path}", headers=headers, label=label,
                                             extra_meta={"alias": alias, "attempt": attempt})
                    if r.status != 429:
                        break
                    await asyncio.sleep(min(float(r.headers.get("retry-after", "6") or 6), 30))

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        breaches: dict[str, dict] = {}
        findings: list[Finding] = []
        for a in artifacts:
            if a.status != 200:
                continue
            data = a.json() or []
            alias = a.meta.get("alias")
            if a.label == "breachedaccount":
                for b in data:
                    entry = breaches.setdefault(b.get("Name"), {"b": b, "aliases": [], "ev": []})
                    entry["aliases"].append(alias)
                    entry["ev"].append(a.id)
            elif a.label == "pasteaccount":
                for p in data:
                    url = None
                    src, pid = p.get("Source"), p.get("Id")
                    if src == "Pastebin":
                        url = f"https://pastebin.com/{pid}"
                    elif src == "AdHocUrl":
                        url = pid
                    elif src == "JustPaste":
                        url = f"https://justpaste.it/{pid}"
                    findings.append(Finding(
                        source=self.name, tier=3, category="paste", severity="medium",
                        title=f"Address in a public paste ({src}, {str(p.get('Date') or 'undated')[:10]})",
                        detail={**p, "alias": alias}, evidence_ids=[a.id], url=url,
                        locator={"kind": "live_web", "url": url} if url else None,
                        dates={"paste": p.get("Date")}, connection=f"Paste: {src}", accessibility="public"))
            elif a.label == "stealerlogsbyemail" and data:
                findings.append(Finding(
                    source=self.name, tier=3, category="stealer", severity="critical",
                    title=f"Credentials for this address found in infostealer logs ({len(data)} sites)",
                    detail={"domains": data, "alias": alias}, evidence_ids=[a.id],
                    connection="Infostealer logs", accessibility="breach"))
        for name, e in breaches.items():
            b = e["b"]
            classes = b.get("DataClasses") or []
            if b.get("IsFabricated"):
                sev = "info"
            elif b.get("IsStealerLog") or b.get("IsMalware"):
                sev = "critical"
            elif SECRET_CLASSES.intersection(classes):
                sev = "high"
            elif b.get("IsSpamList"):
                sev = "low"
            else:
                sev = "medium"
            attrs = sorted({DATA_CLASS_ATTRS[c] for c in classes if c in DATA_CLASS_ATTRS})
            findings.append(Finding(
                source=self.name, tier=3, category="breach", severity=sev,
                confidence="medium" if b.get("IsVerified") else "low",
                title=f"{b.get('Title') or name} breach ({b.get('BreachDate')})",
                detail={
                    "name": name, "domain": b.get("Domain"), "breach_date": b.get("BreachDate"),
                    "added_date": b.get("AddedDate"), "pwn_count": b.get("PwnCount"), "data_classes": classes,
                    "is_verified": b.get("IsVerified"), "is_fabricated": b.get("IsFabricated"),
                    "is_sensitive": b.get("IsSensitive"), "is_spam_list": b.get("IsSpamList"),
                    "description": _strip_html(b.get("Description", "")), "aliases": e["aliases"],
                },
                evidence_ids=e["ev"], identity_attrs=attrs, accessibility="breach",
                connection=f"Breach: {b.get('Title') or name}",
                url=f"https://haveibeenpwned.com/PwnedWebsites#{name}",
                dates={"breach": b.get("BreachDate"), "added": b.get("AddedDate")}))
        return findings


class HudsonRock(Collector):
    name = "hudsonrock"
    title = "Hudson Rock Cavalier: infostealer infections (free OSINT endpoint)"
    tier = 2
    privacy = "Sends the address to cavalier.hudsonrock.com (TLS)."

    async def collect(self, ctx: Context) -> None:
        ctx.http.set_rate(self.name, 20)
        for alias in ctx.queries()[:2]:
            await ctx.http.fetch(self.name, "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email",
                                 params={"email": alias}, label="search-by-email", extra_meta={"alias": alias})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out, seen = [], set()
        for a in artifacts:
            data = a.json() if a.status == 200 else None
            if not isinstance(data, dict):
                continue
            for s in data.get("stealers") or []:
                key = (s.get("date_compromised"), s.get("computer_name"), s.get("malware_path"))
                if key in seen:
                    continue
                seen.add(key)
                out.append(Finding(
                    source=self.name, tier=2, category="stealer", severity="critical",
                    title=f"Infostealer infection on a device that used this address ({str(s.get('date_compromised') or '?')[:10]})",
                    detail={k: s.get(k) for k in ("date_compromised", "stealer_family", "computer_name",
                                                  "operating_system", "malware_path", "antiviruses", "ip",
                                                  "total_corporate_services", "total_user_services",
                                                  "top_logins", "top_passwords")},
                    evidence_ids=[a.id], connection="Infostealer logs", accessibility="breach",
                    dates={"compromised": s.get("date_compromised")}))
        return out


def line_excerpt_transform(emails: list[str], max_hits: int = 20, max_line: int = 1000):
    """Keep only the lines that contain the address (no neighbouring third-party records)."""
    needles = [e.lower().encode() for e in emails]

    def tf(body: bytes) -> tuple[bytes, dict]:
        low = body.lower()
        hits = []
        for n in needles:
            start = 0
            while len(hits) < max_hits:
                i = low.find(n, start)
                if i < 0:
                    break
                ls = body.rfind(b"\n", 0, i) + 1
                le = body.find(b"\n", i)
                le = len(body) if le < 0 else le
                line = body[ls:le][:max_line]
                hits.append({"offset": i, "length": len(n), "line": body.count(b"\n", 0, i) + 1,
                             "col": i - ls + 1, "text": line.decode("utf-8", "replace")})
                start = i + len(n)
        return json.dumps({"hits": hits}).encode(), {"excerpt_hits": len(hits)}
    return tf


INTELX_STATUS_DONE = {1, 2}


class IntelX(Collector):
    name = "intelx"
    title = "Intelligence X: original leak files, pastes, darknet (raw-file index)"
    tier = 2
    requires = ("INTELX_API_KEY",)
    privacy = "Sends the address to the Intelligence X API (TLS). Step-up verification also pulls the matching lines of each source file."

    async def collect(self, ctx: Context) -> None:
        root = ctx.settings.intelx_api_root.rstrip("/")
        h = {"x-key": ctx.secret("INTELX_API_KEY") or ""}
        ctx.http.set_rate(self.name, 30)
        records: list[dict] = []
        for alias in ctx.queries()[:2]:
            r = await ctx.http.fetch(self.name, f"{root}/intelligent/search", method="POST", headers=h,
                                     json_body={"term": alias, "maxresults": 100, "media": 0, "sort": 2,
                                                "terminate": [], "timeout": 0},
                                     label="search", extra_meta={"alias": alias})
            sid = (r.json() or {}).get("id") if r.ok else None
            if not sid:
                continue
            for attempt in range(10):
                rr = await ctx.http.fetch(self.name, f"{root}/intelligent/search/result", headers=h,
                                          params={"id": sid, "limit": 100}, label="result",
                                          extra_meta={"alias": alias, "attempt": attempt})
                js = rr.json() or {}
                records.extend(js.get("records") or [])
                if not rr.ok or js.get("status") in INTELX_STATUS_DONE:
                    break
                await asyncio.sleep(2)
        if ctx.identity.level < 2:
            return
        tf = line_excerpt_transform(ctx.queries())
        seen = set()
        for rec in records:
            sysid = rec.get("systemid")
            if not sysid or sysid in seen or len(seen) >= 10:
                continue
            seen.add(sysid)
            await ctx.http.fetch(self.name, f"{root}/file/read", headers=h,
                                 params={"type": 0, "systemid": sysid, "bucket": rec.get("bucket", "")},
                                 label="file_excerpt", max_bytes=50 * 1024 * 1024, store_transform=tf,
                                 extra_meta={"systemid": sysid, "bucket": rec.get("bucket")})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        excerpts = {a.meta.get("systemid"): a for a in artifacts if a.label == "file_excerpt" and a.status == 200}
        recs: dict[str, tuple[dict, str]] = {}
        for a in artifacts:
            if a.label != "result" or a.status != 200:
                continue
            for rec in (a.json() or {}).get("records") or []:
                if rec.get("systemid"):
                    recs.setdefault(rec["systemid"], (rec, a.id))
        out = []
        for sysid, (rec, ev) in recs.items():
            bucket = rec.get("bucket") or ""
            sev = "high" if bucket.startswith("leaks") else "medium" if bucket.startswith(("pastes", "darknet", "dumpster")) else "low"
            ex = excerpts.get(sysid)
            locator = {"kind": "intelx_ref", "systemid": sysid, "bucket": bucket,
                       "url": f"https://intelx.io/?did={sysid}"}
            evidence = [ev]
            if ex is not None:
                locator = {"kind": "leak_excerpt", "artifact_id": ex.id, "systemid": sysid, "bucket": bucket,
                           "full_file_sha256": ex.meta.get("full_body_sha256"),
                           "full_file_size": ex.meta.get("full_body_size")}
                evidence.append(ex.id)
            out.append(Finding(
                source=self.name, tier=2, category="leak", severity=sev,
                title=f"{rec.get('name') or 'Unnamed item'} [{rec.get('bucketh') or bucket}]",
                detail={k: rec.get(k) for k in ("systemid", "storageid", "bucket", "bucketh", "name", "date",
                                                "added", "media", "mediah", "size", "xscore")},
                evidence_ids=evidence, locator=locator, accessibility="breach",
                connection=f"Leak: {bucket or 'unknown'}", dates={"leak": rec.get("date"), "added": rec.get("added")}))
        return out
