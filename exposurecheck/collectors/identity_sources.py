"""Sources that can resolve the address to a person (identity-linkage module)."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import types
from urllib.parse import quote, unquote, urlsplit

from .. import locator
from ..identity import Identity
from ..matching import text_fragment_url, Match
from ..vault import Artifact, Finding
from . import Collector, Context, platform_key


def _looks_like_name(s: str) -> bool:
    s = (s or "").strip()
    return bool(re.match(r"^[^\W\d_][\w'.-]+(?:\s+[^\W\d_][\w'.-]+)+$", s, re.UNICODE))


def _fragment(url: str, email: str) -> str:
    return text_fragment_url(url, Match("plain", email))


class GitHub(Collector):
    name = "github"
    title = "GitHub: commits, profiles and code containing the address"
    tier = 4
    group = "identity"
    privacy = "Sends the address as a search term to api.github.com (TLS). GITHUB_TOKEN optional (enables code search)."

    async def collect(self, ctx: Context) -> None:
        token = ctx.secret("GITHUB_TOKEN")
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if token:
            h["Authorization"] = f"Bearer {token}"
        ctx.http.set_rate(self.name, 25 if token else 9)
        api = "https://api.github.com"
        for alias in ctx.queries():
            for label, q in (("commits_author", f"author-email:{alias}"), ("commits_committer", f"committer-email:{alias}")):
                await ctx.http.fetch(self.name, f"{api}/search/commits", headers=h, label=label,
                                     params={"q": q, "per_page": 50}, extra_meta={"alias": alias})
            await ctx.http.fetch(self.name, f"{api}/search/users", headers=h, label="users",
                                 params={"q": f"{alias} in:email"}, extra_meta={"alias": alias})
        if not token:
            return
        r = await ctx.http.fetch(self.name, f"{api}/search/code", label="code",
                                 headers={**h, "Accept": "application/vnd.github.text-match+json"},
                                 params={"q": f'"{ctx.identity.email}"', "per_page": 20})
        from .breach import line_excerpt_transform
        tf = line_excerpt_transform(ctx.queries())
        for item in ((r.json() or {}).get("items") or [])[:10]:
            html_url = item.get("html_url") or ""
            if "/blob/" not in html_url:
                continue
            repo = (item.get("repository") or {}).get("full_name")
            ref_path = html_url.split("/blob/", 1)[1]
            await ctx.http.fetch(self.name, f"https://raw.githubusercontent.com/{repo}/{ref_path}",
                                 label="code_raw", max_bytes=5 * 1024 * 1024, store_transform=tf,
                                 extra_meta={"html_url": html_url, "repo": repo, "path": item.get("path")})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out: list[Finding] = []
        authors: dict[tuple, dict] = {}
        for a in artifacts:
            if a.status != 200:
                continue
            data = a.json() or {}
            if a.label.startswith("commits_"):
                role = a.label.split("_", 1)[1]
                for it in data.get("items") or []:
                    c = (it.get("commit") or {}).get(role) or {}
                    login = (it.get(role) or {}).get("login")
                    if not c.get("name") and not login:
                        continue
                    key = (c.get("name"), login)
                    e = authors.setdefault(key, {"repos": set(), "first": it, "ev": set(), "count": 0, "dates": []})
                    e["repos"].add((it.get("repository") or {}).get("full_name"))
                    e["ev"].add(a.id)
                    e["count"] += 1
                    e["dates"].append(c.get("date"))
            elif a.label == "users":
                for u in data.get("items") or []:
                    out.append(Finding(
                        source=self.name, tier=4, category="identity", severity="medium",
                        title=f"GitHub account '{u.get('login')}' shows this address publicly",
                        detail={"login": u.get("login"), "profile": u.get("html_url")}, evidence_ids=[a.id],
                        identity_attrs=["username", "photo"], accessibility="public", connection="GitHub",
                        url=u.get("html_url"), locator={"kind": "live_web", "url": u.get("html_url")}))
            elif a.label == "code_raw":
                for hit in (data.get("hits") or [])[:5]:
                    url = f"{a.meta.get('html_url')}#L{hit['line']}"
                    out.append(Finding(
                        source=self.name, tier=4, category="exposure", severity="medium",
                        title=f"Address in public code: {a.meta.get('repo')}/{a.meta.get('path')} line {hit['line']}",
                        detail={"repo": a.meta.get("repo"), "path": a.meta.get("path"), "line": hit["line"],
                                "text": hit["text"][:300]},
                        evidence_ids=[a.id], url=url, accessibility="public", connection="GitHub",
                        identity_attrs=["web_presence"],
                        locator={"kind": "github_line", "url": url, "line": hit["line"], "text": hit["text"][:300]}))
        for (name, login), e in authors.items():
            attrs = ["name"] if _looks_like_name(name or "") else ["username"]
            if login:
                attrs.append("username")
            commit_url = e["first"].get("html_url")
            patch = f"{commit_url}.patch" if commit_url else None
            out.append(Finding(
                source=self.name, tier=4, category="identity", severity="low",
                title=f"{e['count']} public commit(s) by '{name}'" + (f" (account {login})" if login else ""),
                detail={"author_name": name, "login": login, "repos": sorted(r for r in e["repos"] if r)[:20],
                        "commit_count": e["count"], "first_commit_url": commit_url,
                        "date_range": [min(d for d in e["dates"] if d), max(d for d in e["dates"] if d)] if any(e["dates"]) else None},
                evidence_ids=sorted(e["ev"]), identity_attrs=sorted(set(attrs)), accessibility="public",
                connection="GitHub", url=commit_url,
                locator={"kind": "live_web", "url": patch, "text_fragment_url": _fragment(patch, identity.email)} if patch else None))
        return out


class Gravatar(Collector):
    name = "gravatar"
    title = "Gravatar: public profile tied to the address hash"
    tier = 4
    group = "identity"
    privacy = "Sends only a SHA-256 hash of the address to api.gravatar.com."

    async def collect(self, ctx: Context) -> None:
        for alias in ctx.queries()[:3]:
            h = hashlib.sha256(alias.strip().lower().encode()).hexdigest()
            await ctx.http.fetch(self.name, f"https://api.gravatar.com/v3/profiles/{h}", label="profile",
                                 extra_meta={"alias": alias})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            p = a.json() if a.status == 200 else None
            if not isinstance(p, dict) or not p.get("hash"):
                continue
            attrs = ["photo"]
            if p.get("display_name"):
                attrs.append("name" if _looks_like_name(p["display_name"]) else "username")
            if p.get("location"):
                attrs.append("location")
            if p.get("company") or p.get("job_title"):
                attrs.append("employer")
            out.append(Finding(
                source=self.name, tier=4, category="identity", severity="medium",
                title=f"Public Gravatar profile: {p.get('display_name') or p.get('hash')[:12]}",
                detail={k: p.get(k) for k in ("display_name", "profile_url", "avatar_url", "location", "job_title",
                                              "company", "description", "pronouns")},
                evidence_ids=[a.id], identity_attrs=attrs, accessibility="public", connection="Gravatar",
                url=p.get("profile_url"), locator={"kind": "live_web", "url": p.get("profile_url")}))
            for acc in p.get("verified_accounts") or []:
                if acc.get("is_hidden"):
                    continue
                label = acc.get("service_label") or acc.get("service_type") or "account"
                out.append(Finding(
                    source=self.name, tier=4, category="identity", severity="medium",
                    title=f"Gravatar publicly links this address to your {label} account",
                    detail=acc, evidence_ids=[a.id], identity_attrs=["account", "username"], accessibility="public",
                    connection=platform_key(acc.get("service_type") or label), url=acc.get("url"),
                    locator={"kind": "live_web", "url": acc.get("url")} if acc.get("url") else None))
        return out


def armored_uids(text: str) -> list[str]:
    """Minimal OpenPGP parser: return User ID packets (tag 13) from an ASCII-armored key."""
    m = re.search(r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", text, re.S)
    if not m:
        return []
    lines = m.group(1).strip("\r\n").splitlines()
    if any(":" in ln for ln in lines[:5]) and "" in [ln.strip() for ln in lines]:
        lines = lines[[ln.strip() for ln in lines].index("") + 1:]
    b64 = "".join(ln.strip() for ln in lines if ln.strip() and not ln.startswith("="))
    try:
        data = base64.b64decode(b64)
    except ValueError:
        return []
    uids, i = [], 0
    while i < len(data):
        tb = data[i]
        i += 1
        if not tb & 0x80:
            break
        if tb & 0x40:
            tag = tb & 0x3F
            if i >= len(data):
                break
            l1 = data[i]
            i += 1
            if l1 < 192:
                length = l1
            elif l1 < 224:
                length = ((l1 - 192) << 8) + data[i] + 192
                i += 1
            elif l1 == 255:
                length = int.from_bytes(data[i:i + 4], "big")
                i += 4
            else:
                break  # partial lengths are not used in key material
        else:
            tag = (tb >> 2) & 0x0F
            lt = tb & 3
            if lt == 0:
                length, i = data[i], i + 1
            elif lt == 1:
                length, i = int.from_bytes(data[i:i + 2], "big"), i + 2
            elif lt == 2:
                length, i = int.from_bytes(data[i:i + 4], "big"), i + 4
            else:
                length = len(data) - i
        body = data[i:i + length]
        i += length
        if tag == 13:
            uids.append(body.decode("utf-8", "replace"))
    return uids


def _uid_name(uid: str) -> str:
    return uid.split("<", 1)[0].strip().strip('"')


class PGP(Collector):
    name = "pgp"
    title = "PGP keyservers: published keys naming you"
    tier = 4
    group = "identity"
    privacy = "Sends the address to keys.openpgp.org and keyserver.ubuntu.com (TLS)."

    async def collect(self, ctx: Context) -> None:
        for alias in ctx.queries()[:3]:
            await ctx.http.fetch(self.name, f"https://keys.openpgp.org/vks/v1/by-email/{quote(alias, safe='')}",
                                 label="openpgp", extra_meta={"alias": alias})
            await ctx.http.fetch(self.name, "https://keyserver.ubuntu.com/pks/lookup", label="sks_index",
                                 params={"op": "index", "options": "mr", "search": alias}, extra_meta={"alias": alias})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            if a.status != 200:
                continue
            alias = a.meta.get("alias") or identity.email
            if a.label == "openpgp":
                uids = armored_uids(a.text())
                srv, fixable = "keys.openpgp.org", "yes"
                url = f"https://keys.openpgp.org/search?q={quote(alias, safe='')}"
            else:
                uids = [unquote(ln.split(":")[1]) for ln in a.text().splitlines() if ln.startswith("uid:")]
                srv, fixable = "keyserver.ubuntu.com (SKS network)", "no"
                url = f"https://keyserver.ubuntu.com/pks/lookup?search={quote(alias, safe='')}&op=index"
            uids = [u for u in uids if alias.lower() in u.lower()] or uids
            if not uids:
                continue
            names = sorted({_uid_name(u) for u in uids if _uid_name(u)})
            out.append(Finding(
                source=self.name, tier=4, category="identity", severity="medium" if names else "low",
                title=f"PGP key on {srv}" + (f" names: {', '.join(names)}" if names else ""),
                detail={"server": srv, "uids": uids, "removable": fixable}, evidence_ids=[a.id],
                identity_attrs=["name"] if any(_looks_like_name(n) for n in names) else ["username"],
                accessibility="public", connection=f"PGP: {srv}", url=url,
                locator={"kind": "live_web", "url": url, "text_fragment_url": _fragment(url, alias)}))
        return out


class WhoisXML(Collector):
    name = "whoisxml"
    title = "Reverse WHOIS (historic): domains registered with the address"
    tier = 4
    group = "identity"
    requires = ("WHOISXML_API_KEY",)
    privacy = "Sends the address to WhoisXML API (TLS). 'preview' mode returns a count only and costs no credits."

    async def collect(self, ctx: Context) -> None:
        await ctx.http.fetch(self.name, "https://reverse-whois.whoisxmlapi.com/api/v2", method="POST",
                             json_body={"apiKey": ctx.secret("WHOISXML_API_KEY"), "searchType": "historic",
                                        "mode": ctx.settings.whoisxml_mode, "punycode": True,
                                        "basicSearchTerms": {"include": [ctx.identity.email]}},
                             redact_json=("apiKey",), label="reverse_whois")

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            d = a.json() if a.status == 200 else None
            if not isinstance(d, dict) or not d.get("domainsCount"):
                continue
            out.append(Finding(
                source=self.name, tier=4, category="identity", severity="medium",
                title=f"Registrant email on {d['domainsCount']} domain(s) in historic WHOIS",
                detail={"domains_count": d.get("domainsCount"), "domains": (d.get("domainsList") or [])[:50],
                        "note": "Historic WHOIS records usually carry registrant name, postal address and phone."},
                evidence_ids=[a.id], identity_attrs=["name", "address", "phone"], accessibility="logged_in",
                connection="WHOIS records"))
        return out


class BraveSearch(Collector):
    name = "brave"
    title = "Brave Search: web pages publishing the address (+ offline snapshots)"
    tier = 4
    group = "identity"
    requires = ("BRAVE_API_KEY",)
    privacy = ("Sends the address to the Brave Search API, then downloads each result page (plain HTTP, no "
               "JavaScript): those sites see your IP, as with any visit.")

    async def collect(self, ctx: Context) -> None:
        h = {"X-Subscription-Token": ctx.secret("BRAVE_API_KEY") or "", "Accept": "application/json"}
        ctx.http.set_rate(self.name, 50)
        local, domain = ctx.identity.email.split("@", 1)
        urls: list[str] = []
        for label, q in (("exact", f'"{ctx.identity.email}"'), ("split", f'"{local}" "{domain}"')):
            r = await ctx.http.fetch(self.name, "https://api.search.brave.com/res/v1/web/search", headers=h,
                                     params={"q": q, "count": 20}, label=label)
            for res in ((r.json() or {}).get("web") or {}).get("results") or []:
                if res.get("url") and res["url"] not in urls:
                    urls.append(res["url"])
        for u in urls[:10]:
            if urlsplit(u).scheme in ("http", "https"):
                await locator.capture(ctx, u, extra_meta={"found_by": self.name})

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        """Search results + offline snapshots (the runner passes snapshots captured by this collector)."""
        snaps = {a.meta.get("page_url"): a for a in artifacts if a.source == locator.SNAPSHOT_SOURCE and a.status == 200}
        out, seen = [], set()
        for a in artifacts:
            if a.source != self.name or a.status != 200:
                continue
            for res in ((a.json() or {}).get("web") or {}).get("results") or []:
                url = res.get("url")
                if not url or url in seen:
                    continue
                seen.add(url)
                snap = snaps.get(url)
                loc = locator.analyze(snap, identity.query_set) if snap is not None else None
                confirmed = bool(loc and loc["matches"])
                if loc is None or not confirmed:
                    loc = {"kind": "live_web", "url": url, "text_fragment_url": _fragment(url, identity.email),
                           **({"artifact_id": snap.id, "note": "Snapshot taken but the address was not found in the "
                               "raw page (it may be rendered by JavaScript or removed)."} if snap is not None else {})}
                out.append(Finding(
                    source=self.name, tier=4, category="exposure", severity="medium" if confirmed else "low",
                    confidence="high" if confirmed else "low",
                    title=("Address published on " if confirmed else "Possible mention on ") + (urlsplit(url).hostname or url),
                    detail={"url": url, "title": res.get("title"), "snippet": res.get("description"), "query": a.label,
                            "occurrences": len(loc.get("matches") or []) if confirmed else 0},
                    evidence_ids=[a.id] + ([snap.id] if snap is not None else []), url=url,
                    identity_attrs=["web_presence"], accessibility="public",
                    connection=f"Web: {urlsplit(url).hostname}", locator=loc))
        return out


class Holehe(Collector):
    name = "holehe"
    title = "holehe: sites where the address is registered (runs locally)"
    tier = 4
    group = "identity"
    optional_module = "holehe"
    default_enabled = False
    privacy = ("Contacts ~120 websites directly from this machine with your address (via your proxy if set). "
               "Password-recovery modules are excluded so no reset emails are sent.")

    async def collect(self, ctx: Context) -> None:
        import httpx
        import holehe
        from holehe.core import get_functions, import_submodules
        modules = import_submodules("holehe.modules")
        websites = get_functions(modules, types.SimpleNamespace(nopasswordrecovery=True))
        out: list[dict] = []
        async with httpx.AsyncClient(proxy=ctx.settings.proxy or None, timeout=10, trust_env=False) as client:
            sem = asyncio.Semaphore(15)

            async def one(fn):
                async with sem:
                    try:
                        await fn(ctx.identity.email, client, out)
                    except Exception as exc:
                        out.append({"name": getattr(fn, "__name__", "?"), "error": f"{type(exc).__name__}"})
            await asyncio.gather(*(one(f) for f in websites))
        ctx.http.record(self.name, "holehe", {"version": getattr(holehe, "__version__", None),
                                              "modules": len(websites), "via_proxy": bool(ctx.settings.proxy)},
                        json.dumps(out, default=str).encode(), kind="local-tool")

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        for a in artifacts:
            for r in a.json() or []:
                if not r.get("exists"):
                    continue
                attrs = ["account"]
                if r.get("phoneNumber"):
                    attrs.append("phone")
                dom = r.get("domain") or r.get("name")
                out.append(Finding(
                    source=self.name, tier=4, category="identity", severity="low",
                    title=f"Account registered on {dom}",
                    detail={k: r.get(k) for k in ("name", "domain", "method", "emailrecovery", "phoneNumber", "others")},
                    evidence_ids=[a.id], identity_attrs=attrs, accessibility="public",
                    connection=platform_key(dom or "")))
        return out
