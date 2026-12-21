"""Tier 0 uploads: suspect .eml messages, Google Takeout access logs, DMARC aggregate reports.

Uploaded bytes are stored verbatim as evidence; parsing is local. The optional
ASN lookup for sign-in IPs uses Team Cymru's DNS service (the IPs go to your
DNS resolver and Cymru) and is off unless you tick it.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from collections import Counter, defaultdict
from email import message_from_bytes, policy
from email.utils import getaddresses, parseaddr

from lxml import etree

from .identity import Identity, same_mailbox
from .vault import Artifact, Finding

SAFE_XML = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
RECEIVED_RE = re.compile(r"from\s+(?P<from>\S+)(?:.*?\[(?P<ip>[0-9a-fA-F:.]+)\])?.*?by\s+(?P<by>\S+)", re.S | re.I)


def analyze_eml(art: Artifact, identity: Identity, dnsfunc=None) -> list[Finding]:
    import dkim
    raw = art.body()
    msg = message_from_bytes(raw, policy=policy.default)
    received = []
    for h in msg.get_all("Received", []) or []:
        flat = re.sub(r"\s+", " ", str(h))
        m = RECEIVED_RE.search(flat)
        date = flat.rsplit(";", 1)[1].strip() if ";" in flat else None
        received.append({"from": m.group("from") if m else None, "ip": m.group("ip") if m else None,
                         "by": m.group("by") if m else None, "date": date, "raw": flat[:500]})
    try:
        dkim_ok = dkim.verify(raw, dnsfunc=dnsfunc) if dnsfunc else dkim.verify(raw)
    except Exception:
        dkim_ok = False
    from_addr = parseaddr(str(msg.get("From", "")))[1].lower()
    reply_to = [a for _, a in getaddresses(msg.get_all("Reply-To", []) or [])]
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1].lower()
    detail = {
        "subject": str(msg.get("Subject", "")), "from": from_addr, "reply_to": reply_to, "return_path": return_path,
        "date": str(msg.get("Date", "")), "message_id": str(msg.get("Message-ID", "")),
        "authentication_results": [str(x) for x in msg.get_all("Authentication-Results", []) or []],
        "arc_seals": len(msg.get_all("ARC-Seal", []) or []), "dkim_local_verify": bool(dkim_ok),
        "received_chain": received, "origin_ip": next((r["ip"] for r in reversed(received) if r["ip"]), None),
    }
    auth = " ".join(detail["authentication_results"]).lower()
    spoof_signals = []
    if not dkim_ok:
        spoof_signals.append("DKIM signature missing or invalid")
    if "dmarc=fail" in auth:
        spoof_signals.append("receiver recorded DMARC fail")
    if "spf=fail" in auth or "spf=softfail" in auth:
        spoof_signals.append("receiver recorded SPF fail")
    if reply_to and from_addr and all(r.lower() != from_addr for r in reply_to):
        spoof_signals.append(f"Reply-To differs from From ({', '.join(reply_to)})")
    if return_path and from_addr and return_path.split("@")[-1] != from_addr.split("@")[-1]:
        spoof_signals.append("Return-Path domain differs from From domain")
    uses_you = same_mailbox(identity.email, from_addr) if from_addr else False
    if uses_you and spoof_signals:
        sev, title = "high", "Message forged to look like it came from your address"
    elif spoof_signals:
        sev, title = "medium", f"Suspicious message from {from_addr or 'unknown sender'}"
    else:
        sev, title = "info", f"Message from {from_addr or 'unknown sender'} passed authentication"
    detail["signals"] = spoof_signals
    return [Finding(source="upload.eml", tier=0, category="firstparty", severity=sev, confidence="high",
                    title=title, detail=detail, evidence_ids=[art.id])]


def _pick(cols: list[str], *needles: str) -> str | None:
    for c in cols:
        lc = c.lower()
        if all(n in lc for n in needles):
            return c
    return None


def analyze_access_log(art: Artifact, identity: Identity, asn: dict[str, str] | None = None) -> list[Finding]:
    """Google Takeout 'Access log activity' (CSV). Column names vary by export; matched by keyword."""
    text = art.body().decode("utf-8-sig", "replace")
    rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        return [Finding(source="upload.accesslog", tier=0, category="error", severity="info",
                        title="Access log: no rows found", evidence_ids=[art.id])]
    cols = list(rows[0].keys())
    c_ip = _pick(cols, "ip")
    c_time = _pick(cols, "time") or _pick(cols, "date")
    c_country = _pick(cols, "country")
    c_ua = _pick(cols, "agent")
    if not c_ip:
        return [Finding(source="upload.accesslog", tier=0, category="error", severity="info",
                        title=f"Access log: no IP column found (columns: {', '.join(cols[:12])})", evidence_ids=[art.id])]
    ips: dict[str, dict] = defaultdict(lambda: {"count": 0, "countries": set(), "agents": set(), "times": []})
    countries = Counter()
    events = []
    for r in rows:
        ip = (r.get(c_ip) or "").strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        cc = (r.get(c_country) or "").strip() if c_country else ""
        t = (r.get(c_time) or "").strip() if c_time else ""
        e = ips[ip]
        e["count"] += 1
        if cc:
            e["countries"].add(cc)
            countries[cc] += 1
        if c_ua and r.get(c_ua):
            e["agents"].add(r[c_ua][:200])
        if t:
            e["times"].append(t)
        events.append((t, cc, ip))
    home = countries.most_common(1)[0][0] if countries else None
    out = [Finding(source="upload.accesslog", tier=0, category="firstparty", severity="info", confidence="high",
                   title=f"Access log: {len(ips)} distinct IPs, {sum(countries.values())} geolocated events",
                   detail={"countries": dict(countries), "most_common_country": home,
                           "ips": {ip: {"count": v["count"], "countries": sorted(v["countries"]),
                                        "asn": (asn or {}).get(ip), "agents": sorted(v["agents"])[:5],
                                        "first": min(v["times"]) if v["times"] else None,
                                        "last": max(v["times"]) if v["times"] else None}
                                   for ip, v in sorted(ips.items(), key=lambda kv: -kv[1]["count"])[:200]}},
                   evidence_ids=[art.id])]
    for cc, n in countries.items():
        if home and cc != home:
            sample = [ip for ip, v in ips.items() if cc in v["countries"]][:10]
            out.append(Finding(source="upload.accesslog", tier=0, category="firstparty", severity="high",
                               confidence="medium", title=f"Account activity from {cc} ({n} events): confirm it was you",
                               detail={"country": cc, "events": n, "sample_ips": sample,
                                       "asn": {ip: (asn or {}).get(ip) for ip in sample}}, evidence_ids=[art.id]))
    events.sort()
    for (t1, c1, ip1), (t2, c2, ip2) in zip(events, events[1:]):
        if c1 and c2 and c1 != c2 and t1[:13] == t2[:13]:  # same hour (ISO-like timestamps)
            out.append(Finding(source="upload.accesslog", tier=0, category="firstparty", severity="high",
                               confidence="medium", title=f"Impossible travel: {c1} -> {c2} within the same hour",
                               detail={"from": [t1, c1, ip1], "to": [t2, c2, ip2]}, evidence_ids=[art.id]))
            break
    return out


def analyze_dmarc(art: Artifact, identity: Identity) -> list[Finding]:
    root = etree.fromstring(art.body(), SAFE_XML)
    org = root.findtext(".//report_metadata/org_name")
    out, total, failing = [], 0, defaultdict(int)
    for rec in root.iter("record"):
        ip = rec.findtext("row/source_ip")
        count = int(rec.findtext("row/count") or 0)
        dk = rec.findtext("row/policy_evaluated/dkim")
        spf = rec.findtext("row/policy_evaluated/spf")
        total += count
        if dk != "pass" and spf != "pass":
            failing[ip] += count
    for ip, n in sorted(failing.items(), key=lambda kv: -kv[1]):
        out.append(Finding(source="upload.dmarc", tier=0, category="firstparty", severity="high" if n >= 10 else "medium",
                           confidence="high", title=f"{n} message(s) sent as your domain from {ip} failed DKIM and SPF",
                           detail={"reporter": org, "source_ip": ip, "count": n}, evidence_ids=[art.id]))
    if not out:
        out.append(Finding(source="upload.dmarc", tier=0, category="clear", severity="info", confidence="high",
                           title=f"DMARC report from {org}: all {total} messages aligned", evidence_ids=[art.id]))
    return out


async def cymru_asn(ips: list[str]) -> dict[str, str]:
    import dns.asyncresolver
    res = dns.asyncresolver.Resolver()
    out = {}
    for ip in ips[:50]:
        try:
            addr = ipaddress.ip_address(ip)
            if addr.version == 4:
                q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
            else:
                q = ".".join(reversed(addr.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
            ans = await res.resolve(q, "TXT", lifetime=5)
            asn = ans[0].to_text().strip('"').split("|")[0].strip().split()[0]
            name = await res.resolve(f"AS{asn}.asn.cymru.com", "TXT", lifetime=5)
            out[ip] = f"AS{asn} " + name[0].to_text().strip('"').split("|")[-1].strip()
        except Exception:
            continue
    return out


def parse_upload(art: Artifact, identity: Identity) -> list[Finding]:
    kind = art.meta.get("upload_kind")
    if kind == "eml":
        return analyze_eml(art, identity)
    if kind == "accesslog":
        return analyze_access_log(art, identity, art.meta.get("asn"))
    if kind == "dmarc":
        return analyze_dmarc(art, identity)
    return []


def asn_json(d: dict) -> str:
    return json.dumps(d)
