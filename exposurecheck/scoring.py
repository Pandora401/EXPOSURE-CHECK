"""Severity/confidence adjustment, corroboration and timeline. Derived at read time (findings stay immutable)."""
from __future__ import annotations

import re

from .vault import Finding

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def _domain_root(d: str | None) -> str | None:
    if not d:
        return None
    d = d.lower().strip()
    parts = d.split(".")
    return parts[-2] if len(parts) >= 2 else d


def corroboration_keys(findings: list[Finding]) -> dict[str, str]:
    """Map finding id -> corroboration key (same breach / same infection seen by independent sources)."""
    breach_roots = {r for f in findings if f.category == "breach"
                    for r in [_domain_root((f.detail or {}).get("domain")) or ((f.detail or {}).get("name") or "").lower()] if r}
    keys: dict[str, str] = {}
    for f in findings:
        d = f.detail or {}
        if f.category == "breach":
            k = _domain_root(d.get("domain")) or (d.get("name") or "").lower()
        elif f.category == "stealer":
            k = "stealer"
        elif f.category == "leak":
            name = (d.get("name") or "").lower()
            k = next((r for r in breach_roots if r and re.search(rf"\b{re.escape(r)}\b", name)), None)
        else:
            k = None
        if k:
            keys[f.id or ""] = k
    return keys


def score(findings: list[Finding], options: dict | None = None) -> list[dict]:
    options = options or {}
    lpc = options.get("last_password_change") or ""
    keys = corroboration_keys(findings)
    tiers_by_key: dict[str, set] = {}
    for f in findings:
        if f.id in keys:
            tiers_by_key.setdefault(keys[f.id], set()).add((f.tier, f.source))
    out = []
    for f in findings:
        sev, conf, notes = f.severity, f.confidence, []
        d = f.detail or {}
        if f.category == "breach":
            if d.get("is_fabricated"):
                conf, sev = "informational", "info"
                notes.append("HIBP flags this breach as fabricated.")
            breach_date = (f.dates or {}).get("breach") or ""
            if sev == "high" and lpc and breach_date and breach_date < lpc:
                sev = "medium"
                notes.append("Breach predates your last password change.")
            elif sev == "high" and lpc:
                notes.append("Breach is after your last password change: the leaked password may still be in use.")
        k = keys.get(f.id or "")
        independent = {s for _, s in tiers_by_key.get(k, set())} if k else set()
        if k and len(independent) >= 2:
            conf = "high"
            notes.append(f"Corroborated by {len(independent)} independent sources.")
        elif conf not in ("high", "informational"):
            conf = {0: "high", 1: "high", 2: "medium", 3: "medium"}.get(f.tier, "low") if conf != "low" else "low"
        out.append({"finding": f, "severity": sev, "confidence": conf, "notes": notes,
                    "severity_label": SEV_LABEL.get(sev, sev)})
    out.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["finding"].tier, x["finding"].title))
    return out


def timeline(findings: list[Finding], options: dict | None = None) -> list[dict]:
    options = options or {}
    events = []
    labels = {"breach": "breach happened", "added": "added to HIBP", "compromised": "device infected",
              "paste": "pasted", "leak": "leak dated", "scanned": "URL scanned", "last_seen": "last seen",
              "created": "reported"}
    for f in findings:
        for k, v in (f.dates or {}).items():
            if v:
                events.append({"date": str(v)[:10], "what": f"{f.title}: {labels.get(k, k)}", "finding_id": f.id,
                               "severity": f.severity})
    if options.get("last_password_change"):
        events.append({"date": options["last_password_change"][:10], "what": "You last changed your password",
                       "finding_id": None, "severity": "info"})
    events.sort(key=lambda e: e["date"])
    return events
