"""Identity linkage: group findings into connections, score them, pick the top 5, attach fixes.

Score = Identifiability x Accessibility x Confidence   (max 10)
"""
from __future__ import annotations

import json
from collections import defaultdict
from functools import lru_cache

from .config import PKG_DIR
from .vault import Finding

WEIGHTS = {"address": 4, "name": 3, "photo": 3, "phone": 3, "employer": 2, "dob": 2, "username": 1}
ATTR_LABELS = {"address": "postal address", "name": "real name", "photo": "photo", "phone": "phone number",
               "employer": "employer / job", "dob": "date of birth", "username": "username", "account": "account exists",
               "location": "location", "social": "social profiles", "web_presence": "published on the web",
               "gender": "gender", "ip": "IP address"}
ACCESS = {"public": 1.0, "logged_in": 0.7, "breach": 0.5}
ACCESS_LABELS = {"public": "anyone, no login", "logged_in": "logged-in or paying users", "breach": "breach / criminal markets"}

MANUAL_PLATFORMS = [
    {"key": "Facebook", "url": "https://www.facebook.com/login/identify/",
     "how": "Enter the address and press Search. Look at the account card it shows (name, photo). Do NOT press 'Continue' / 'Send code'."},
    {"key": "Google", "url": "https://accounts.google.com/",
     "how": "Use a private window. Enter the address and press Next. Note whether the password screen shows your name or photo, then close the window without signing in."},
    {"key": "X (Twitter)", "url": "https://x.com/i/flow/password_reset",
     "how": "Enter the address. Note whether it finds an account and what masked contact details it shows. Stop before sending a code."},
    {"key": "LinkedIn", "url": "https://www.linkedin.com/checkpoint/rp/request-password-reset",
     "how": "Submitting sends a reset code to your own inbox (harmless). It only confirms an account exists; LinkedIn does not reveal the name here."},
    {"key": "Instagram", "url": "https://www.instagram.com/accounts/password/reset/",
     "how": "Submitting sends a login link to your own inbox (harmless). Note whether it says an account exists and what it shows."},
]


@lru_cache(maxsize=1)
def remediation_library() -> dict:
    return json.loads((PKG_DIR / "remediation.json").read_text(encoding="utf-8"))


def remediation_key(connection: str) -> str:
    c = (connection or "").lower()
    # data-type prefixes first: "Breach: LinkedIn ..." needs breach advice, not LinkedIn privacy settings
    for k, key in (("infostealer", "stealer"), ("breach:", "breach"), ("leak:", "breach"), ("paste:", "paste"),
                   ("web:", "web_page"), ("mailbox", "mail_rules"), ("keys.openpgp.org", "pgp_openpgp"),
                   ("keyserver", "pgp_sks"), ("whois", "whois"),
                   ("facebook", "facebook"), ("linkedin", "linkedin"), ("twitter", "x"), ("instagram", "instagram"),
                   ("google", "google"), ("github", "github"), ("gravatar", "gravatar")):
        if k in c:
            return key
    return "unknown_registration"


def remediation_for(connection: str) -> dict:
    lib = remediation_library()["entries"]
    key = remediation_key(connection)
    return {"key": key, **lib.get(key, lib["unknown_registration"])}


def latest_manual(findings: list[Finding]) -> list[Finding]:
    """Keep only the most recent manual check per platform, so a re-check after fixing replaces the old one."""
    latest: dict[str, Finding] = {}
    others = []
    for f in findings:
        if f.source == "manual":
            prev = latest.get(f.connection or "")
            if prev is None or (f.created or "") > (prev.created or ""):
                latest[f.connection or ""] = f
        else:
            others.append(f)
    return others + list(latest.values())


def connections(findings: list[Finding]) -> list[dict]:
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in latest_manual(findings):
        if f.connection and (f.identity_attrs or f.source == "manual"):
            groups[f.connection].append(f)
    out = []
    for conn, fs in groups.items():
        attrs = sorted(set().union(*[set(f.identity_attrs or []) for f in fs]))
        if not attrs:
            continue  # e.g. a manual re-check that now shows nothing
        identifiability = min(10, sum(WEIGHTS.get(a, 1) for a in attrs))
        access_key = max((f.accessibility or "breach" for f in fs), key=lambda a: ACCESS.get(a, 0.5))
        sources = sorted({f.source for f in fs if f.identity_attrs})
        confidence = 1.0 if len(sources) >= 2 else 0.6
        score = round(identifiability * ACCESS.get(access_key, 0.5) * confidence, 2)
        rem = remediation_for(conn)
        out.append({
            "connection": conn, "score": score, "identifiability": identifiability,
            "accessibility": access_key, "accessibility_label": ACCESS_LABELS.get(access_key, access_key),
            "confidence": confidence, "sources": sources, "attributes": attrs,
            "attribute_labels": [ATTR_LABELS.get(a, a) for a in attrs],
            "why": [{"id": f.id, "title": f.title, "source": f.source} for f in fs][:8],
            "fixable": rem.get("fixable"), "remediation": rem,
            "high_risk": score >= 7 and access_key == "public",
        })
    out.sort(key=lambda c: (-c["score"], c["connection"]))
    return out


def top5(findings: list[Finding]) -> list[dict]:
    return connections(findings)[:5]
