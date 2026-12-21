"""Tier 0 (first-party): Gmail settings an attacker uses to persist, via read-only OAuth.

Also provides verification method C (Google account control). Requires a
Google Cloud OAuth client of type "Desktop app" (JSON path in Settings) and
the optional package google-auth-oauthlib. The access token lives in memory
only and is discarded when the session ends.
"""
from __future__ import annotations

from ..identity import Identity
from ..vault import Artifact, Finding
from . import Collector, Context

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
API = "https://gmail.googleapis.com/gmail/v1/users/me"


def run_oauth_flow(client_secret_path: str, proxy: str = "") -> tuple[str, str]:
    """Blocking: opens the system browser for consent. Returns (access_token, profile_email)."""
    import httpx
    from google_auth_oauthlib.flow import InstalledAppFlow
    flow = InstalledAppFlow.from_client_secrets_file(client_secret_path, scopes=SCOPES)
    creds = flow.run_local_server(host="127.0.0.1", port=0, open_browser=True,
                                  authorization_prompt_message="", success_message="Signed in. You can close this tab.")
    with httpx.Client(proxy=proxy or None, trust_env=False, timeout=20) as c:
        r = c.get(f"{API}/profile", headers={"Authorization": f"Bearer {creds.token}"})
        r.raise_for_status()
        email = r.json()["emailAddress"].lower()
    return creds.token, email


class GmailSettings(Collector):
    name = "gmail"
    title = "Gmail (Tier 0): forwarding, filters, send-as, delegates"
    tier = 0
    group = "firstparty"
    optional_module = "google_auth_oauthlib"
    min_level = 2
    privacy = "Reads your own Gmail settings from Google with a read-only token you grant."

    def available(self, settings, identity: Identity | None = None):
        ok, why = super().available(settings, identity)
        if ok and identity is not None and not identity.google_token:
            return False, "sign in with Google on the verification page first"
        return ok, why

    async def collect(self, ctx: Context) -> None:
        h = {"Authorization": f"Bearer {ctx.identity.google_token}"}
        for label, path in (("profile", "profile"), ("filters", "settings/filters"),
                            ("forwarding", "settings/forwardingAddresses"), ("autoforward", "settings/autoForwarding"),
                            ("sendas", "settings/sendAs"), ("imap", "settings/imap"), ("pop", "settings/pop"),
                            ("delegates", "settings/delegates")):
            await ctx.http.fetch(self.name, f"{API}/{path}", headers=h, label=label)

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:
        out = []
        by = {a.label: a for a in artifacts if a.status == 200}
        if (a := by.get("autoforward")) and (a.json() or {}).get("enabled"):
            d = a.json()
            out.append(Finding(source=self.name, tier=0, category="firstparty", severity="critical", confidence="high",
                               title=f"Auto-forwarding is ON to {d.get('emailAddress')}: confirm you set this up",
                               detail=d, evidence_ids=[a.id]))
        if a := by.get("forwarding"):
            for fwd in (a.json() or {}).get("forwardingAddresses") or []:
                out.append(Finding(source=self.name, tier=0, category="firstparty", severity="high", confidence="high",
                                   title=f"Forwarding address registered: {fwd.get('forwardingEmail')} ({fwd.get('verificationStatus')})",
                                   detail=fwd, evidence_ids=[a.id]))
        if a := by.get("filters"):
            for flt in (a.json() or {}).get("filter") or []:
                act = flt.get("action") or {}
                removes = set(act.get("removeLabelIds") or [])
                adds = set(act.get("addLabelIds") or [])
                risky = act.get("forward") or "TRASH" in adds or ("INBOX" in removes and "UNREAD" in removes)
                if risky:
                    out.append(Finding(source=self.name, tier=0, category="firstparty", severity="high", confidence="high",
                                       title="Mail filter that forwards, deletes or silently archives mail: confirm it is yours",
                                       detail=flt, evidence_ids=[a.id]))
        if a := by.get("sendas"):
            for s in (a.json() or {}).get("sendAs") or []:
                if not s.get("isPrimary"):
                    out.append(Finding(source=self.name, tier=0, category="firstparty", severity="medium", confidence="high",
                                       title=f"Extra 'send mail as' identity: {s.get('sendAsEmail')}",
                                       detail=s, evidence_ids=[a.id]))
        if a := by.get("delegates"):
            for d in (a.json() or {}).get("delegates") or []:
                out.append(Finding(source=self.name, tier=0, category="firstparty", severity="high", confidence="high",
                                   title=f"Mailbox delegate: {d.get('delegateEmail')}", detail=d, evidence_ids=[a.id]))
        for label in ("imap", "pop"):
            if (a := by.get(label)) and (a.json() or {}).get("enabled"):
                out.append(Finding(source=self.name, tier=0, category="firstparty", severity="info", confidence="high",
                                   title=f"{label.upper()} access is enabled (disable if you don't use a mail app)",
                                   detail=a.json(), evidence_ids=[a.id]))
        return out
