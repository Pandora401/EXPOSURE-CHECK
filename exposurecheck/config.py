"""Paths, non-secret settings and secret lookup.

Secrets (API keys, SMTP password) are never written to disk by this tool.
They come from environment variables (EXPOSURECHECK_<NAME>) or the OS
keyring (Windows Credential Manager), set with `python -m exposurecheck keys set NAME`.
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("EXPOSURECHECK_DATA", PKG_DIR.parent / "data")).resolve()
# Where "Finish" saves the self-contained HTML report. Kept outside DATA_DIR so the wipe never touches it.
OUT_DIR = Path(os.environ.get("EXPOSURECHECK_OUT", PKG_DIR.parent / "reports")).resolve()
KEYRING_SERVICE = "exposurecheck"


def verification_required() -> bool:
    """Ownership verification gate. ON unless EXPOSURECHECK_VERIFICATION=off (testing only).

    Deliberately an environment setting read at start-up, not a web setting, so nothing
    reachable from a browser can switch the gate off.
    """
    return os.environ.get("EXPOSURECHECK_VERIFICATION", "on").strip().lower() not in ("off", "0", "false", "no")

SECRET_NAMES = {
    "HIBP_API_KEY": "Have I Been Pwned API v3 key",
    "INTELX_API_KEY": "Intelligence X API key",
    "SPAMHAUS_DQS_KEY": "Spamhaus Data Query Service key (HBL)",
    "EMAILREP_API_KEY": "EmailRep (Sublime Security) key",
    "URLSCAN_API_KEY": "urlscan.io API key",
    "OTX_API_KEY": "AlienVault OTX key",
    "GITHUB_TOKEN": "GitHub token (no scopes needed; enables code search)",
    "BRAVE_API_KEY": "Brave Search API subscription token",
    "WHOISXML_API_KEY": "WhoisXML API key (reverse WHOIS)",
    "EU_FSF_TOKEN": "EU Financial Sanctions Files download token",
    "SMTP_PASSWORD": "Password / app password for the SMTP relay that sends verification codes",
}


@dataclass
class Settings:
    # Egress
    proxy: str = ""                 # e.g. socks5://127.0.0.1:1080 (VPN/Tor SOCKS port)
    require_proxy: bool = False     # kill switch: refuse all outbound HTTP if no proxy set
    user_agent: str = "exposurecheck/0.1"
    # Verification mail relay
    smtp_host: str = ""
    smtp_port: int = 587            # 587 = STARTTLS, 465 = implicit TLS
    smtp_user: str = ""
    smtp_from: str = ""
    # Sources
    intelx_api_root: str = "https://free.intelx.io"   # paid keys: https://2.intelx.io
    hibp_rpm: int = 10
    whoisxml_mode: str = "preview"  # "preview" = count only (free), "purchase" = domain list
    google_client_secret: str = ""  # path to OAuth client JSON (Desktop app) for Gmail Tier 0
    tsa_urls: list[str] = field(default_factory=lambda: ["https://freetsa.org/tsr", "http://timestamp.digicert.com"])
    sanctions_lists: list[str] = field(default_factory=lambda: ["ofac", "un", "uk", "eu"])
    session_minutes: int = 120

    @classmethod
    def load(cls) -> "Settings":
        p = DATA_DIR / "settings.json"
        if not p.exists():
            # Containers: DATA_DIR is RAM-only, so start from a read-only mounted file if given.
            p = Path(os.environ.get("EXPOSURECHECK_SETTINGS_FILE", "")) if os.environ.get("EXPOSURECHECK_SETTINGS_FILE") else p
        if p.is_file():
            raw = json.loads(p.read_text(encoding="utf-8"))
            known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__}
            return cls(**known)
        return cls()

    def save(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        (DATA_DIR / "settings.json").write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")


def get_secret(name: str) -> str | None:
    val = os.environ.get(f"EXPOSURECHECK_{name}")
    if val:
        return val
    try:
        import keyring
        return keyring.get_password(KEYRING_SERVICE, name)
    except Exception:
        return None


def set_secret(name: str, value: str) -> None:
    import keyring
    keyring.set_password(KEYRING_SERVICE, name, value)


def delete_secret(name: str) -> None:
    import keyring
    try:
        keyring.delete_password(KEYRING_SERVICE, name)
    except Exception:
        pass


def configured_secrets() -> dict[str, bool]:
    return {n: bool(get_secret(n)) for n in SECRET_NAMES}


def ensure_dirs() -> None:
    for sub in ("", "blobs", "keys", "uploads"):
        (DATA_DIR / sub).mkdir(parents=True, exist_ok=True)
