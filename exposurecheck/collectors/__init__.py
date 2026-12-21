"""Collector plugin framework.

Contract (from the plan): `collect(ctx)` only fetches and stores raw artifacts;
`parse(artifacts, identity)` is pure and can be re-run on stored evidence at any time.
"""
from __future__ import annotations

import importlib.util
from dataclasses import dataclass, field
from typing import Callable

from ..config import Settings, get_secret
from ..identity import Identity
from ..net import SafeClient
from ..vault import Artifact, Finding, Vault


@dataclass
class Context:
    run_id: str
    identity: Identity
    http: SafeClient
    vault: Vault
    settings: Settings
    options: dict = field(default_factory=dict)
    log: Callable[[str], None] = lambda msg: None

    def secret(self, name: str) -> str | None:
        return get_secret(name)

    def queries(self) -> list[str]:
        if self.options.get("include_aliases", True):
            return self.identity.query_set
        return [self.identity.email]


class Collector:
    name = ""
    title = ""
    tier = 4
    group = "exposure"                # exposure | identity | firstparty
    requires: tuple[str, ...] = ()    # secret names
    optional_module: str | None = None
    default_enabled = True
    min_level = 1
    privacy = ""                      # what leaves the machine, shown in the UI

    def available(self, settings: Settings, identity: Identity | None = None) -> tuple[bool, str]:
        missing = [s for s in self.requires if not get_secret(s)]
        if missing:
            return False, "needs " + ", ".join(missing)
        if self.optional_module and importlib.util.find_spec(self.optional_module) is None:
            return False, f"optional package '{self.optional_module}' not installed"
        if identity is not None and identity.level < self.min_level:
            return False, "needs step-up verification (DKIM reply or Google sign-in)"
        return True, "ready"

    async def collect(self, ctx: Context) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def parse(self, artifacts: list[Artifact], identity: Identity) -> list[Finding]:  # pragma: no cover
        raise NotImplementedError


def registry() -> dict[str, Collector]:
    from . import breach, gmail, identity_sources, reputation, sanctions
    items: list[Collector] = [
        sanctions.Sanctions(),
        breach.HIBP(), breach.HudsonRock(), breach.IntelX(),
        reputation.SpamhausHBL(), reputation.StopForumSpam(), reputation.EmailRep(),
        reputation.URLScan(), reputation.OTX(),
        identity_sources.GitHub(), identity_sources.Gravatar(), identity_sources.PGP(),
        identity_sources.WhoisXML(), identity_sources.BraveSearch(), identity_sources.Holehe(),
        gmail.GmailSettings(),
    ]
    return {c.name: c for c in items}


PLATFORM_NAMES = {
    "facebook": "Facebook", "fb": "Facebook", "meta": "Facebook", "linkedin": "LinkedIn",
    "twitter": "X (Twitter)", "x": "X (Twitter)", "instagram": "Instagram", "github": "GitHub",
    "google": "Google", "gmail": "Google", "youtube": "Google", "gravatar": "Gravatar",
    "microsoft": "Microsoft", "office365": "Microsoft", "skype": "Microsoft", "pinterest": "Pinterest",
    "tumblr": "Tumblr", "reddit": "Reddit", "spotify": "Spotify", "snapchat": "Snapchat",
    "tiktok": "TikTok", "amazon": "Amazon", "apple": "Apple", "adobe": "Adobe", "discord": "Discord",
    "vimeo": "Vimeo", "wordpress": "WordPress", "flickr": "Flickr", "quora": "Quora", "imgur": "Imgur",
}


def platform_key(name: str) -> str:
    n = (name or "").strip().lower()
    if "." in n:
        parts = n.split(".")
        n = parts[-2] if len(parts) >= 2 else parts[0]
    return PLATFORM_NAMES.get(n, n[:1].upper() + n[1:] if n else "Unknown")
