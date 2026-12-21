"""Address normalisation and owner-provable alias expansion."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
GMAIL_DOMAINS = ("gmail.com", "googlemail.com")


def normalize(email: str) -> str:
    email = (email or "").strip()
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise ValueError("Not a valid email address")
    return email.lower()


def aliases(email: str) -> list[str]:
    """Variants that reach the same mailbox. Breach data stores addresses as typed, so each is queried."""
    email = normalize(email)
    local, domain = email.split("@", 1)
    out = [email]
    base = local.split("+", 1)[0]

    def add(x: str) -> None:
        if x not in out:
            out.append(x)

    add(f"{base}@{domain}")
    if domain in GMAIL_DOMAINS:
        nodots = base.replace(".", "")
        for d in GMAIL_DOMAINS:
            add(f"{base}@{d}")
            add(f"{nodots}@{d}")
    return out


def same_mailbox(a: str, b: str) -> bool:
    try:
        return normalize(b) in aliases(a) or normalize(a) in aliases(b)
    except ValueError:
        return False


@dataclass
class Identity:
    email: str
    aliases: list[str] = field(default_factory=list)
    level: int = 1                      # 1 = read control proven; 2 = send or account control also proven
    google_token: str | None = None     # in memory only, never persisted

    @property
    def query_set(self) -> list[str]:
        return self.aliases or [self.email]

    @property
    def local(self) -> str:
        return self.email.split("@", 1)[0]

    @property
    def domain(self) -> str:
        return self.email.split("@", 1)[1]
