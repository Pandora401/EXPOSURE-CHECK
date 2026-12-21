"""Ownership verification.

A  One-time code + magic link sent to the address (proves read control).
B  DKIM-signed message *from* the address containing a nonce (proves send control).
C  Google OAuth with matching profile address (proves account control) - see collectors/gmail.py.

Privacy: smtplib normally announces the machine's hostname in EHLO and
make_msgid() embeds it in Message-ID; both are overridden here. Dates are
sent in UTC so the local timezone is not disclosed.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import smtplib
import ssl
import time
from dataclasses import dataclass
from datetime import timezone
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import formatdate, getaddresses, make_msgid, parsedate_to_datetime

from .config import Settings, get_secret
from .identity import normalize, same_mailbox

CODE_TTL = 600
MAX_ATTEMPTS = 5
DKIM_TTL = 3600


class VerificationError(Exception):
    pass


def _h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass
class PendingOtp:
    email: str
    code_hash: str
    link_hash: str
    expires: float
    attempts: int = 0


@dataclass
class DkimChallenge:
    email: str
    nonce: str
    issued: float


def send_mail(settings: Settings, to: str, subject: str, body: str) -> None:
    if not settings.smtp_host:
        raise VerificationError("No SMTP relay configured. Set it on the Settings page (see README).")
    sender = settings.smtp_from or settings.smtp_user
    if not sender or "@" not in sender:
        raise VerificationError("Set 'smtp_from' (the address codes are sent from).")
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(usegmt=True)
    msg["Message-ID"] = make_msgid(domain=sender.split("@", 1)[1])
    msg.set_content(body)
    ctx = ssl.create_default_context()
    password = get_secret("SMTP_PASSWORD")
    if settings.smtp_port == 465:
        server: smtplib.SMTP = smtplib.SMTP_SSL(settings.smtp_host, 465, local_hostname="localhost",
                                                context=ctx, timeout=30)
    else:
        server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, local_hostname="localhost", timeout=30)
        server.ehlo()
        if not server.has_extn("starttls"):
            server.quit()
            raise VerificationError("SMTP server does not offer STARTTLS; refusing to send in clear text.")
        server.starttls(context=ctx)
        server.ehlo()
    try:
        if settings.smtp_user:
            if not password:
                raise VerificationError("SMTP_PASSWORD secret not set (python -m exposurecheck keys set SMTP_PASSWORD).")
            server.login(settings.smtp_user, password)
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except Exception:
            pass


class Verifier:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.pending: dict[str, PendingOtp] = {}
        self.dkim: dict[str, DkimChallenge] = {}

    # ----------------------------------------------------------- method A
    def start_otp(self, sid: str, email: str, base_url: str, sender=send_mail) -> str:
        email = normalize(email)
        code = f"{secrets.randbelow(10**8):08d}"
        link = secrets.token_urlsafe(32)
        self.pending[sid] = PendingOtp(email, _h(code), _h(link), time.time() + CODE_TTL)
        body = (
            "Someone (hopefully you) asked to run an exposure check on this address.\n\n"
            f"Verification code: {code}\n\n"
            f"Or open this link in the same browser as the tool:\n{base_url}/verify/link?t={link}\n\n"
            "It expires in 10 minutes and works once. If this wasn't you, ignore this message.\n"
        )
        sender(self.settings, email, "Exposure check verification code", body)
        return email

    def check_code(self, sid: str, code: str) -> str:
        p = self.pending.get(sid)
        if not p:
            raise VerificationError("No verification in progress. Request a new code.")
        if time.time() > p.expires:
            self.pending.pop(sid, None)
            raise VerificationError("Code expired. Request a new one.")
        if p.attempts >= MAX_ATTEMPTS:
            self.pending.pop(sid, None)
            raise VerificationError("Too many attempts. Request a new code.")
        p.attempts += 1
        if not hmac.compare_digest(_h(re.sub(r"\s", "", code or "")), p.code_hash):
            raise VerificationError(f"Wrong code ({MAX_ATTEMPTS - p.attempts} attempts left).")
        self.pending.pop(sid, None)
        return p.email

    def check_link(self, sid: str, token: str) -> str:
        p = self.pending.get(sid)
        if not p or time.time() > p.expires or not hmac.compare_digest(_h(token or ""), p.link_hash):
            raise VerificationError("Link invalid or expired. Open it in the browser where you requested it.")
        self.pending.pop(sid, None)
        return p.email

    # ----------------------------------------------------------- method B
    def new_dkim_challenge(self, sid: str, email: str) -> str:
        nonce = "EXPOSURECHECK-" + secrets.token_hex(8).upper()
        self.dkim[sid] = DkimChallenge(normalize(email), nonce, time.time())
        return nonce

    def check_dkim(self, sid: str, raw: bytes) -> dict:
        ch = self.dkim.get(sid)
        if not ch:
            raise VerificationError("No DKIM challenge issued for this session.")
        if time.time() - ch.issued > DKIM_TTL:
            raise VerificationError("Challenge expired; generate a new one.")
        result = verify_dkim_message(raw, ch.email, ch.nonce, ch.issued)
        if result["ok"]:
            self.dkim.pop(sid, None)
        return result


def verify_dkim_message(raw: bytes, expected_email: str, nonce: str, issued: float, dnsfunc=None) -> dict:
    import dkim

    msg = message_from_bytes(raw, policy=policy.default)
    checks: dict[str, bool | str] = {}
    froms = getaddresses(msg.get_all("From", []))
    from_addr = froms[0][1].lower() if len(froms) == 1 else ""
    checks["single_from"] = len(froms) == 1
    checks["from_matches"] = bool(from_addr) and same_mailbox(expected_email, from_addr)
    text = str(msg.get("Subject", ""))
    try:
        body_part = msg.get_body(preferencelist=("plain", "html"))
        text += "\n" + (body_part.get_content() if body_part else "")
    except Exception:
        pass
    checks["nonce_present"] = nonce in text
    try:
        dt = parsedate_to_datetime(str(msg.get("Date")))
        if dt.tzinfo is None:  # "-0000" means UTC with unknown origin zone (RFC 5322)
            dt = dt.replace(tzinfo=timezone.utc)
        sent = dt.timestamp()
        checks["date_fresh"] = issued - 300 <= sent <= issued + DKIM_TTL
    except Exception:
        checks["date_fresh"] = False
    from_domain = from_addr.split("@", 1)[1] if "@" in from_addr else ""
    sigs = msg.get_all("DKIM-Signature", []) or []
    passed_domains = []
    d = dkim.DKIM(raw)
    for idx, sig in enumerate(sigs):
        m = re.search(r"(?:^|;)\s*d\s*=\s*([^;\s]+)", re.sub(r"\s+", " ", str(sig)))
        sdom = m.group(1).lower() if m else ""
        try:
            ok = d.verify(idx=idx, dnsfunc=dnsfunc) if dnsfunc else d.verify(idx=idx)
        except Exception:
            ok = False
        if ok and sdom and (from_domain == sdom or from_domain.endswith("." + sdom)):
            passed_domains.append(sdom)
    checks["dkim_signatures"] = str(len(sigs))
    checks["dkim_aligned_pass"] = bool(passed_domains)
    ok = all(checks[k] for k in ("single_from", "from_matches", "nonce_present", "date_fresh", "dkim_aligned_pass"))
    return {"ok": ok, "checks": checks, "from": from_addr, "dkim_domains": passed_domains}
