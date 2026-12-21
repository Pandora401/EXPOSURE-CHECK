"""Find an address in untrusted text/HTML in all its common disguises, and build locators.

Locators follow W3C Web Annotation selectors (TextQuoteSelector, TextPositionSelector)
and URL Text Fragments (#:~:text=...) so a live page can be opened with the match
highlighted by the browser itself. The fragment part of a URL is never sent to the server.
"""
from __future__ import annotations

import base64
import re
from dataclasses import asdict, dataclass
from urllib.parse import quote, unquote

from lxml import html as lxml_html


@dataclass
class Match:
    form: str           # plain, obfuscated, urlencoded, base64, mailto, cfemail
    exact: str
    start: int = -1     # offsets into extracted text (-1 for attribute-level matches)
    end: int = -1
    prefix: str = ""
    suffix: str = ""
    line: int | None = None
    col: int | None = None
    where: str = "text"  # text, attribute
    element: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def decode_cfemail(hexstr: str) -> str:
    """Cloudflare email obfuscation: first byte is the XOR key for the remaining bytes."""
    data = bytes.fromhex(hexstr)
    key = data[0]
    return bytes(b ^ key for b in data[1:]).decode("utf-8", errors="replace")


def _obfuscated_pattern(email: str) -> re.Pattern:
    local, domain = email.split("@", 1)
    at = r"\s*(?:@|\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\}|\s+at\s+|&#0*64;|&commat;)\s*"
    dot = r"\s*(?:\.|\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|\s+dot\s+)\s*"
    lp = dot.join(re.escape(p) for p in local.split("."))
    dp = dot.join(re.escape(p) for p in domain.split("."))
    return re.compile(rf"(?<![\w.+-]){lp}{at}{dp}(?![\w-])", re.IGNORECASE)


def encoded_forms(email: str) -> dict[str, str]:
    b = email.encode()
    return {
        "urlencoded": quote(email, safe=""),
        "base64": base64.b64encode(b).decode().rstrip("="),
        "base64url": base64.urlsafe_b64encode(b).decode().rstrip("="),
    }


def _line_col(text: str, pos: int) -> tuple[int, int]:
    line = text.count("\n", 0, pos) + 1
    col = pos - (text.rfind("\n", 0, pos) + 1) + 1
    return line, col


def _context(text: str, start: int, end: int, words: int = 4) -> tuple[str, str]:
    before = text[max(0, start - 200):start]
    after = text[end:end + 200]
    pre_words = re.findall(r"\S+\s*", before)[-words:]
    suf_words = re.findall(r"\s*\S+", after)[:words]
    return "".join(pre_words).strip(), "".join(suf_words).strip()


def find_in_text(text: str, emails: list[str]) -> list[Match]:
    """Search plain text for each address (and its disguises). Overlapping hits are de-duplicated."""
    found: list[Match] = []
    seen: set[tuple[int, int]] = set()
    lower = text.lower()
    for email in emails:
        email = email.lower()
        # plain (case-insensitive) and obfuscated spellings
        for m in _obfuscated_pattern(email).finditer(text):
            span = (m.start(), m.end())
            if span in seen:
                continue
            seen.add(span)
            form = "plain" if m.group(0).lower() == email else "obfuscated"
            pre, suf = _context(text, *span)
            ln, col = _line_col(text, span[0])
            found.append(Match(form, m.group(0), span[0], span[1], pre, suf, ln, col))
        for form, enc in encoded_forms(email).items():
            hay, needle = (lower, enc.lower()) if form == "urlencoded" else (text, enc)
            for m in re.finditer(re.escape(needle), hay):
                span = (m.start(), m.end())
                if span in seen:
                    continue
                seen.add(span)
                pre, suf = _context(text, *span)
                ln, col = _line_col(text, span[0])
                found.append(Match(form, text[span[0]:span[1]], span[0], span[1], pre, suf, ln, col))
    found.sort(key=lambda m: m.start)
    return found


_STRIP_TAGS = ("script", "style", "noscript", "template", "head")


def html_to_text(raw: bytes | str) -> str:
    """Visible-ish text with whitespace collapsed (approximates what the browser text-fragment matcher sees)."""
    try:
        doc = lxml_html.fromstring(raw)
    except Exception:
        return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    for bad in doc.xpath("|".join(f"//{t}" for t in _STRIP_TAGS)):
        bad.drop_tree()
    text = doc.text_content()
    return re.sub(r"[ \t\r\f\v]+", " ", re.sub(r"\n\s*\n+", "\n", text)).strip()


def attribute_matches(raw: bytes | str, emails: list[str]) -> list[Match]:
    """mailto: links and Cloudflare-protected addresses hidden in attributes."""
    out: list[Match] = []
    try:
        doc = lxml_html.fromstring(raw)
    except Exception:
        return out
    targets = {e.lower() for e in emails}
    tree = doc.getroottree()
    for el in doc.iter():
        if not isinstance(el.tag, str):
            continue
        href = el.get("href") or ""
        if href.lower().startswith("mailto:"):
            addr = unquote(href[7:].split("?", 1)[0]).strip().lower()
            if addr in targets:
                out.append(Match("mailto", addr, where="attribute", element=tree.getpath(el)))
        cf = el.get("data-cfemail")
        if not cf and "/cdn-cgi/l/email-protection#" in href:
            cf = href.split("#", 1)[1]
        if cf:
            try:
                addr = decode_cfemail(cf).strip().lower()
            except ValueError:
                continue
            if addr in targets:
                out.append(Match("cfemail", addr, where="attribute", element=tree.getpath(el)))
    return out


def _frag_encode(s: str) -> str:
    return quote(s, safe="").replace("-", "%2D")


def text_fragment_url(url: str, m: Match, with_context: bool = False) -> str:
    """URL with a text directive; browsers scroll to and highlight the first instance."""
    base = url.split("#", 1)[0]
    exact = re.sub(r"\s+", " ", m.exact).strip()
    parts = []
    if with_context and m.prefix:
        parts.append(_frag_encode(m.prefix) + "-")
    parts.append(_frag_encode(exact))
    if with_context and m.suffix:
        parts.append("-" + _frag_encode(m.suffix))
    return f"{base}#:~:text={','.join(parts)}"


def text_quote_selector(m: Match) -> dict:
    return {"type": "TextQuoteSelector", "exact": m.exact, "prefix": m.prefix, "suffix": m.suffix}


def text_position_selector(m: Match) -> dict | None:
    if m.start < 0:
        return None
    return {"type": "TextPositionSelector", "start": m.start, "end": m.end}
