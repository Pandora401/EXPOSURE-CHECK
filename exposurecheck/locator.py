"""Occurrence locator: capture -> analyse -> render with highlight.

Untrusted content handling:
  * pages are fetched with plain HTTP (no browser, no JavaScript execution);
  * snapshots are rendered from a sanitised *copy* (scripts, frames, forms,
    links and resource URLs removed) and served with a CSP that forbids every
    external load and runs the document in a sandbox, so viewing a snapshot
    never contacts the original site;
  * XML parsing has entity resolution and network access disabled;
  * size caps on downloads, zip members and PDF pages.
"""
from __future__ import annotations

import html
import io
import re
import zipfile
from typing import Any

from lxml import etree
from lxml import html as lxml_html

from .matching import (Match, _obfuscated_pattern, attribute_matches, decode_cfemail, encoded_forms,
                       find_in_text, html_to_text, text_fragment_url, text_position_selector,
                       text_quote_selector)
from .vault import Artifact

SNAPSHOT_SOURCE = "locator"
MAX_PDF_PAGES = 300
MAX_ZIP_TOTAL = 200 * 1024 * 1024
SAFE_XML = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)


def doc_type(content_type: str, body: bytes, url: str = "") -> str:
    ct = (content_type or "").lower()
    if body[:5] == b"%PDF-" or "application/pdf" in ct:
        return "pdf"
    if body[:2] == b"PK" and ("officedocument" in ct or url.lower().endswith((".docx", ".xlsx", ".pptx"))):
        return "ooxml"
    if body[:2] == b"PK":
        try:
            names = zipfile.ZipFile(io.BytesIO(body)).namelist()
            if any(n.startswith(("word/", "xl/", "ppt/")) for n in names):
                return "ooxml"
        except zipfile.BadZipFile:
            pass
        return "binary"
    if "html" in ct or b"<html" in body[:2048].lower() or b"<!doctype html" in body[:2048].lower():
        return "html"
    if ct.startswith("text/") or "json" in ct or "xml" in ct or not ct:
        return "text"
    return "binary"


def _charset(headers: dict) -> str | None:
    ct = headers.get("content-type") or headers.get("Content-Type") or ""
    m = re.search(r"charset=([\w.-]+)", ct, re.I)
    return m.group(1) if m else None


async def capture(ctx, url: str, label: str = "snapshot", extra_meta: dict | None = None) -> Artifact | None:
    r = await ctx.http.fetch(SNAPSHOT_SOURCE, url, label=label, max_bytes=15 * 1024 * 1024,
                             extra_meta={"page_url": url, **(extra_meta or {})})
    return r.artifact


# ----------------------------------------------------------------- analysis
def analyze(art: Artifact, emails: list[str]) -> dict:
    body = art.body()
    ct = art.response_headers.get("content-type", "")
    page_url = art.meta.get("page_url") or art.meta.get("final_url") or art.meta.get("url")
    kind = doc_type(ct, body, page_url or "")
    matches: list[dict[str, Any]] = []
    if kind == "html":
        text = html_to_text(body)
        ms = find_in_text(text, emails) + attribute_matches(body, emails)
        matches = [_match_dict(m) for m in ms]
    elif kind == "text":
        ms = find_in_text(body.decode(_charset(art.response_headers) or "utf-8", "replace"), emails)
        matches = [_match_dict(m) for m in ms]
    elif kind == "pdf":
        matches = pdf_matches(body, emails)
    elif kind == "ooxml":
        matches = ooxml_matches(body, emails)
    loc: dict[str, Any] = {"kind": "web", "doc_type": kind, "artifact_id": art.id, "url": page_url,
                           "captured": art.utc_end, "sha256": art.body_sha256, "matches": matches}
    first_text = next((m for m in matches if m.get("where") == "text" and m.get("exact")), None)
    if page_url and kind in ("html", "text"):
        if first_text:
            loc["text_fragment_url"] = text_fragment_url(page_url, Match(**_match_fields(first_text)))
        elif matches:
            loc["text_fragment_url"] = page_url
    if page_url and kind == "pdf" and matches:
        loc["live_pdf_url"] = f"{page_url.split('#', 1)[0]}#page={matches[0]['page']}"
    return loc


_MATCH_FIELDS = ("form", "exact", "start", "end", "prefix", "suffix", "line", "col", "where", "element")


def _match_fields(d: dict) -> dict:
    return {k: d.get(k) for k in _MATCH_FIELDS if k in d}


def _match_dict(m: Match) -> dict:
    d = m.to_dict()
    d["selectors"] = [s for s in (text_quote_selector(m), text_position_selector(m)) if s]
    return d


def pdf_matches(body: bytes, emails: list[str]) -> list[dict]:
    import pymupdf as fitz  # PyMuPDF (the bare "fitz" name is deprecated)
    out = []
    with fitz.open(stream=body, filetype="pdf") as doc:
        for pno in range(min(len(doc), MAX_PDF_PAGES)):
            page = doc[pno]
            text = page.get_text()
            for m in find_in_text(text, emails):
                rects = [list(r) for r in page.search_for(m.exact)] if m.form in ("plain", "obfuscated") else []
                d = _match_dict(m)
                d.update(page=pno + 1, rects=rects)
                out.append(d)
    return out


NS = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
}


def ooxml_matches(body: bytes, emails: list[str]) -> list[dict]:
    out: list[dict] = []
    try:
        z = zipfile.ZipFile(io.BytesIO(body))
    except zipfile.BadZipFile:
        return out
    if sum(i.file_size for i in z.infolist()) > MAX_ZIP_TOTAL:
        return [{"form": "error", "exact": "", "where": "text", "note": "archive too large to inspect safely"}]

    def xml(name: str):
        return etree.fromstring(z.read(name), SAFE_XML)

    names = z.namelist()

    def add(part: str, text: str, **where):
        for m in find_in_text(text, emails):
            d = _match_dict(m)
            d.update(part=part, context=text[:400], **where)
            out.append(d)

    if "word/document.xml" in names:
        for i, p in enumerate(xml("word/document.xml").iter(f"{{{NS['w']}}}p")):
            add("word/document.xml", "".join(t.text or "" for t in p.iter(f"{{{NS['w']}}}t")), paragraph=i + 1)
    shared: list[str] = []
    if "xl/sharedStrings.xml" in names:
        shared = ["".join(t.text or "" for t in si.iter(f"{{{NS['s']}}}t"))
                  for si in xml("xl/sharedStrings.xml").iter(f"{{{NS['s']}}}si")]
    for name in sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n)):
        for c in xml(name).iter(f"{{{NS['s']}}}c"):
            t, v = c.get("t"), c.find(f"{{{NS['s']}}}v")
            if t == "s" and v is not None and (v.text or "").isdigit() and int(v.text) < len(shared):
                text = shared[int(v.text)]
            elif t == "inlineStr":
                text = "".join(x.text or "" for x in c.iter(f"{{{NS['s']}}}t"))
            else:
                text = v.text if v is not None and v.text else ""
            if text:
                add(name, text, cell=c.get("r"))
    for name in sorted(n for n in names if re.match(r"ppt/slides/slide\d+\.xml$", n)):
        slide = int(re.findall(r"\d+", name)[-1])
        for i, p in enumerate(xml(name).iter(f"{{{NS['a']}}}p")):
            add(name, "".join(t.text or "" for t in p.iter(f"{{{NS['a']}}}t")), slide=slide, paragraph=i + 1)
    return out


# ---------------------------------------------------------------- rendering
SNAPSHOT_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; "
                "media-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'; sandbox")
_DROP_TREE = ("script", "noscript", "iframe", "frame", "frameset", "object", "embed", "applet", "link", "meta",
              "base", "input", "button", "textarea", "select", "template", "portal", "audio", "video", "source",
              "track", "canvas")
_URL_ATTRS = {"href", "src", "srcset", "action", "formaction", "background", "poster", "ping", "data",
              "xlink:href", "lowsrc", "dynsrc", "manifest", "codebase", "cite", "longdesc", "usemap"}
_SKIP_TEXT = {"style", "title", "textarea", "mark"}


def combined_pattern(emails: list[str]) -> re.Pattern:
    parts = [_obfuscated_pattern(e.lower()).pattern for e in emails]
    for e in emails:
        parts += [re.escape(v) for v in encoded_forms(e.lower()).values()]
    return re.compile("(" + "|".join(parts) + ")", re.IGNORECASE)


def _wrap(root, pattern: re.Pattern) -> int:
    count = 0
    for el in list(root.iter()):
        if not isinstance(el.tag, str) or el.tag in _SKIP_TEXT:
            continue
        if el.text and pattern.search(el.text):
            parts = pattern.split(el.text)
            el.text = parts[0]
            pos = 0
            for i in range(1, len(parts), 2):
                mk = etree.Element("mark", id=f"hit{count}")
                mk.text, mk.tail = parts[i], parts[i + 1]
                el.insert(pos, mk)
                pos += 1
                count += 1
        parent = el.getparent()
        if el.tail and parent is not None and parent.tag not in _SKIP_TEXT and pattern.search(el.tail):
            parts = pattern.split(el.tail)
            el.tail = parts[0]
            idx = parent.index(el)
            for i in range(1, len(parts), 2):
                mk = etree.Element("mark", id=f"hit{count}")
                mk.text, mk.tail = parts[i], parts[i + 1]
                idx += 1
                parent.insert(idx, mk)
                count += 1
    return count


def render_snapshot(art: Artifact, emails: list[str]) -> tuple[bytes, int]:
    body = art.body()
    parser = lxml_html.HTMLParser(encoding=_charset(art.response_headers))
    try:
        doc = lxml_html.document_fromstring(body, parser=parser)
    except Exception:
        doc = lxml_html.document_fromstring(b"<html><body><pre></pre></body></html>")
        doc.find(".//pre").text = body.decode("utf-8", "replace")
    targets = {e.lower() for e in emails}
    # attribute-level hits (mailto / Cloudflare) before links are stripped
    attr_hits = 0
    for el in doc.iter():
        if not isinstance(el.tag, str):
            continue
        href = el.get("href") or ""
        cf = el.get("data-cfemail") or (href.split("#", 1)[1] if "/cdn-cgi/l/email-protection#" in href else None)
        addr = None
        if cf:
            try:
                addr = decode_cfemail(cf).lower()
            except ValueError:
                addr = None
        elif href.lower().startswith("mailto:"):
            addr = href[7:].split("?", 1)[0].strip().lower()
        if addr and addr in targets:
            el.set("data-viewer-hit", "attribute")
            el.set("id", f"attr{attr_hits}")
            if cf:
                el.text = addr + " "
                el.set("title", "decoded from Cloudflare email protection")
            attr_hits += 1
    for bad in doc.xpath("|".join(f"//{t}" for t in _DROP_TREE)):
        bad.drop_tree()
    for f in doc.xpath("//form"):
        f.drop_tag()
    for el in doc.iter():
        if not isinstance(el.tag, str):
            continue
        for attr in list(el.attrib):
            al = attr.lower()
            if al.startswith("on") or al in _URL_ATTRS:
                if al == "href" and el.tag == "a":
                    el.set("title", (el.get("title") or "") + f" [link: {el.get(attr)[:200]}]")
                del el.attrib[attr]
    hits = _wrap(doc, combined_pattern(emails))
    head = doc.find("head")
    if head is None:
        head = etree.Element("head")
        doc.insert(0, head)
    head.insert(0, lxml_html.fragment_fromstring('<meta charset="utf-8">'))
    style = etree.SubElement(head, "style")
    style.text = ("html{color-scheme:light;background:#fff;color:#000}"
                  "mark{background:#ffe066!important;color:#000!important;outline:3px solid #e8590c;}"
                  "[data-viewer-hit]{outline:3px solid #e8590c!important;background:#ffe066!important;}"
                  "#ec-banner{position:sticky;top:0;z-index:2147483647;font:13px/1.4 system-ui,sans-serif;"
                  "background:#1f2937;color:#fff;padding:6px 10px;}")
    bodyel = doc.find("body")
    if bodyel is None:
        bodyel = etree.SubElement(doc, "body")
    banner = lxml_html.fragment_fromstring(
        f'<div id="ec-banner">Offline snapshot, captured {html.escape(art.utc_end)} from '
        f'{html.escape(str(art.meta.get("page_url") or art.meta.get("url")))}. SHA-256 {art.body_sha256[:16]}... '
        f'{hits + attr_hits} highlight(s) added by the viewer; the stored evidence is unchanged. Scripts, links and '
        f'external resources are disabled.</div>')
    bodyel.insert(0, banner)
    out = lxml_html.tostring(doc, encoding="unicode", method="html", doctype="<!DOCTYPE html>")
    return out.encode("utf-8"), hits + attr_hits


def render_pdf_page(art: Artifact, page_no: int, emails: list[str]) -> bytes:
    import pymupdf as fitz
    with fitz.open(stream=art.body(), filetype="pdf") as doc:
        page_no = max(1, min(page_no, len(doc)))
        page = doc[page_no - 1]
        for e in emails:
            for r in page.search_for(e):
                annot = page.add_rect_annot(r)
                annot.set_colors(stroke=(0.91, 0.35, 0.05))
                annot.set_border(width=2)
                annot.update()
                hl = page.add_highlight_annot(r)
                hl.update()
        return page.get_pixmap(dpi=110).tobytes("png")


def render_text(text: str, emails: list[str], max_chars: int = 2_000_000) -> str:
    text = text[:max_chars]
    pattern = combined_pattern(emails)
    rows, count = [], 0
    for n, line in enumerate(text.split("\n"), start=1):
        parts = pattern.split(line)
        cells = [html.escape(parts[0])]
        for i in range(1, len(parts), 2):
            cells.append(f'<mark id="hit{count}">{html.escape(parts[i])}</mark>{html.escape(parts[i + 1])}')
            count += 1
        rows.append(f'<span class="ln" id="L{n}">{n}</span>{"".join(cells)}')
    return "\n".join(rows)


# ------------------------------------------------------------ finding view
def view_for(vault, f, emails: list[str], email: str) -> dict:
    """Everything needed to show where a finding's address occurs (web page and saved report)."""
    from urllib.parse import urlsplit
    loc = dict(f.locator or {})
    kind = loc.get("kind")
    url = loc.get("url") or f.url
    v: dict = {"kind": kind, "loc": loc, "url": url, "phishing": f.category == "phishing"}
    if kind == "web":
        v["snapshot"] = loc
        v["live_url"] = loc.get("text_fragment_url") or loc.get("live_pdf_url") or url
    elif kind in ("live_web", None) and url:
        snaps = [a for a in vault.artifacts_for_run(f.run_id, SNAPSHOT_SOURCE)
                 if a.meta.get("page_url") == url and a.status == 200]
        if snaps:
            v["snapshot"] = analyze(snaps[-1], emails)
        v["live_url"] = loc.get("text_fragment_url") or text_fragment_url(url, Match("plain", email))
        v["can_capture"] = urlsplit(url).scheme in ("http", "https")
    elif kind == "leak_excerpt":
        art = vault.get_artifact(loc["artifact_id"])
        hits = (art.json() or {}).get("hits", []) if art else []
        v["hits"] = [{**h, "html": render_text(h.get("text", ""), emails)} for h in hits]
    elif kind == "github_line":
        v["live_url"] = loc.get("url")
        v["text_html"] = render_text(loc.get("text", ""), emails)
    elif kind == "file_offsets":
        v["hits"] = [{**h, "html": render_text(h.get("context", ""), emails)} for h in (f.detail or {}).get("hits", [])]
    elif kind == "urlscan":
        shots = [a for a in vault.artifacts_for_run(f.run_id, "urlscan_shot")
                 if a.meta.get("uuid") == loc.get("uuid") and a.status == 200]
        v["shot"] = shots[-1].id if shots else None
    snap = v.get("snapshot")
    if snap and snap.get("doc_type") == "pdf":
        v["pdf_pages"] = sorted({m.get("page") for m in snap.get("matches", []) if m.get("page")})
    if snap and snap.get("doc_type") == "ooxml":
        v["ooxml_rows"] = [{**m, "html": render_text(m.get("context", ""), emails)} for m in snap.get("matches", [])]
    if v["phishing"]:
        v.pop("live_url", None)
        v["can_capture"] = False
    return v
