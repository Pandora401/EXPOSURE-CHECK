"""Collector parsing, locator rendering, uploads, DKIM verification, linkage scoring. No network."""
import base64
import io
import json
import time
import zipfile
from email.utils import formatdate

import pytest

from conftest import EMAIL
from exposurecheck import linkage, locator, scoring, uploads
from exposurecheck.collectors import breach, identity_sources, reputation, sanctions
from exposurecheck.identity import Identity, aliases
from exposurecheck.vault import Finding

IDENT = Identity(email="jane.doe@example.com", aliases=aliases("jane.doe@example.com"))


def art(vault, source, label, body, status=200, kind="http", **meta):
    b = body if isinstance(body, bytes) else json.dumps(body).encode()
    return vault.add_artifact(run_id="r", source=source, kind=kind, label=label, meta=meta, status=status,
                              response_headers={"content-type": meta.pop("ct", "application/json")}, body=b)


def test_hibp_parse(vault):
    breaches = [{"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com", "BreachDate": "2013-10-04",
                 "AddedDate": "2013-12-04T00:00:00Z", "PwnCount": 152445165, "IsVerified": True,
                 "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"]},
                {"Name": "Fake", "Title": "Fake", "Domain": "", "BreachDate": "2020-01-01", "IsFabricated": True,
                 "DataClasses": ["Email addresses", "Names"]}]
    a1 = art(vault, "hibp", "breachedaccount", breaches, alias="jane.doe@example.com")
    a2 = art(vault, "hibp", "pasteaccount", [{"Source": "Pastebin", "Id": "abc123", "Date": "2014-03-04T19:14:54Z"}])
    a3 = art(vault, "hibp", "stealerlogsbyemail", ["netflix.com", "spotify.com"])
    a4 = art(vault, "hibp", "breachedaccount", b"", status=404)
    fs = breach.HIBP().parse([a1, a2, a3, a4], IDENT)
    by = {f.category: [] for f in fs}
    for f in fs:
        by[f.category].append(f)
    adobe = next(f for f in by["breach"] if "Adobe" in f.title)
    assert adobe.severity == "high" and "username" in adobe.identity_attrs and adobe.accessibility == "breach"
    assert next(f for f in by["breach"] if "Fake" in f.title).severity == "info"
    assert by["paste"][0].locator["url"] == "https://pastebin.com/abc123"
    assert by["stealer"][0].severity == "critical"


def test_hudsonrock_and_sfs(vault):
    hr = art(vault, "hudsonrock", "x", {"stealers": [{"date_compromised": "2023-05-01T00:00:00.000Z",
                                                       "computer_name": "DESKTOP-***", "operating_system": "Windows 10",
                                                       "malware_path": "C:\\Users\\***\\AppData\\x.exe"}]})
    assert breach.HudsonRock().parse([hr], IDENT)[0].severity == "critical"
    none = art(vault, "hudsonrock", "x", {"message": "This email address is not associated with a computer infected by an info-stealer.", "stealers": []})
    assert breach.HudsonRock().parse([none], IDENT) == []
    sfs = art(vault, "stopforumspam", "emailhash", {"success": 1, "emailhash": {"appears": 1, "frequency": 4, "lastseen": "2022-01-01 10:00:00"}})
    assert reputation.StopForumSpam().parse([sfs], IDENT)[0].severity == "medium"


def test_spamhaus_qname():
    q = reputation.SpamhausHBL.qname("Jane@Example.com", "KEY")
    assert q.endswith("._email.KEY.hbl.dq.spamhaus.net") and len(q.split(".")[0]) == 32


def test_intelx_excerpt_keeps_only_matching_lines(vault):
    body = b"alice@example.net:pw1\njane.doe@example.com:hunter2\nbob@example.org:pw3\n"
    stored, meta = breach.line_excerpt_transform(IDENT.query_set)(body)
    hits = json.loads(stored)["hits"]
    assert len(hits) == 1 and hits[0]["line"] == 2 and "alice" not in stored.decode() and "bob" not in stored.decode()
    res = art(vault, "intelx", "result", {"status": 1, "records": [{"systemid": "s1", "bucket": "leaks.private.comb",
                                                                    "name": "combo.txt", "date": "2021-01-01"}]})
    ex = vault.add_artifact(run_id="r", source="intelx", kind="http", label="file_excerpt", status=200,
                            meta={"systemid": "s1", "full_body_sha256": "ab" * 32, "full_body_size": len(body)}, body=stored)
    f = breach.IntelX().parse([res, ex], IDENT)[0]
    assert f.severity == "high" and f.locator["kind"] == "leak_excerpt" and f.locator["artifact_id"] == ex.id


def test_sanctions_hit_and_clear(vault):
    hit = art(vault, "sanctions", "ofac", b"<sdn><id>Email Address JANE.DOE@example.com;</id></sdn>", list="ofac", ct="text/xml")
    clear = art(vault, "sanctions", "un", b"<list><entry>nobody@example.org</entry></list>", list="un", ct="text/xml")
    fs = sanctions.Sanctions().parse([hit, clear], IDENT)
    assert fs[0].category == "sanctions" and fs[0].severity == "critical"
    assert fs[1].category == "clear" and fs[1].detail["file_sha256"] == clear.body_sha256


def test_gravatar_github_pgp(vault):
    g = art(vault, "gravatar", "profile", {"hash": "h", "display_name": "Jane Doe", "profile_url": "https://gravatar.com/jd",
                                           "location": "Leeds", "verified_accounts": [{"service_type": "linkedin",
                                           "service_label": "LinkedIn", "url": "https://linkedin.com/in/jd"}]})
    fs = identity_sources.Gravatar().parse([g], IDENT)
    assert {"name", "photo", "location"} <= set(fs[0].identity_attrs) and fs[1].connection == "LinkedIn"
    gh = art(vault, "github", "commits_author", {"items": [{"html_url": "https://github.com/o/r/commit/abc",
             "commit": {"author": {"name": "Jane Doe", "email": "jane.doe@example.com", "date": "2020-01-01T00:00:00Z"}},
             "author": {"login": "janed"}, "repository": {"full_name": "o/r"}}]})
    f = identity_sources.GitHub().parse([gh], IDENT)[0]
    assert set(f.identity_attrs) == {"name", "username"} and f.locator["url"].endswith(".patch")
    assert "#:~:text=jane.doe%40example.com" in f.locator["text_fragment_url"]
    uid = b"Jane Doe <jane.doe@example.com>"
    pkt = bytes([0xC0 | 6, 4]) + b"\x04\x00\x00\x00" + bytes([0xC0 | 13, len(uid)]) + uid
    armored = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: test\n\n" + base64.b64encode(pkt).decode() +
               "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n")
    assert identity_sources.armored_uids(armored) == ["Jane Doe <jane.doe@example.com>"]
    p = art(vault, "pgp", "openpgp", armored.encode(), alias="jane.doe@example.com")
    sks = art(vault, "pgp", "sks_index", b"info:1:1\npub:ABCD:1:2048:1:\nuid:Jane%20Doe%20%3Cjane.doe@example.com%3E:1::\n",
              alias="jane.doe@example.com")
    fs = identity_sources.PGP().parse([p, sks], IDENT)
    assert all("Jane Doe" in f.title for f in fs) and fs[1].detail["removable"] == "no"


def test_brave_with_snapshot(vault):
    search = art(vault, "brave", "exact", {"web": {"results": [{"url": "https://site.example/team", "title": "Team"},
                                                              {"url": "https://other.example/", "title": "Other"}]}})
    page = b"<html><body><h1>Team</h1><p>Jane: jane.doe@example.com</p><script>x='jane.doe@example.com'</script></body></html>"
    snap = vault.add_artifact(run_id="r", source=locator.SNAPSHOT_SOURCE, kind="http", label="snapshot", status=200,
                              meta={"page_url": "https://site.example/team", "found_by": "brave"},
                              response_headers={"content-type": "text/html; charset=utf-8"}, body=page)
    fs = identity_sources.BraveSearch().parse([search, snap], IDENT)
    confirmed = next(f for f in fs if "site.example" in f.title)
    assert confirmed.severity == "medium" and confirmed.locator["kind"] == "web"
    assert confirmed.locator["text_fragment_url"] == "https://site.example/team#:~:text=jane.doe%40example.com"
    assert len(confirmed.locator["matches"]) == 1  # the script copy is not visible text
    assert next(f for f in fs if "other.example" in f.title).locator["kind"] == "live_web"


# ------------------------------------------------------------------ locator
def test_snapshot_sanitised_and_marked(vault):
    page = (b'<html><head><link rel=stylesheet href="https://evil/x.css"><meta http-equiv=refresh content="0;url=https://evil">'
            b'<script>alert(1)</script></head><body onload="steal()"><img src="https://evil/pixel.gif">'
            b'<a href="https://evil/">link</a><p>Mail jane.doe@example.com now</p>'
            b'<iframe src="https://evil"></iframe><form action="https://evil"><input name=q></form></body></html>')
    a = vault.add_artifact(run_id="r", source="locator", kind="http", label="snapshot", status=200,
                           meta={"page_url": "https://ex/"}, response_headers={"content-type": "text/html"}, body=page)
    html, hits = locator.render_snapshot(a, IDENT.query_set)
    s = html.decode()
    assert hits == 1 and '<mark id="hit0">jane.doe@example.com</mark>' in s
    for bad in ("<script", "onload", "https://evil/pixel", 'href="https://evil', "<iframe", "<link", "http-equiv", "action="):
        assert bad not in s, bad
    assert "sandbox" in locator.SNAPSHOT_CSP and "default-src 'none'" in locator.SNAPSHOT_CSP
    assert a.body() == page  # evidence untouched


def test_pdf_locator(vault):
    import pymupdf as fitz
    doc = fitz.open()
    doc.new_page()
    p2 = doc.new_page()
    p2.insert_text((72, 100), "Contact: jane.doe@example.com", fontsize=12)
    pdf = doc.tobytes()
    a = vault.add_artifact(run_id="r", source="locator", kind="http", label="snapshot", status=200,
                           meta={"page_url": "https://ex/doc.pdf"}, response_headers={"content-type": "application/pdf"}, body=pdf)
    loc = locator.analyze(a, IDENT.query_set)
    assert loc["doc_type"] == "pdf" and loc["matches"][0]["page"] == 2 and loc["matches"][0]["rects"]
    assert loc["live_pdf_url"].endswith("#page=2")
    assert locator.render_pdf_page(a, 2, IDENT.query_set).startswith(b"\x89PNG")


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
    return buf.getvalue()


def test_ooxml_locator(vault):
    w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    docx = _zip({"[Content_Types].xml": "<Types/>", "word/document.xml":
                 f'<w:document xmlns:w="{w}"><w:body><w:p><w:r><w:t>Intro</w:t></w:r></w:p>'
                 f'<w:p><w:r><w:t>Email: jane.doe@</w:t></w:r><w:r><w:t>example.com</w:t></w:r></w:p></w:body></w:document>'})
    s = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    xlsx = _zip({"[Content_Types].xml": "<Types/>",
                 "xl/sharedStrings.xml": f'<sst xmlns="{s}"><si><t>name</t></si><si><t>jane.doe@example.com</t></si></sst>',
                 "xl/worksheets/sheet1.xml": f'<worksheet xmlns="{s}"><sheetData><row r="4"><c r="C4" t="s"><v>1</v></c></row></sheetData></worksheet>'})
    assert locator.ooxml_matches(docx, IDENT.query_set)[0]["paragraph"] == 2
    assert locator.ooxml_matches(xlsx, IDENT.query_set)[0]["cell"] == "C4"


def test_xxe_is_not_resolved():
    s = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    evil = _zip({"xl/sharedStrings.xml": f'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///c:/windows/win.ini">]>'
                                         f'<sst xmlns="{s}"><si><t>&e;</t></si></sst>'})
    assert locator.ooxml_matches(evil, IDENT.query_set) == []


# ------------------------------------------------------------------ uploads
def test_eml_spoof_detection(vault):
    raw = (b"Received: from evil.example (evil.example [203.0.113.9]) by mx.google.com with ESMTP; Mon, 1 Jan 2024 10:00:00 +0000\r\n"
           b"From: Jane <jane.doe@example.com>\r\nReply-To: attacker@evil.example\r\nTo: jane.doe@example.com\r\n"
           b"Authentication-Results: mx.google.com; spf=fail; dmarc=fail\r\nSubject: invoice\r\n\r\npay now\r\n")
    a = vault.add_artifact(run_id="r", source="upload.eml", kind="upload", label="eml", meta={"upload_kind": "eml"}, body=raw)
    f = uploads.parse_upload(a, IDENT)[0]
    assert f.severity == "high" and f.detail["origin_ip"] == "203.0.113.9" and len(f.detail["signals"]) >= 3


def test_access_log_and_dmarc(vault):
    csv = ("Activity Timestamp,IP Address,Activity Country,User Agent String\n"
           "2024-01-01 10:00:00 UTC,198.51.100.1,GB,Chrome\n2024-01-02 10:00:00 UTC,198.51.100.1,GB,Chrome\n"
           "2024-01-03 09:10:00 UTC,198.51.100.1,GB,Chrome\n2024-01-03 09:40:00 UTC,203.0.113.50,RU,curl\n")
    a = vault.add_artifact(run_id="r", source="upload.accesslog", kind="upload", label="a", meta={"upload_kind": "accesslog"}, body=csv.encode())
    titles = [f.title for f in uploads.parse_upload(a, IDENT)]
    assert any("from RU" in t for t in titles) and any("Impossible travel" in t for t in titles)
    xml = (b"<feedback><report_metadata><org_name>google.com</org_name></report_metadata>"
           b"<record><row><source_ip>203.0.113.7</source_ip><count>25</count><policy_evaluated><dkim>fail</dkim><spf>fail</spf>"
           b"</policy_evaluated></row></record><record><row><source_ip>192.0.2.1</source_ip><count>100</count>"
           b"<policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record></feedback>")
    d = vault.add_artifact(run_id="r", source="upload.dmarc", kind="upload", label="d", meta={"upload_kind": "dmarc"}, body=xml)
    fs = uploads.parse_upload(d, IDENT)
    assert len(fs) == 1 and fs[0].severity == "high" and "203.0.113.7" in fs[0].title


# --------------------------------------------------------------------- DKIM
def test_dkim_verification():
    import dkim
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from exposurecheck.verification import verify_dkim_message
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER,
                                                         serialization.PublicFormat.SubjectPublicKeyInfo))

    def dnsfunc(name, timeout=5):
        return b"v=DKIM1; k=rsa; p=" + pub

    issued = time.time()

    def msg(frm, subject):
        m = (f"From: Jane <{frm}>\r\nTo: jane.doe@example.com\r\nSubject: {subject}\r\n"
             f"Date: {formatdate(issued + 10)}\r\n\r\nhello\r\n").encode()
        sig = dkim.sign(m, b"sel", b"example.com", priv, include_headers=[b"from", b"to", b"subject", b"date"])
        return sig + m

    ok = verify_dkim_message(msg("jane.doe@example.com", "EXPOSURECHECK-ABC"), "jane.doe@example.com", "EXPOSURECHECK-ABC", issued, dnsfunc)
    assert ok["ok"], ok
    bad_nonce = verify_dkim_message(msg("jane.doe@example.com", "hello"), "jane.doe@example.com", "EXPOSURECHECK-ABC", issued, dnsfunc)
    assert not bad_nonce["ok"] and bad_nonce["checks"]["nonce_present"] is False
    other = verify_dkim_message(msg("someone@example.com", "EXPOSURECHECK-ABC"), "jane.doe@example.com", "EXPOSURECHECK-ABC", issued, dnsfunc)
    assert not other["ok"] and other["checks"]["from_matches"] is False
    tampered = msg("jane.doe@example.com", "EXPOSURECHECK-ABC").replace(b"hello", b"HELLO")
    assert not verify_dkim_message(tampered, "jane.doe@example.com", "EXPOSURECHECK-ABC", issued, dnsfunc)["ok"]


# ------------------------------------------------------------------ linkage
def _f(source, conn, attrs, access="public", created="2024-01-01", sev="low", cat="identity", tier=4, **kw):
    return Finding(source=source, tier=tier, category=cat, title=f"{source}:{conn}", severity=sev, identity_attrs=attrs,
                   accessibility=access, connection=conn, id=f"{source}-{conn}-{created}", created=created, **kw)


def test_linkage_scoring_and_manual_replacement():
    fs = [_f("gravatar", "Gravatar", ["name", "photo", "location"]),
          _f("emailrep", "Facebook", ["account"]),
          _f("manual", "Facebook", ["account", "name", "photo"], created="2024-01-01"),
          _f("hibp", "Breach: LinkedIn", ["name", "employer"], access="breach")]
    conns = {c["connection"]: c for c in linkage.connections(fs)}
    assert conns["Gravatar"]["score"] == round(7 * 1.0 * 0.6, 2)
    assert conns["Facebook"]["score"] == 7.0 and conns["Facebook"]["confidence"] == 1.0  # two independent sources
    assert conns["Breach: LinkedIn"]["score"] == round(5 * 0.5 * 0.6, 2)
    assert linkage.top5(fs)[0]["connection"] == "Facebook"
    assert conns["Facebook"]["remediation"]["key"] == "facebook"
    # re-check after fixing: newest manual result wins
    fs.append(_f("manual", "Facebook", [], created="2024-02-01"))
    conns = {c["connection"]: c for c in linkage.connections(fs)}
    assert conns["Facebook"]["attributes"] == ["account"] and conns["Facebook"]["confidence"] == 0.6


def test_scoring_corroboration_and_password_date():
    b = _f("hibp", "Breach: Adobe", ["username"], access="breach", sev="high", cat="breach", tier=3,
           detail={"domain": "adobe.com", "name": "Adobe"}, dates={"breach": "2013-10-04"})
    b.confidence = "medium"
    leak = _f("intelx", "Leak: x", [], sev="high", cat="leak", tier=2, detail={"name": "adobe 2013 users.txt"})
    out = {x["finding"].source: x for x in scoring.score([b, leak], {"last_password_change": "2020-01-01"})}
    assert out["hibp"]["confidence"] == "high" and out["intelx"]["confidence"] == "high"
    assert out["hibp"]["severity"] == "medium"  # predates the password change
