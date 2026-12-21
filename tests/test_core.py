import asyncio
import base64
import hashlib
from datetime import datetime, timezone

import pytest

from conftest import EMAIL, mock_transport
from exposurecheck import identity, matching, tsa
from exposurecheck.config import Settings
from exposurecheck.net import EgressBlocked, SafeClient, redact_url


# ------------------------------------------------------------------ identity
def test_aliases_gmail():
    al = identity.aliases(EMAIL)
    assert al[0] == "jane.doe+news@gmail.com"
    assert "jane.doe@gmail.com" in al and "janedoe@gmail.com" in al and "janedoe@googlemail.com" in al


def test_aliases_other_domain_and_invalid():
    assert identity.aliases("Bob@Example.org") == ["bob@example.org"]
    with pytest.raises(ValueError):
        identity.normalize("not-an-email")
    assert identity.same_mailbox("jane.doe@gmail.com", "janedoe@googlemail.com")


# ------------------------------------------------------------------ matching
def test_find_plain_obfuscated_encoded():
    e = "jane.doe@example.com"
    text = ("Contact jane.doe@example.com or JANE.DOE@EXAMPLE.COM. Also jane [dot] doe [at] example [dot] com, "
            "url=jane.doe%40example.com and b64=" + base64.b64encode(e.encode()).decode().rstrip("="))
    forms = [m.form for m in matching.find_in_text(text, [e])]
    assert forms.count("plain") == 2 and "obfuscated" in forms and "urlencoded" in forms and "base64" in forms
    m = matching.find_in_text(text, [e])[0]
    assert m.line == 1 and m.prefix.endswith("Contact")


def test_no_false_positive_on_longer_address():
    assert matching.find_in_text("xjane.doe@example.com.au", ["jane.doe@example.com"]) == []


def test_cfemail_and_mailto():
    e = "jane@example.com"
    key = 0x5A
    enc = bytes([key]) + bytes(b ^ key for b in e.encode())
    html = (f'<a href="mailto:{e}">mail</a><span class="__cf_email__" data-cfemail="{enc.hex()}">[email&#160;protected]</span>'
            f'<a href="/cdn-cgi/l/email-protection#{enc.hex()}">x</a>')
    assert matching.decode_cfemail(enc.hex()) == e
    forms = sorted(m.form for m in matching.attribute_matches(html, [e]))
    assert forms == ["cfemail", "cfemail", "mailto"]


def test_text_fragment_encoding():
    m = matching.Match("plain", "first-last@example.com", prefix="email me at", suffix="today, please")
    url = matching.text_fragment_url("https://ex.com/page#old", m, with_context=True)
    assert url.startswith("https://ex.com/page#:~:text=")
    assert "first%2Dlast%40example.com" in url and url.count("#") == 1
    assert "email%20me%20at-," in url and ",-today%2C%20please" in url


def test_html_to_text_strips_scripts():
    t = matching.html_to_text(b"<html><head><title>x</title><script>var a='hidden@example.net'</script></head><body><p>Hi  there</p></body></html>")
    assert "hidden@example.net" not in t and "Hi there" in t


# --------------------------------------------------------------------- vault
def test_vault_chain_and_tamper_detection(vault):
    run = vault.create_run(EMAIL, [EMAIL], {}, 1)
    a1 = vault.add_artifact(run_id=run, source="s", kind="http", label="a", meta={"url": "u"}, status=200, body=b"hello")
    a2 = vault.add_artifact(run_id=run, source="s", kind="http", label="b", meta={}, status=200, body=b"x" * (3 * 1024 * 1024))
    assert a2.prev_hash == a1.chain_hash and a2.body_path
    assert vault.verify()["ok"]
    with pytest.raises(Exception, match="append-only"):
        vault.conn.execute("UPDATE artifacts SET label='z' WHERE id=?", (a1.id,))
    with pytest.raises(Exception, match="append-only"):
        vault.conn.execute("DELETE FROM artifacts WHERE id=?", (a1.id,))
    # simulate an attacker with raw DB access: drop the trigger and edit metadata
    vault.conn.execute("DROP TRIGGER art_no_update")
    vault.conn.execute("UPDATE artifacts SET meta=? WHERE id=?", ('{"url": "evil"}', a1.id))
    res = vault.verify()
    assert not res["ok"] and any("metadata altered" in e for e in res["errors"])


def test_vault_blob_tamper(vault):
    run = vault.create_run(EMAIL, [EMAIL], {}, 1)
    a = vault.add_artifact(run_id=run, source="s", kind="http", label="big", meta={}, body=b"y" * (3 * 1024 * 1024))
    (vault.blob_dir / a.body_path).write_bytes(b"tampered")
    assert any("body hash mismatch" in e for e in vault.verify()["errors"])


def test_manifest_signature(vault):
    run = vault.create_run(EMAIL, [EMAIL], {}, 1)
    vault.add_artifact(run_id=run, source="s", kind="http", label="a", meta={}, body=b"1")
    m = vault.finalize_run(run)
    assert m["artifacts"] and vault.verify()["ok"]
    vault.conn.execute("UPDATE runs SET manifest=replace(manifest, '\"s\"', '\"t\"') WHERE id=?", (run,))
    assert any("signature invalid" in e for e in vault.verify()["errors"])


# ----------------------------------------------------------------------- tsa
def test_tsa_roundtrip_parsing():
    from asn1crypto import algos, cms, tsp
    digest = hashlib.sha256(b"manifest").digest()
    req, nonce = tsa.build_request(digest)
    assert tsp.TimeStampReq.load(req)["message_imprint"]["hashed_message"].native == digest
    tst = tsp.TSTInfo({"version": 1, "policy": "1.2.3.4",
                       "message_imprint": {"hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}), "hashed_message": digest},
                       "serial_number": 7, "gen_time": datetime.now(timezone.utc), "nonce": nonce})
    sd = cms.SignedData({"version": "v3", "digest_algorithms": [], "signer_infos": [],
                         "encap_content_info": {"content_type": "tst_info", "content": tst}})
    resp = tsp.TimeStampResp({"status": {"status": "granted"},
                              "time_stamp_token": {"content_type": "signed_data", "content": sd}})
    token, gen_time = tsa.parse_response(resp.dump(), digest, nonce)
    assert token and gen_time
    with pytest.raises(ValueError, match="imprint"):
        tsa.parse_response(resp.dump(), hashlib.sha256(b"other").digest(), nonce)


# ----------------------------------------------------------------------- net
def test_redaction_and_storage(vault, settings):
    t = mock_transport({("api.example", "/"): (200, {"ok": True}, {"set-cookie": "a=b"})})

    async def go():
        async with SafeClient(settings, vault, "run1", transport=t) as http:
            return await http.fetch("src", "https://api.example/x?token=SECRET&q=1", headers={"hibp-api-key": "K"},
                                    redact_params=("token",), json_body={"apiKey": "K2", "q": "v"}, redact_json=("apiKey",),
                                    method="POST")
    r = asyncio.run(go())
    meta = r.artifact.meta
    assert "SECRET" not in str(meta) and "K2" not in str(meta)
    assert meta["request_headers"]["hibp-api-key"] == "REDACTED" and meta["json_body"]["q"] == "v"
    assert r.artifact.response_headers.get("set-cookie") == "REDACTED"
    assert r.artifact.body() == b'{"ok":true}'
    assert redact_url("https://x/y?k=1&a=2", ("k",)) == "https://x/y?k=REDACTED&a=2"


def test_kill_switch():
    with pytest.raises(EgressBlocked):
        SafeClient(Settings(require_proxy=True, proxy=""))


def test_size_cap(vault, settings):
    t = mock_transport({("big.example", "/"): (200, b"z" * 5000, None)})

    async def go():
        async with SafeClient(settings, vault, "r", transport=t) as http:
            return await http.fetch("src", "https://big.example/", max_bytes=1000)
    r = asyncio.run(go())
    assert r.truncated and len(r.body) <= 1000
