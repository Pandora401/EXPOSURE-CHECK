"""Web app security controls and an end-to-end run against mocked sources."""
import re
import time

import pytest
from fastapi.testclient import TestClient

from conftest import mock_transport
from exposurecheck.config import Settings
from exposurecheck.web import AppState, create_app

EMAIL = "jane.doe@example.com"
BASE = "http://127.0.0.1:8765"


def routes():
    return {
        ("sanctionslistservice.ofac.treas.gov", "/"): (200, b"<sdn>no match here</sdn>", {"content-type": "text/xml"}),
        ("scsanctions.un.org", "/"): (200, b"<list/>", {"content-type": "text/xml"}),
        ("docs.fcdo.gov.uk", "/"): (200, b"<uk/>", {"content-type": "text/xml"}),
        ("cavalier.hudsonrock.com", "/"): (200, {"stealers": [{"date_compromised": "2023-05-01", "computer_name": "PC"}]}, None),
        ("api.stopforumspam.org", "/"): (200, {"success": 1, "emailhash": {"appears": 0}}, None),
        ("api.gravatar.com", "/"): (200, {"hash": "h", "display_name": "Jane Doe", "profile_url": "https://gravatar.com/jd"}, None),
        ("keys.openpgp.org", "/"): (404, b"not found", None),
        ("keyserver.ubuntu.com", "/"): (404, b"", None),
        ("api.github.com", "/search/users"): (200, {"items": []}, None),
        ("api.github.com", "/search/commits"): (200, {"items": []}, None),
        ("api.pwnedpasswords.com", "/range/"): (200, b"0018A45C4D1DEF81644B54AB7F969B88D65:3\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0", None),
        ("site.example", "/"): (200, b"<html><body><p>Contact jane.doe@example.com</p></body></html>", {"content-type": "text/html"}),
    }


@pytest.fixture
def app_state(vault):
    sent = []

    def sender(settings, to, subject, body):
        sent.append({"to": to, "body": body})
    st = AppState(port=8765, settings=Settings(tsa_urls=[], sanctions_lists=["ofac", "un", "uk"], smtp_host="smtp.test"),
                  vault=vault, sender=sender, transport=mock_transport(routes()))
    st.sent = sent
    return st


def client_for(st):
    return TestClient(create_app(st), base_url=BASE, follow_redirects=False)


def launch(c, st):
    r = c.get(f"/launch?t={st.launch_token}")
    assert r.status_code == 303 and "ec_auth" in r.cookies
    c.get("/")  # creates session cookie
    return c


def csrf(c, st):
    return next(iter(st.sessions.values())).csrf


def verify(c, st):
    tok = csrf(c, st)
    r = c.post("/verify/start", data={"email": EMAIL, "csrf": tok})
    assert r.status_code == 303 and st.sent, r.text
    code = re.search(r"Verification code: (\d{8})", st.sent[-1]["body"]).group(1)
    c.post("/verify/code", data={"code": code, "csrf": tok})
    return tok


def test_host_and_launch_token(app_state):
    c = client_for(app_state)
    assert c.get("/", headers={"host": "evil.example"}).status_code == 421       # DNS rebinding blocked
    assert c.get("/").status_code == 403                                        # no launch cookie
    assert c.get("/launch?t=wrong").status_code == 403
    launch(c, app_state)
    r = c.get("/")
    assert r.status_code == 200
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp.split("style-src")[0]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["referrer-policy"] == "same-origin"


def test_csrf_origin_and_gate(app_state):
    c = launch(client_for(app_state), app_state)
    assert c.post("/verify/start", data={"email": EMAIL, "csrf": "bad"}).headers["location"] == "/?error=csrf"
    assert not app_state.sent
    r = c.post("/verify/start", data={"email": EMAIL, "csrf": csrf(c, app_state)}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403
    r = c.post("/verify/start", data={"email": EMAIL, "csrf": csrf(c, app_state)}, headers={"origin": "null"})
    assert r.status_code == 403  # sandboxed frames / opaque origins are refused
    r = c.post("/verify/start", data={"email": EMAIL, "csrf": csrf(c, app_state)}, headers={"origin": BASE})
    assert r.status_code == 303
    assert c.get("/run/new").headers["location"] == "/"                         # gate: not verified yet


def test_otp_wrong_code_lockout(app_state):
    c = launch(client_for(app_state), app_state)
    tok = csrf(c, app_state)
    c.post("/verify/start", data={"email": EMAIL, "csrf": tok})
    for _ in range(5):
        c.post("/verify/code", data={"code": "00000000", "csrf": tok})
    real = re.search(r"Verification code: (\d{8})", app_state.sent[-1]["body"]).group(1)
    c.post("/verify/code", data={"code": real, "csrf": tok})
    assert next(iter(app_state.sessions.values())).identity is None             # locked out even with the right code


def test_end_to_end_run_and_locator(app_state):
    with client_for(app_state) as c:
        launch(c, app_state)
        tok = verify(c, app_state)
        sess = next(iter(app_state.sessions.values()))
        assert sess.identity.email == EMAIL and sess.identity.level == 1
        assert c.get("/run/new").status_code == 200
        r = c.post("/run", data={"csrf": tok, "collectors": ["sanctions", "hudsonrock", "stopforumspam", "gravatar", "pgp", "github", "intelx"],
                                 "include_aliases": "on"})
        run_id = r.headers["location"].rsplit("/", 1)[1]
        for _ in range(400):  # GitHub search is throttled to 9 req/min without a token
            st = c.get(f"/api/run/{run_id}/status").json()
            if st["state"] in ("finished", "blocked"):
                break
            time.sleep(0.1)
        assert st["state"] == "finished", st
        assert st["collectors"]["intelx"]["state"] == "skipped"                  # no key configured
        assert all(v["state"] == "done" for k, v in st["collectors"].items() if k != "intelx"), st
        page = c.get(f"/run/{run_id}/findings").text
        assert "Infostealer infection" in page and "Not present in OFAC" in page
        assert "Public Gravatar profile" in c.get(f"/run/{run_id}/identity").text
        # evidence verifies, manifest is signed
        assert "verified" in c.get("/evidence/verify").text
        run = app_state.vault.get_run(run_id)
        assert run["signature"] and run["manifest"]
        # requests carry no machine information
        for req in app_state.transport.seen:
            assert req.headers["user-agent"] == "exposurecheck/0.1" and "cookie" not in req.headers
        # Pwned Passwords: only a 5-char prefix is accepted
        assert c.post("/api/pwned-range", json={"run_id": run_id, "prefix": "TOOLONG"}, headers={"x-csrf": tok}).status_code == 400
        rr = c.post("/api/pwned-range", json={"run_id": run_id, "prefix": "21BD1"}, headers={"x-csrf": tok})
        assert rr.status_code == 200 and "0018A45C" in rr.text
        c.post("/api/pwned-result", json={"run_id": run_id, "prefix": "21BD1", "count": 3}, headers={"x-csrf": tok})
        # manual platform check feeds the identity graph
        c.post(f"/run/{run_id}/manual", data={"csrf": tok, "platform": "Facebook", "exists": "yes", "shows_name": "on", "shows_photo": "on"})
        ident = c.get(f"/run/{run_id}/identity").text
        assert "Facebook" in ident and "Who can look you up" in ident
        # locator: capture a page and view the sanitised snapshot
        from exposurecheck.vault import Finding
        f = app_state.vault.add_finding(run_id, Finding(source="test", tier=4, category="exposure", title="t", severity="low",
                                                        url="https://site.example/p", locator={"kind": "live_web", "url": "https://site.example/p"}))
        c.post(f"/locate/{f.id}/capture", data={"csrf": tok})
        loc = c.get(f"/locate/{f.id}").text
        assert "#:~:text=jane.doe%40example.com" in loc and "/snapshot/" in loc
        art_id = re.search(r"/snapshot/([0-9a-f]{32})", loc).group(1)
        snap = c.get(f"/snapshot/{art_id}")
        assert "sandbox" in snap.headers["content-security-policy"] and '<mark id="hit0">' in snap.text
        # export bundle
        z = c.get(f"/run/{run_id}/export")
        assert z.status_code == 200 and z.content[:2] == b"PK"
        import io
        import zipfile
        names = zipfile.ZipFile(io.BytesIO(z.content)).namelist()
        assert {"manifest.json", "manifest.sig", "public_key.pem", "report.json", "evidence.warc.gz"} <= set(names)


def test_other_users_runs_are_hidden(app_state):
    other = app_state.vault.create_run("someone@example.org", ["someone@example.org"], {}, 1)
    a = app_state.vault.add_artifact(run_id=other, source="s", kind="http", label="x", meta={}, body=b"secret")
    with client_for(app_state) as c:
        launch(c, app_state)
        verify(c, app_state)
        assert c.get(f"/run/{other}/findings").status_code == 303
        assert c.get(f"/artifact/{a.id}/raw").status_code == 303


def test_testing_route_is_closed_while_verification_is_on(app_state):
    app_state.require_verification = True
    c = launch(client_for(app_state), app_state)
    r = c.post("/testing/start", data={"email": EMAIL, "csrf": csrf(c, app_state)})
    assert r.headers["location"] == "/"
    assert next(iter(app_state.sessions.values())).identity is None
    assert c.get("/run/new").headers["location"] == "/"


def test_testing_mode_finish_saves_report_then_wipes(vault, tmp_path_factory):
    out = tmp_path_factory.mktemp("reports")
    stopped = []
    st = AppState(port=8765, settings=Settings(tsa_urls=[], sanctions_lists=["ofac", "un", "uk"]), vault=vault,
                  transport=mock_transport(routes()), require_verification=False, out_dir=out)
    st.shutdown = lambda: stopped.append(True)
    with client_for(st) as c:
        launch(c, st)
        home = c.get("/").text
        assert "Testing mode" in home and "/testing/start" in home and "/verify/start" not in home
        tok = csrf(c, st)
        assert c.post("/testing/start", data={"email": EMAIL, "csrf": tok}).headers["location"] == "/run/new"
        sess = next(iter(st.sessions.values()))
        assert sess.identity.email == EMAIL and sess.methods == {"testing"}
        r = c.post("/run", data={"csrf": tok, "collectors": ["sanctions", "hudsonrock", "gravatar"]})
        run_id = r.headers["location"].rsplit("/", 1)[1]
        for _ in range(200):
            s = c.get(f"/api/run/{run_id}/status").json()
            if s["state"] in ("finished", "blocked"):
                break
            time.sleep(0.05)
        assert s["state"] == "finished", s
        # a page snapshot with a PDF so the saved report must embed a page image
        import pymupdf as fitz
        doc = fitz.open()
        doc.new_page().insert_text((72, 100), f"Treasurer {EMAIL}")
        art = vault.add_artifact(run_id=run_id, source="locator", kind="http", label="snapshot", status=200,
                                 meta={"page_url": "https://site.example/m.pdf", "found_by": "test"},
                                 response_headers={"content-type": "application/pdf"}, body=doc.tobytes())
        from exposurecheck import locator
        from exposurecheck.vault import Finding
        vault.add_finding(run_id, Finding(source="test", tier=4, category="exposure", title="In minutes PDF",
                                          severity="medium", url="https://site.example/m.pdf",
                                          locator=locator.analyze(art, [EMAIL])))
        page = c.get(f"/run/{run_id}/findings").text
        assert f"/run/{run_id}/finish" in page and "data-confirm" in page
        data_dir = vault.path.parent
        assert any((data_dir / "blobs").iterdir()) or vault.artifacts_for_run(run_id)
        r = c.post(f"/run/{run_id}/finish", data={"csrf": tok, "shutdown": "on", "bundle": "on"})
        assert r.status_code == 200 and "Report saved and data wiped" in r.text
        # the report: one self-contained file, hash recorded, says verification was off
        files = sorted(p.name for p in out.iterdir())
        html_name = next(n for n in files if n.endswith(".html"))
        assert EMAIL not in html_name and f"{html_name}.sha256" in files and any(n.endswith("-evidence.zip") for n in files)
        html = (out / html_name).read_text(encoding="utf-8")
        import hashlib
        assert hashlib.sha256(html.encode()).hexdigest() in (out / f"{html_name}.sha256").read_text()
        assert "NOT verified" in html and "Infostealer" in html and "data:image/png;base64," in html
        assert "<script" not in html.lower() and "default-src &#39;none&#39;" in html
        assert re.search(r'src="(?!data:)', html) is None                     # nothing loads from outside
        assert "#:~:text=" not in html or "noreferrer" in html
        # the wipe: no checks, no blobs, no signing key, fresh empty database; memory cleared
        assert vault.list_runs() == [] and vault.get_run(run_id) is None
        left = [p for p in data_dir.rglob("*") if p.is_file() and p.name not in ("evidence.db", "evidence.db-wal", "evidence.db-shm")]
        assert left == [], left
        assert not (data_dir / "keys" / "ed25519.pem").exists()
        assert st.sessions == {} and run_id not in __import__("exposurecheck.runner").runner.STATUS
        assert c.get(f"/run/{run_id}/findings").headers["location"] == "/"
        time.sleep(1.7)
        assert stopped == [True]


def test_wipe_refuses_a_folder_that_is_not_the_vault(tmp_path):
    from exposurecheck.finalize import wipe
    from exposurecheck.vault import Vault
    v = Vault(tmp_path / "evidence.db")
    v.path = tmp_path / "not-a-db.txt"            # misconfigured path: must refuse, not delete
    with pytest.raises(RuntimeError):
        wipe(v)


def test_cli_scan_saves_report_wipes_and_never_prints_the_address(monkeypatch, tmp_path, capsys):
    from exposurecheck import __main__ as cli
    from exposurecheck import config, runner
    from exposurecheck import vault as vault_mod
    out, data = tmp_path / "out", tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("EXPOSURECHECK_VERIFICATION", "off")
    monkeypatch.setattr(config, "OUT_DIR", out)
    monkeypatch.setattr(vault_mod, "DATA_DIR", data)
    monkeypatch.setattr(config.Settings, "load", classmethod(lambda cls: cls(tsa_urls=[], sanctions_lists=["ofac", "un", "uk"])))
    real = runner.execute_run

    async def mocked(*a, **kw):
        kw["transport"] = mock_transport(routes())
        return await real(*a, **kw)
    monkeypatch.setattr(runner, "execute_run", mocked)
    assert cli.main(["scan", "--email", EMAIL, "--sources", "sanctions,hudsonrock,gravatar"]) == 0
    printed = capsys.readouterr().out
    assert EMAIL not in printed and "TESTING MODE" in printed and "Wiped" in printed
    report = next(out.glob("*.html"))
    assert "Infostealer" in report.read_text(encoding="utf-8")
    assert [p.name for p in data.rglob("*") if p.is_file() and not p.name.startswith("evidence.db")] == []
