"""Local web interface.

Hardening for a local server:
  * bound to 127.0.0.1 only (enforced in __main__), Host header allow-list
    (defeats DNS-rebinding), launch token -> HttpOnly SameSite=Strict cookie,
    CSRF token on every state-changing request, Origin check;
  * strict CSP on every page (no inline script, no third-party anything);
  * untrusted snapshots served from a separate route with a sandbox CSP;
  * raw evidence is only ever downloaded, never rendered.
"""
from __future__ import annotations

import asyncio
import json
import math
import re
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, finalize, linkage, locator, report, runner, scoring, uploads
from .collectors import registry
from .config import OUT_DIR, PKG_DIR, SECRET_NAMES, Settings, configured_secrets, verification_required
from .identity import Identity, aliases, normalize, same_mailbox
from .matching import Match, text_fragment_url
from .net import EgressBlocked, SafeClient, egress_ip
from .vault import Finding, Vault, utcnow
from .verification import VerificationError, Verifier, send_mail

MAX_UPLOAD = 25 * 1024 * 1024
APP_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-src 'self'; "
           "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
LOCKED_HTML = ("<!doctype html><meta charset=utf-8><title>Locked</title><body>"
               "<h1>Locked</h1><p>Open the launch link printed in the terminal window. It contains a one-time "
               "token so that other websites and programs cannot use this tool.</p></body>")
JDM_URL = "https://raw.githubusercontent.com/jdm-contrib/jdm/master/_data/sites.json"


@dataclass
class Session:
    sid: str
    csrf: str
    identity: Identity | None = None
    methods: set = field(default_factory=set)
    expires: float = 0.0
    pending_email: str | None = None
    google: dict = field(default_factory=dict)
    flash: list = field(default_factory=list)


class AppState:
    def __init__(self, port: int, settings: Settings | None = None, vault: Vault | None = None,
                 sender=None, transport=None, require_verification: bool | None = None,
                 out_dir=None, launch_token: str | None = None):
        self.port = port
        self.settings = settings or Settings.load()
        self.vault = vault or Vault()
        self.verifier = Verifier(self.settings)
        self.sender = sender or send_mail
        self.transport = transport  # tests only
        # Testing switch: EXPOSURECHECK_VERIFICATION=off. Fixed for the life of the process.
        self.require_verification = verification_required() if require_verification is None else require_verification
        self.out_dir = out_dir or OUT_DIR
        # A launcher (docker.ps1) may supply the token so it never has to be read back from logs.
        self.launch_token = launch_token if launch_token and len(launch_token) >= 24 else secrets.token_urlsafe(24)
        self.auth_secret = secrets.token_urlsafe(32)
        self.sessions: dict[str, Session] = {}
        self.tasks: set[asyncio.Task] = set()
        self.shutdown = None        # set by __main__: stops the server after "Finish"

    def reset_memory(self) -> None:
        """Drop everything held in memory about checks and people (after a wipe)."""
        self.sessions.clear()
        runner.STATUS.clear()
        self.verifier = Verifier(self.settings)

    @property
    def allowed_hosts(self) -> set[str]:
        return {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def launch_url(self) -> str:
        return f"{self.base_url}/launch?t={self.launch_token}"


def _secure(resp: Response) -> Response:
    h = resp.headers
    if "content-security-policy" not in h:
        h["Content-Security-Policy"] = APP_CSP
    if "x-frame-options" not in h:
        h["X-Frame-Options"] = "DENY"
    h["X-Content-Type-Options"] = "nosniff"
    # same-origin: external sites never get a referrer, but our own form posts keep a real
    # Origin header (with no-referrer browsers send "Origin: null", defeating the origin check).
    h["Referrer-Policy"] = "same-origin"
    h["Cache-Control"] = "no-store"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), clipboard-read=()"
    return resp


def safe_href(url: str | None) -> str:
    if not url:
        return "#"
    return url if urlsplit(url).scheme in ("http", "https") else "#"


class Redirect(Exception):
    def __init__(self, to: str):
        self.to = to


def create_app(state: AppState) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, title="exposurecheck")
    templates = Jinja2Templates(directory=str(PKG_DIR / "templates"))
    templates.env.filters["pretty"] = lambda v: json.dumps(v, indent=2, default=str, ensure_ascii=False)
    templates.env.filters["safe_href"] = safe_href
    templates.env.globals["version"] = __version__
    templates.env.globals["verification_on"] = state.require_verification
    templates.env.globals["in_container"] = bool(__import__("os").environ.get("EXPOSURECHECK_IN_CONTAINER"))
    app.mount("/static", StaticFiles(directory=str(PKG_DIR / "static")), name="static")
    vault, settings = state.vault, state.settings

    @app.exception_handler(Redirect)
    async def _redir(request: Request, exc: Redirect):
        return _secure(RedirectResponse(exc.to, status_code=303))

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.headers.get("host", "") not in state.allowed_hosts:
            return PlainTextResponse("Forbidden host", status_code=421)
        if request.url.path == "/launch":
            if secrets.compare_digest(request.query_params.get("t", ""), state.launch_token):
                resp = RedirectResponse("/", status_code=303)
                resp.set_cookie("ec_auth", state.auth_secret, httponly=True, samesite="strict", path="/")
                return _secure(resp)
            return _secure(PlainTextResponse("Invalid launch link. Use the link printed in the terminal.", status_code=403))
        if not secrets.compare_digest(request.cookies.get("ec_auth", ""), state.auth_secret):
            return _secure(HTMLResponse(LOCKED_HTML, status_code=403))
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            if origin and origin.split("://", 1)[-1] not in state.allowed_hosts:
                return _secure(PlainTextResponse("Cross-origin request blocked", status_code=403))
        sid = request.cookies.get("ec_sid", "")
        sess = state.sessions.get(sid)
        new = sess is None
        if new:
            sid = secrets.token_urlsafe(24)
            sess = state.sessions[sid] = Session(sid=sid, csrf=secrets.token_urlsafe(24))
        if sess.identity and time.time() > sess.expires:
            sess.identity, sess.methods = None, set()
            sess.flash.append("Your verified session expired. Verify again.")
        request.state.session = sess
        resp = await call_next(request)
        if new:
            resp.set_cookie("ec_sid", sid, httponly=True, samesite="strict", path="/")
        return _secure(resp)

    # ------------------------------------------------------------- helpers
    def S(request: Request) -> Session:
        return request.state.session

    def check_csrf(request: Request, token: str | None) -> None:
        tok = token or request.headers.get("x-csrf", "")
        if not secrets.compare_digest(tok or "", S(request).csrf):
            raise Redirect("/?error=csrf")

    def need_identity(request: Request) -> Session:
        s = S(request)
        if not s.identity:
            raise Redirect("/")
        return s

    def need_run(request: Request, run_id: str) -> tuple[Session, dict]:
        s = need_identity(request)
        run = vault.get_run(run_id)
        if not run or run["email"] != s.identity.email:
            raise Redirect("/")
        return s, run

    def need_artifact(request: Request, art_id: str):
        s = need_identity(request)
        art = vault.get_artifact(art_id)
        run = vault.get_run(art.run_id) if art else None
        if not art or not run or run["email"] != s.identity.email:
            raise Redirect("/")
        return s, art

    def render(request: Request, name: str, **ctx) -> HTMLResponse:
        s = S(request)
        flash, s.flash = s.flash, []
        return templates.TemplateResponse(request, name, {"s": s, "flash": flash, "settings": settings, **ctx})

    def grant(s: Session, email: str, method: str) -> None:
        if s.identity and s.identity.email != email:
            s.identity, s.methods = None, set()
        if s.identity is None:
            if method != "A":
                raise VerificationError("Verify with the emailed code first.")
            s.identity = Identity(email=email, aliases=aliases(email))
        s.methods.add(method)
        s.identity.level = 2 if ("A" in s.methods and s.methods & {"B", "C"}) or "testing" in s.methods else 1
        s.expires = time.time() + settings.session_minutes * 60
        vault.add_artifact(run_id="verification", source="verification", kind="event", label=f"granted:{method}",
                           meta={"email": email, "method": method, "level": s.identity.level})

    def spawn(coro) -> None:
        t = asyncio.create_task(coro)
        state.tasks.add(t)
        t.add_done_callback(state.tasks.discard)

    # ------------------------------------------------------- verification
    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request, error: str = ""):
        s = S(request)
        runs = vault.list_runs(s.identity.email) if s.identity else []
        ch = state.verifier.dkim.get(s.sid)
        return render(request, "home.html", runs=runs, error={"csrf": "Session token mismatch; try again."}.get(error, ""),
                      dkim_nonce=ch.nonce if ch else None, google_ready=bool(settings.google_client_secret),
                      smtp_ready=bool(settings.smtp_host))

    @app.post("/testing/start")
    async def testing_start(request: Request, email: str = Form(...), csrf: str = Form("")):
        """Testing mode only: use an address without proving ownership. Disabled while verification is on."""
        check_csrf(request, csrf)
        if state.require_verification:
            raise Redirect("/")
        s = S(request)
        try:
            norm = normalize(email)
        except ValueError as exc:
            s.flash.append(str(exc))
            raise Redirect("/")
        s.identity = Identity(email=norm, aliases=aliases(norm), level=2)
        s.methods = {"testing"}
        s.expires = time.time() + settings.session_minutes * 60
        vault.add_artifact(run_id="verification", source="verification", kind="event", label="granted:testing",
                           meta={"email": norm, "method": "none: testing mode, verification off", "level": 2})
        s.flash.append("Testing mode: ownership of this address was NOT verified. Reports will say so.")
        raise Redirect("/run/new")

    @app.post("/verify/start")
    async def verify_start(request: Request, email: str = Form(...), csrf: str = Form("")):
        check_csrf(request, csrf)
        s = S(request)
        try:
            norm = await asyncio.to_thread(state.verifier.start_otp, s.sid, email, state.base_url, state.sender)
            s.pending_email = norm
            vault.add_artifact(run_id="verification", source="verification", kind="event", label="otp_sent",
                               meta={"email": norm, "method": "A"})
            s.flash.append(f"Code sent to {norm}. It expires in 10 minutes.")
        except (VerificationError, ValueError, OSError) as exc:
            s.flash.append(f"Could not send code: {exc}")
        raise Redirect("/")

    @app.post("/verify/code")
    async def verify_code(request: Request, code: str = Form(...), csrf: str = Form("")):
        check_csrf(request, csrf)
        s = S(request)
        try:
            grant(s, state.verifier.check_code(s.sid, code), "A")
            s.pending_email = None
            s.flash.append("Ownership verified (read control).")
        except VerificationError as exc:
            s.flash.append(str(exc))
        raise Redirect("/")

    @app.get("/verify/link")
    async def verify_link(request: Request, t: str = ""):
        s = S(request)
        try:
            grant(s, state.verifier.check_link(s.sid, t), "A")
            s.pending_email = None
            s.flash.append("Ownership verified via link (read control).")
        except VerificationError as exc:
            s.flash.append(str(exc))
        raise Redirect("/")

    @app.post("/verify/dkim/new")
    async def dkim_new(request: Request, csrf: str = Form("")):
        check_csrf(request, csrf)
        s = need_identity(request)
        state.verifier.new_dkim_challenge(s.sid, s.identity.email)
        raise Redirect("/#stepup")

    @app.post("/verify/dkim")
    async def dkim_check(request: Request, eml: UploadFile = File(...), csrf: str = Form("")):
        check_csrf(request, csrf)
        s = need_identity(request)
        raw = await eml.read(MAX_UPLOAD + 1)
        try:
            if len(raw) > MAX_UPLOAD:
                raise VerificationError("File too large.")
            res = await asyncio.to_thread(state.verifier.check_dkim, s.sid, raw)
            vault.add_artifact(run_id="verification", source="verification", kind="upload", label="dkim_reply",
                               meta={"email": s.identity.email, "result": res}, body=raw)
            if res["ok"]:
                grant(s, s.identity.email, "B")
                s.flash.append("Send control verified via DKIM. Full-detail mode unlocked.")
            else:
                failed = [k for k, v in res["checks"].items() if v is False]
                s.flash.append("DKIM check failed: " + ", ".join(failed))
        except VerificationError as exc:
            s.flash.append(str(exc))
        raise Redirect("/#stepup")

    @app.post("/verify/google")
    async def google_start(request: Request, csrf: str = Form("")):
        check_csrf(request, csrf)
        s = need_identity(request)
        if not settings.google_client_secret:
            s.flash.append("Set the Google OAuth client JSON path in Settings first.")
            raise Redirect("/settings")
        s.google = {"state": "running"}

        async def flow():
            try:
                from .collectors.gmail import run_oauth_flow
                token, email = await asyncio.to_thread(run_oauth_flow, settings.google_client_secret, settings.proxy)
                if not same_mailbox(s.identity.email, email):
                    s.google = {"state": "error", "error": f"Signed in as a different account ({email})."}
                    return
                s.identity.google_token = token
                grant(s, s.identity.email, "C")
                s.google = {"state": "done"}
            except Exception as exc:
                s.google = {"state": "error", "error": f"{type(exc).__name__}: {exc}"}
        spawn(flow())
        s.flash.append("A Google sign-in window should open in your browser.")
        raise Redirect("/#stepup")

    @app.get("/verify/google/status")
    async def google_status(request: Request):
        return JSONResponse(S(request).google or {"state": "idle"})

    @app.post("/logout")
    async def logout(request: Request, csrf: str = Form("")):
        check_csrf(request, csrf)
        s = S(request)
        s.identity, s.methods, s.pending_email = None, set(), None
        raise Redirect("/")

    # ---------------------------------------------------------------- runs
    @app.get("/run/new", response_class=HTMLResponse)
    async def run_new(request: Request):
        s = need_identity(request)
        cols = []
        for c in registry().values():
            ok, why = c.available(settings, s.identity)
            cols.append({"c": c, "ok": ok, "why": why})
        return render(request, "run_new.html", collectors=cols)

    @app.post("/run")
    async def run_start(request: Request):
        form = await request.form()
        check_csrf(request, form.get("csrf"))
        s = need_identity(request)
        names = [n for n in form.getlist("collectors") if n in registry()]
        if not names:
            s.flash.append("Pick at least one source.")
            raise Redirect("/run/new")
        lpc = (form.get("last_password_change") or "").strip()
        options = {"include_aliases": form.get("include_aliases") == "on",
                   "last_password_change": lpc if re.match(r"^\d{4}-\d{2}-\d{2}$", lpc) else ""}
        verification = {"required": state.require_verification, "methods": sorted(s.methods)}
        run_id = vault.create_run(s.identity.email, s.identity.aliases,
                                  {"collectors": names, "options": options, "verification": verification},
                                  s.identity.level)
        spawn(runner.execute_run(vault, settings, s.identity, run_id, names, options, transport=state.transport))
        raise Redirect(f"/run/{run_id}")

    @app.get("/run/{run_id}", response_class=HTMLResponse)
    async def run_view(request: Request, run_id: str):
        _, run = need_run(request, run_id)
        return render(request, "run_live.html", run=run)

    @app.get("/api/run/{run_id}/status")
    async def run_status(request: Request, run_id: str):
        _, run = need_run(request, run_id)
        st = runner.STATUS.get(run_id) or {"state": run["status"], "collectors": {}}
        st = {k: v for k, v in st.items() if k != "trace"}
        st["findings"] = len(vault.findings_for_run(run_id))
        st["artifacts"] = len(vault.artifacts_for_run(run_id))
        return JSONResponse(json.loads(json.dumps(st, default=str)))

    @app.get("/run/{run_id}/findings", response_class=HTMLResponse)
    async def findings_view(request: Request, run_id: str):
        _, run = need_run(request, run_id)
        rep = report.build_report(vault, run_id)
        scored = scoring.score(vault.findings_for_run(run_id), run["params"].get("options", {}))
        return render(request, "findings.html", run=run, rep=rep, scored=scored,
                      stored_runs=len(vault.list_runs()), can_shutdown=state.shutdown is not None,
                      out_label=__import__("os").environ.get("EXPOSURECHECK_OUT_LABEL") or str(state.out_dir))

    @app.get("/run/{run_id}/report", response_class=HTMLResponse)
    async def report_view(request: Request, run_id: str):
        need_run(request, run_id)
        html = await asyncio.to_thread(finalize.build_html, vault, run_id)
        return HTMLResponse(html, headers={"Content-Security-Policy": finalize.REPORT_CSP})

    @app.get("/run/{run_id}/export")
    async def export(request: Request, run_id: str):
        need_run(request, run_id)
        if runner.needs_reseal(vault, run_id):
            await runner.seal(vault, settings, run_id)
        html = await asyncio.to_thread(finalize.build_html, vault, run_id)
        data = report.export_bundle(vault, run_id, html)
        return Response(data, media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="exposurecheck-{run_id[:8]}.zip"'})

    # -------------------------------------------------- finish: save + wipe
    @app.post("/run/{run_id}/finish", response_class=HTMLResponse)
    async def finish(request: Request, run_id: str, csrf: str = Form(""), bundle: str = Form(""),
                     forget_settings: str = Form(""), shutdown: str = Form("")):
        check_csrf(request, csrf)
        s, run = need_run(request, run_id)
        if any(st.get("state") in ("running", "sealing") for st in runner.STATUS.values()):
            s.flash.append("A check is still running. Wait for it to finish, then try again.")
            raise Redirect(f"/run/{run_id}/findings#finish")
        if runner.needs_reseal(vault, run_id):
            await runner.seal(vault, settings, run_id)
        try:
            saved = await asyncio.to_thread(finalize.save_report, vault, run_id, state.out_dir, bundle == "on")
        except OSError as exc:
            s.flash.append(f"Could not save the report, so nothing was wiped: {exc}")
            raise Redirect(f"/run/{run_id}/findings#finish")
        wiped = await asyncio.to_thread(finalize.wipe, vault, [state.out_dir], forget_settings == "on")
        if forget_settings == "on":
            finalize.reset_settings(settings)
        state.reset_memory()
        s.identity, s.methods, s.pending_email, s.google = None, set(), None, {}
        stopping = shutdown == "on" and state.shutdown is not None
        resp = render(request, "finished.html", saved=saved, wiped=wiped, stopping=stopping)
        if stopping:
            asyncio.get_running_loop().call_later(1.5, state.shutdown)
        return resp

    # ------------------------------------------------------------ identity
    @app.get("/run/{run_id}/identity", response_class=HTMLResponse)
    async def identity_view(request: Request, run_id: str):
        s, run = need_run(request, run_id)
        findings = vault.findings_for_run(run_id)
        conns = linkage.connections(findings)
        graph = _graph(s.identity.email, conns[:10])
        jdm = _jdm_matches(run_id, conns)
        fixes = {a.meta.get("connection"): a.meta.get("done") for a in vault.artifacts_for_run(run_id, "fixes")}
        return render(request, "identity.html", run=run, conns=conns, top=conns[:5], graph=graph,
                      platforms=linkage.MANUAL_PLATFORMS, jdm=jdm, fixes=fixes,
                      lib_note=linkage.remediation_library().get("_note"))

    def _graph(email: str, conns: list[dict]) -> dict:
        cx, cy, r = 360, 230, 170
        nodes = []
        for i, c in enumerate(conns):
            ang = -math.pi / 2 + 2 * math.pi * i / max(len(conns), 1)
            nodes.append({"x": round(cx + r * math.cos(ang)), "y": round(cy + r * math.sin(ang)),
                          "label": c["connection"][:28], "score": c["score"],
                          "cls": "hot" if c["score"] >= 5 else "warm" if c["score"] >= 2.5 else "cool",
                          "attrs": ", ".join(c["attribute_labels"])[:60]})
        return {"cx": cx, "cy": cy, "email": email, "nodes": nodes}

    def _jdm_matches(run_id: str, conns: list[dict]) -> dict | None:
        arts = [a for a in vault.artifacts_for_run(run_id, "jdm") if a.status == 200]
        if not arts:
            return None
        try:
            sites = arts[-1].json() or []
        except Exception:
            return {"error": "dataset could not be parsed"}
        index = {}
        for site in sites if isinstance(sites, list) else []:
            for d in site.get("domains") or []:
                index[d.lower().removeprefix("www.")] = site
            if site.get("name"):
                index.setdefault(site["name"].lower(), site)
        out = {}
        for c in conns:
            key = c["connection"].lower().removeprefix("web: ")
            site = index.get(key) or index.get(key + ".com") or next(
                (v for k, v in index.items() if k.split(".")[0] == key.split(" ")[0]), None)
            if site:
                out[c["connection"]] = {"name": site.get("name"), "url": site.get("url"),
                                        "difficulty": site.get("difficulty"), "notes": site.get("notes")}
        return {"matches": out, "captured": arts[-1].utc_end}

    @app.post("/run/{run_id}/jdm")
    async def jdm_fetch(request: Request, run_id: str, csrf: str = Form("")):
        check_csrf(request, csrf)
        s, _ = need_run(request, run_id)
        try:
            async with SafeClient(settings, vault, run_id, transport=state.transport) as http:
                r = await http.fetch("jdm", JDM_URL, label="sites.json")
            if not r.ok:
                s.flash.append(f"JustDeleteMe dataset fetch failed (HTTP {r.status}).")
        except EgressBlocked as exc:
            s.flash.append(str(exc))
        raise Redirect(f"/run/{run_id}/identity#delete")

    @app.post("/run/{run_id}/fix")
    async def mark_fix(request: Request, run_id: str, connection: str = Form(...), done: str = Form("1"),
                       csrf: str = Form("")):
        check_csrf(request, csrf)
        need_run(request, run_id)
        vault.add_artifact(run_id=run_id, source="fixes", kind="manual", label="fix",
                           meta={"connection": connection, "done": done == "1", "at": utcnow()})
        raise Redirect(f"/run/{run_id}/identity#top")

    @app.post("/run/{run_id}/manual")
    async def manual_check(request: Request, run_id: str):
        form = await request.form()
        check_csrf(request, form.get("csrf"))
        s, _ = need_run(request, run_id)
        platform = str(form.get("platform") or "")
        if platform not in {p["key"] for p in linkage.MANUAL_PLATFORMS}:
            raise Redirect(f"/run/{run_id}/identity")
        attrs = []
        exists = form.get("exists") or "unknown"
        if exists == "yes":
            attrs.append("account")
        for field_, attr in (("shows_name", "name"), ("shows_photo", "photo"), ("shows_phone", "phone")):
            if form.get(field_) == "on":
                attrs.append(attr)
        note = str(form.get("note") or "")[:500]
        evidence = []
        shot = form.get("screenshot")
        if shot is not None and hasattr(shot, "read"):
            data = await shot.read(MAX_UPLOAD + 1)
            if data and len(data) <= MAX_UPLOAD:
                a = vault.add_artifact(run_id=run_id, source="manual", kind="upload", label="screenshot",
                                       meta={"platform": platform, "filename": getattr(shot, "filename", None)}, body=data)
                evidence.append(a.id)
        rec = vault.add_artifact(run_id=run_id, source="manual", kind="manual", label="platform_check",
                                 meta={"platform": platform, "exists": exists, "attrs": attrs, "note": note})
        evidence.insert(0, rec.id)
        sev = "medium" if {"name", "photo", "phone"} & set(attrs) else "low" if attrs else "info"
        shown = ", ".join(linkage.ATTR_LABELS[a] for a in attrs if a != "account") or "nothing identifying"
        vault.add_finding(run_id, Finding(
            source="manual", tier=0, category="identity", severity=sev, confidence="high",
            title=f"{platform}: account {'found' if exists == 'yes' else 'not found' if exists == 'no' else 'unknown'}; shows {shown}",
            detail={"platform": platform, "exists": exists, "note": note}, evidence_ids=evidence,
            identity_attrs=attrs, accessibility="public", connection=platform))
        s.flash.append(f"Recorded the {platform} check.")
        raise Redirect(f"/run/{run_id}/identity#manual")

    @app.get("/run/{run_id}/letter", response_class=HTMLResponse)
    async def letter(request: Request, run_id: str, connection: str = ""):
        s, run = need_run(request, run_id)
        conn = next((c for c in linkage.connections(vault.findings_for_run(run_id)) if c["connection"] == connection), None)
        return render(request, "letter.html", run=run, conn=conn, connection=connection, today=utcnow()[:10])

    # -------------------------------------------------------------- uploads
    @app.post("/run/{run_id}/upload")
    async def upload(request: Request, run_id: str):
        form = await request.form()
        check_csrf(request, form.get("csrf"))
        s, _ = need_run(request, run_id)
        kind = form.get("kind")
        f = form.get("file")
        if kind not in ("eml", "accesslog", "dmarc") or f is None or not hasattr(f, "read"):
            raise Redirect(f"/run/{run_id}/findings")
        data = await f.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            s.flash.append("File too large (25 MB max).")
            raise Redirect(f"/run/{run_id}/findings#uploads")
        meta = {"upload_kind": kind, "filename": getattr(f, "filename", None)}
        if kind == "accesslog" and form.get("asn") == "on":
            import csv
            import io
            rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig", "replace"))))
            col = next((c for c in (rows[0].keys() if rows else []) if "ip" in c.lower()), None)
            ips = sorted({(r.get(col) or "").strip() for r in rows if col}) if col else []
            meta["asn"] = await uploads.cymru_asn(ips)
        art = vault.add_artifact(run_id=run_id, source=f"upload.{kind}", kind="upload", label=kind, meta=meta, body=data)
        try:
            found = await asyncio.to_thread(uploads.parse_upload, art, s.identity)
            for fnd in found:
                vault.add_finding(run_id, fnd)
            s.flash.append(f"Upload analysed: {len(found)} finding(s).")
        except Exception as exc:
            s.flash.append(f"Could not parse upload: {type(exc).__name__}: {exc}")
        raise Redirect(f"/run/{run_id}/findings#uploads")

    # ------------------------------------------------------ pwned passwords
    @app.post("/api/pwned-range")
    async def pwned_range(request: Request):
        check_csrf(request, None)
        body = await request.json()
        s, _ = need_run(request, str(body.get("run_id", "")))
        prefix = str(body.get("prefix", "")).upper()
        if not re.fullmatch(r"[0-9A-F]{5}", prefix):
            return JSONResponse({"error": "bad prefix"}, status_code=400)
        try:
            async with SafeClient(settings, vault, body["run_id"], transport=state.transport) as http:
                r = await http.fetch("pwnedpasswords", f"https://api.pwnedpasswords.com/range/{prefix}",
                                     headers={"Add-Padding": "true"}, label="range", extra_meta={"prefix": prefix})
        except EgressBlocked as exc:
            return JSONResponse({"error": str(exc)}, status_code=503)
        if not r.ok:
            return JSONResponse({"error": f"HTTP {r.status}"}, status_code=502)
        return PlainTextResponse(r.text())

    @app.post("/api/pwned-result")
    async def pwned_result(request: Request):
        check_csrf(request, None)
        body = await request.json()
        run_id = str(body.get("run_id", ""))
        need_run(request, run_id)
        prefix = str(body.get("prefix", "")).upper()
        count = int(body.get("count") or 0)
        ev = [a.id for a in vault.artifacts_for_run(run_id, "pwnedpasswords") if a.meta.get("prefix") == prefix][-1:]
        vault.add_finding(run_id, Finding(
            source="pwnedpasswords", tier=1, category="password", severity="high" if count else "info",
            confidence="high",
            title=(f"A password you tested appears {count:,} times in Pwned Passwords: stop using it" if count
                   else "A password you tested was not found in Pwned Passwords"),
            detail={"hash_prefix": prefix, "count": count,
                    "note": "Only the first 5 hex characters of the SHA-1 hash left this machine; the password was hashed in the browser."},
            evidence_ids=ev))
        return JSONResponse({"ok": True})

    # -------------------------------------------------------------- locator
    @app.get("/locate/{finding_id}", response_class=HTMLResponse)
    async def locate(request: Request, finding_id: str):
        s = need_identity(request)
        f = vault.get_finding(finding_id)
        run = vault.get_run(f.run_id) if f else None
        if not f or not run or run["email"] != s.identity.email:
            raise Redirect("/")
        return render(request, "locator.html", f=f, run=run, v=_locator_view(f, s.identity))

    def _locator_view(f: Finding, ident: Identity) -> dict:
        return locator.view_for(vault, f, ident.query_set, ident.email)

    @app.post("/locate/{finding_id}/capture")
    async def locate_capture(request: Request, finding_id: str, csrf: str = Form("")):
        check_csrf(request, csrf)
        s = need_identity(request)
        f = vault.get_finding(finding_id)
        run = vault.get_run(f.run_id) if f else None
        if not f or not run or run["email"] != s.identity.email or f.category == "phishing":
            raise Redirect("/")
        url = (f.locator or {}).get("url") or f.url
        if url and urlsplit(url).scheme in ("http", "https"):
            try:
                async with SafeClient(settings, vault, f.run_id, transport=state.transport) as http:
                    await http.fetch(locator.SNAPSHOT_SOURCE, url, label="snapshot", max_bytes=15 * 1024 * 1024,
                                     extra_meta={"page_url": url, "found_by": "manual_capture"})
            except EgressBlocked as exc:
                s.flash.append(str(exc))
        raise Redirect(f"/locate/{finding_id}")

    @app.post("/locate/{finding_id}/urlscan-shot")
    async def urlscan_shot(request: Request, finding_id: str, csrf: str = Form("")):
        check_csrf(request, csrf)
        s = need_identity(request)
        f = vault.get_finding(finding_id)
        run = vault.get_run(f.run_id) if f else None
        if not f or not run or run["email"] != s.identity.email:
            raise Redirect("/")
        uid = (f.locator or {}).get("uuid", "")
        if re.fullmatch(r"[0-9a-f-]{36}", uid):
            async with SafeClient(settings, vault, f.run_id, transport=state.transport) as http:
                await http.fetch("urlscan_shot", f"https://urlscan.io/screenshots/{uid}.png", label="screenshot",
                                 max_bytes=10 * 1024 * 1024, extra_meta={"uuid": uid})
        raise Redirect(f"/locate/{finding_id}")

    @app.get("/snapshot/{art_id}")
    async def snapshot(request: Request, art_id: str):
        _, art = need_artifact(request, art_id)
        s = S(request)
        data, _hits = await asyncio.to_thread(locator.render_snapshot, art, s.identity.query_set)
        return Response(data, media_type="text/html; charset=utf-8",
                        headers={"Content-Security-Policy": locator.SNAPSHOT_CSP, "X-Frame-Options": "SAMEORIGIN"})

    @app.get("/pdfpage/{art_id}/{page}.png")
    async def pdfpage(request: Request, art_id: str, page: int):
        _, art = need_artifact(request, art_id)
        png = await asyncio.to_thread(locator.render_pdf_page, art, page, S(request).identity.query_set)
        return Response(png, media_type="image/png")

    @app.get("/artifact/{art_id}", response_class=HTMLResponse)
    async def artifact_view(request: Request, art_id: str):
        _, art = need_artifact(request, art_id)
        return render(request, "artifact.html", a=art)

    @app.get("/artifact/{art_id}/raw")
    async def artifact_raw(request: Request, art_id: str):
        _, art = need_artifact(request, art_id)
        return Response(art.body(), media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="artifact-{art.seq}-{art.id[:8]}.bin"'})

    @app.get("/artifact/{art_id}/image")
    async def artifact_image(request: Request, art_id: str):
        _, art = need_artifact(request, art_id)
        body = art.body()
        if body.startswith(b"\x89PNG\r\n\x1a\n"):
            mt = "image/png"
        elif body.startswith(b"\xff\xd8\xff"):
            mt = "image/jpeg"
        else:
            return PlainTextResponse("Not an image", status_code=415)
        return Response(body, media_type=mt)

    # ------------------------------------------------------------- settings
    @app.get("/settings", response_class=HTMLResponse)
    async def settings_view(request: Request):
        return render(request, "settings.html", secrets=configured_secrets(), secret_names=SECRET_NAMES)

    @app.post("/settings")
    async def settings_save(request: Request):
        form = await request.form()
        check_csrf(request, form.get("csrf"))
        proxy = str(form.get("proxy") or "").strip()
        if proxy and not re.match(r"^(socks5h?|socks4|http|https)://[\w.\-]+:\d+/?$", proxy):
            S(request).flash.append("Proxy must look like socks5://127.0.0.1:1080")
            raise Redirect("/settings")
        settings.proxy = proxy
        settings.require_proxy = form.get("require_proxy") == "on"
        settings.smtp_host = str(form.get("smtp_host") or "").strip()
        settings.smtp_port = int(form.get("smtp_port") or 587)
        settings.smtp_user = str(form.get("smtp_user") or "").strip()
        settings.smtp_from = str(form.get("smtp_from") or "").strip()
        settings.intelx_api_root = str(form.get("intelx_api_root") or settings.intelx_api_root).strip()
        settings.whoisxml_mode = "purchase" if form.get("whoisxml_mode") == "purchase" else "preview"
        settings.google_client_secret = str(form.get("google_client_secret") or "").strip()
        settings.sanctions_lists = [k for k in ("ofac", "un", "uk", "eu") if form.get(f"list_{k}") == "on"]
        settings.save()
        S(request).flash.append("Settings saved.")
        raise Redirect("/settings")

    @app.get("/api/egress")
    async def api_egress(request: Request):
        try:
            return JSONResponse(await egress_ip(settings))
        except EgressBlocked as exc:
            return JSONResponse({"error": str(exc)}, status_code=503)
        except Exception as exc:
            return JSONResponse({"error": f"{type(exc).__name__}: {exc}"}, status_code=502)

    @app.get("/evidence/verify", response_class=HTMLResponse)
    async def evidence_verify(request: Request):
        res = await asyncio.to_thread(vault.verify)
        return render(request, "verify.html", res=res)

    return app
