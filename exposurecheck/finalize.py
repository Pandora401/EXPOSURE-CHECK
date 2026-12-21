"""Finish a check: save ONE self-contained HTML report, then wipe everything else.

What the wipe does, and what it can honestly promise:
  * every file the tool wrote under its data folder (evidence database and its WAL,
    response bodies, uploads, the run-signing key) is overwritten once with zeros,
    flushed to the device, then deleted; empty folders are removed;
  * in-memory state (sessions, run status, pending verification codes) is dropped;
    process memory is only truly released when the process exits, which is why
    "Finish" offers to shut the tool down;
  * on SSDs, wear levelling and TRIM mean an in-place overwrite cannot guarantee the
    old flash blocks are unreadable. The strong guarantees are data that never touched
    the disk (the container's RAM-only /data) or full-disk encryption.

The report is written to OUT_DIR (outside the data folder) and is never wiped.
"""
from __future__ import annotations

import base64
import gc
import hashlib
import json
import os
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

import jinja2

from . import __version__, locator
from . import report as report_mod
from .config import OUT_DIR, PKG_DIR
from .vault import Vault, utcnow

MAX_PDF_IMAGES = 12              # embedded page images per report (keeps the file a sensible size)
MAX_PDF_PAGES_PER_FINDING = 4
SETTINGS_FILE = "settings.json"

REPORT_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
              "form-action 'none'; frame-ancestors 'none'")


def safe_href(url: str | None) -> str:
    if not url:
        return "#"
    return url if urlsplit(url).scheme in ("http", "https") else "#"


def _host(url: str | None) -> str:
    try:
        return urlsplit(url or "").hostname or ""
    except ValueError:
        return ""


_env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(PKG_DIR / "templates")), autoescape=True)
_env.filters["safe_href"] = safe_href
_env.filters["host"] = _host
_env.filters["pretty"] = lambda v: json.dumps(v, indent=2, default=str, ensure_ascii=False)


def _data_uri(body: bytes) -> str | None:
    if body.startswith(b"\x89PNG\r\n\x1a\n"):
        mt = "image/png"
    elif body.startswith(b"\xff\xd8\xff"):
        mt = "image/jpeg"
    else:
        return None
    return f"data:{mt};base64," + base64.b64encode(body).decode("ascii")


def build_html(vault: Vault, run_id: str) -> str:
    """Self-contained report: no scripts, no external loads, every highlight and image inline."""
    rep = report_mod.build_report(vault, run_id)
    run = vault.get_run(run_id) or {}
    email = run.get("email") or ""
    emails = run.get("aliases") or [email]
    by_id = {f.id: f for f in vault.findings_for_run(run_id)}
    images_left = MAX_PDF_IMAGES
    views: dict[str, dict] = {}
    for fr in rep["findings"]:
        f = by_id.get(fr["id"])
        if not f or not (f.locator or f.url):
            continue
        try:
            v = locator.view_for(vault, f, emails, email)
        except Exception as exc:  # a damaged artifact must not stop the report
            views[f.id] = {"error": f"location data unavailable ({type(exc).__name__})"}
            continue
        snap = v.get("snapshot")
        if snap and v.get("pdf_pages"):
            art = vault.get_artifact(snap["artifact_id"])
            imgs = []
            for p in v["pdf_pages"][:MAX_PDF_PAGES_PER_FINDING]:
                if images_left <= 0 or art is None:
                    break
                try:
                    imgs.append({"page": p, "src": _data_uri(locator.render_pdf_page(art, p, emails))})
                    images_left -= 1
                except Exception:
                    break
            v["pdf_images"] = imgs
            v["pdf_more"] = len(v["pdf_pages"]) - len(imgs)
        if v.get("shot"):
            art = vault.get_artifact(v["shot"])
            v["shot_src"] = _data_uri(art.body()) if art else None
        views[f.id] = v

    manifest = run.get("manifest") or ""
    integrity = {
        "manifest": manifest,
        "manifest_sha256": hashlib.sha256(manifest.encode("utf-8")).hexdigest() if manifest else None,
        "signature": run.get("signature"),
        "public_key": vault.public_key_pem().decode("ascii") if manifest else None,
        "tsa": [{"tsa_url": t["tsa_url"], "gen_time": t["gen_time"],
                 "token_b64": base64.b64encode(bytes(t["token"])).decode("ascii")} for t in vault.tsa_tokens(run_id)],
    }
    verification = (run.get("params") or {}).get("verification") or {}
    return _env.get_template("report.html").render(
        rep=rep, views=views, version=__version__, integrity=integrity, verification=verification,
        csp=REPORT_CSP)


def _unique(path: Path) -> Path:
    n, p = 1, path
    while p.exists():
        n += 1
        p = path.with_name(f"{path.stem}-{n}{path.suffix}")
    return p


def save_report(vault: Vault, run_id: str, out_dir: Path | None = None, bundle: bool = False) -> dict:
    """Write the HTML report (and optionally the evidence zip) to out_dir. No email address in file names."""
    out_dir = Path(out_dir or OUT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    run = vault.get_run(run_id) or {}
    stamp = (run.get("started") or utcnow())[:19].replace("-", "").replace(":", "")
    stem = f"exposure-report-{stamp}-{run_id[:8]}"
    html = build_html(vault, run_id)
    data = html.encode("utf-8")
    path = _unique(out_dir / f"{stem}.html")
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (out_dir / f"{path.name}.sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    res = {"report": path.name, "sha256": digest, "bytes": len(data), "out_dir": str(out_dir),
           "out_label": os.environ.get("EXPOSURECHECK_OUT_LABEL") or str(out_dir)}
    if bundle:
        z = report_mod.export_bundle(vault, run_id, html)
        zpath = _unique(out_dir / f"{stem}-evidence.zip")
        zpath.write_bytes(z)
        res.update(bundle=zpath.name, bundle_sha256=hashlib.sha256(z).hexdigest(), bundle_bytes=len(z))
    return res


def _overwrite(path: Path) -> bool:
    size = path.stat().st_size
    zeros = b"\0" * (1024 * 1024)
    try:
        with open(path, "r+b", buffering=0) as fh:
            left = size
            while left > 0:
                n = fh.write(zeros[:min(left, len(zeros))])
                left -= n
            os.fsync(fh.fileno())
        return True
    except OSError:
        return False


def wipe(vault: Vault, protect: list[Path] | None = None, forget_settings: bool = False) -> dict:
    """Overwrite and delete everything in the vault's folder, then reopen an empty vault.

    Refuses to run unless the folder actually holds this tool's evidence database, so a
    misconfigured path can never turn this into a general-purpose delete.
    """
    root = vault.path.parent.resolve()
    if not vault.path.exists() or vault.path.suffix != ".db" or root == Path(root.anchor):
        raise RuntimeError(f"Refusing to wipe {root}: it does not look like this tool's data folder.")
    protected = [Path(p).resolve() for p in (protect or [])]

    def is_protected(p: Path) -> bool:
        return any(p == x or x in p.parents for x in protected)

    vault.close()
    removed = overwritten = 0
    total = 0
    kept, errors = [], []
    for p in sorted((q for q in root.rglob("*") if q.is_file()), key=lambda q: len(q.parts), reverse=True):
        rp = p.resolve()
        if is_protected(rp):
            continue
        if rp.parent == root and rp.name == SETTINGS_FILE and not forget_settings:
            kept.append(rp.name)
            continue
        size = rp.stat().st_size
        if _overwrite(rp):
            overwritten += 1
        try:
            rp.unlink()
            removed += 1
            total += size
        except OSError as exc:
            errors.append(f"{rp.name}: {exc.strerror or exc}")
    for d in sorted((q for q in root.rglob("*") if q.is_dir()), key=lambda q: len(q.parts), reverse=True):
        if not is_protected(d.resolve()):
            try:
                d.rmdir()
            except OSError:
                pass
    vault.reopen()
    gc.collect()
    return {"data_dir": str(root), "files_removed": removed, "files_overwritten": overwritten,
            "bytes": total, "kept": kept, "errors": errors, "at": utcnow()}


def reset_settings(settings) -> None:
    """Forget non-secret settings in memory too (API keys live in the OS keyring/env, not here)."""
    from .config import Settings
    for k, v in asdict(Settings()).items():
        setattr(settings, k, v)
