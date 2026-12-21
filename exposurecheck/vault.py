"""Append-only evidence vault.

Every outbound response (and every local event that matters, e.g. a
verification) becomes an artifact. Artifacts form one global hash chain:

    record_hash = SHA-256(canonical JSON of all artifact fields incl. body_sha256)
    chain_hash  = SHA-256(prev_chain_hash || record_hash)

SQLite triggers reject UPDATE/DELETE on evidence tables. Each finished run
gets a manifest signed with a local Ed25519 key, and the manifest digest is
timestamped by RFC 3161 TSAs (see tsa.py).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .config import DATA_DIR, ensure_dirs

BLOB_THRESHOLD = 2 * 1024 * 1024
GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  id TEXT PRIMARY KEY, email TEXT, aliases TEXT, params TEXT, level INTEGER,
  started TEXT, finished TEXT, status TEXT, head_hash TEXT, manifest TEXT, signature TEXT);
CREATE TABLE IF NOT EXISTS artifacts(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, run_id TEXT, source TEXT,
  kind TEXT, label TEXT, meta TEXT, status INTEGER, response_headers TEXT, body BLOB,
  body_path TEXT, body_sha256 TEXT, body_size INTEGER, tls_cert_sha256 TEXT,
  utc_start TEXT, utc_end TEXT, record_hash TEXT, prev_hash TEXT, chain_hash TEXT);
CREATE INDEX IF NOT EXISTS ix_art_run ON artifacts(run_id);
CREATE TABLE IF NOT EXISTS findings(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, run_id TEXT, source TEXT,
  tier INTEGER, category TEXT, severity TEXT, confidence TEXT, title TEXT, data TEXT,
  evidence_ids TEXT, parser_version TEXT, created TEXT, finding_hash TEXT);
CREATE INDEX IF NOT EXISTS ix_find_run ON findings(run_id);
CREATE TABLE IF NOT EXISTS tsa_tokens(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, tsa_url TEXT, imprint TEXT,
  token BLOB, gen_time TEXT, created TEXT);
CREATE TRIGGER IF NOT EXISTS art_no_update BEFORE UPDATE ON artifacts
  BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS art_no_delete BEFORE DELETE ON artifacts
  BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS find_no_update BEFORE UPDATE ON findings
  BEGIN SELECT RAISE(ABORT, 'findings are append-only'); END;
CREATE TRIGGER IF NOT EXISTS find_no_delete BEFORE DELETE ON findings
  BEGIN SELECT RAISE(ABORT, 'findings are append-only'); END;
CREATE TRIGGER IF NOT EXISTS tsa_no_update BEFORE UPDATE ON tsa_tokens
  BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS tsa_no_delete BEFORE DELETE ON tsa_tokens
  BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Artifact:
    seq: int
    id: str
    run_id: str
    source: str
    kind: str
    label: str
    meta: dict
    status: int | None
    response_headers: dict
    body_sha256: str
    body_size: int
    body_path: str | None
    tls_cert_sha256: str | None
    utc_start: str
    utc_end: str
    record_hash: str
    prev_hash: str
    chain_hash: str
    _vault: "Vault | None" = None

    def body(self) -> bytes:
        assert self._vault is not None
        return self._vault.artifact_body(self.id)

    def text(self) -> str:
        return self.body().decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body() or b"null")
        except ValueError:
            return None


@dataclass
class Finding:
    source: str
    tier: int
    category: str          # breach, stealer, paste, leak, sanctions, reputation, exposure, identity, firstparty, phishing, clear, password
    title: str
    severity: str          # critical, high, medium, low, info
    confidence: str = "medium"
    detail: dict | None = None
    evidence_ids: list[str] | None = None
    locator: dict | None = None
    identity_attrs: list[str] | None = None
    accessibility: str | None = None   # public, logged_in, breach
    connection: str | None = None      # grouping key for identity linkage
    url: str | None = None
    dates: dict | None = None          # e.g. {"breach": "2021-06-01", "added": "..."}
    id: str | None = None
    run_id: str | None = None
    created: str | None = None
    parser_version: str = __version__

    def data(self) -> dict:
        return {
            "detail": self.detail or {}, "locator": self.locator, "identity_attrs": self.identity_attrs or [],
            "accessibility": self.accessibility, "connection": self.connection, "url": self.url,
            "dates": self.dates or {},
        }


class Vault:
    def __init__(self, path: Path | None = None):
        ensure_dirs()
        self.path = Path(path) if path else DATA_DIR / "evidence.db"
        self.blob_dir = self.path.parent / "blobs"
        self.blob_dir.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA secure_delete=ON")
            self.conn.executescript(SCHEMA)

    def close(self) -> None:
        with self.lock:
            try:
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            self.conn.close()

    def reopen(self) -> None:
        """Start a fresh, empty store at the same path (used after a wipe)."""
        self.__init__(self.path)

    # ------------------------------------------------------------------ runs
    def create_run(self, email: str, aliases: list[str], params: dict, level: int) -> str:
        run_id = uuid.uuid4().hex
        with self.lock:
            self.conn.execute(
                "INSERT INTO runs(id,email,aliases,params,level,started,status) VALUES(?,?,?,?,?,?,?)",
                (run_id, email, json.dumps(aliases), json.dumps(params), level, utcnow(), "running"))
        return run_id

    def get_run(self, run_id: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["aliases"] = json.loads(d["aliases"] or "[]")
        d["params"] = json.loads(d["params"] or "{}")
        return d

    def list_runs(self, email: str | None = None) -> list[dict]:
        q, args = "SELECT id,email,started,finished,status,level FROM runs", ()
        if email:
            q, args = q + " WHERE email=?", (email,)
        return [dict(r) for r in self.conn.execute(q + " ORDER BY started DESC", args)]

    def set_run_status(self, run_id: str, status: str) -> None:
        with self.lock:
            self.conn.execute("UPDATE runs SET status=? WHERE id=?", (status, run_id))

    # ------------------------------------------------------------- artifacts
    def add_artifact(self, *, run_id: str, source: str, kind: str, label: str, meta: dict,
                     status: int | None = None, response_headers: dict | None = None,
                     body: bytes | None = None, tls_cert_sha256: str | None = None,
                     utc_start: str | None = None, utc_end: str | None = None) -> Artifact:
        body = body or b""
        body_sha = sha256_hex(body)
        body_path = None
        store_inline: bytes | None = body
        if len(body) > BLOB_THRESHOLD:
            body_path = body_sha
            target = self.blob_dir / body_sha
            if not target.exists():
                target.write_bytes(body)
            store_inline = None
        art_id = uuid.uuid4().hex
        utc_start = utc_start or utcnow()
        utc_end = utc_end or utcnow()
        record = {
            "id": art_id, "run_id": run_id, "source": source, "kind": kind, "label": label,
            "meta": meta, "status": status, "response_headers": response_headers or {},
            "body_sha256": body_sha, "body_size": len(body), "tls_cert_sha256": tls_cert_sha256,
            "utc_start": utc_start, "utc_end": utc_end,
        }
        record_hash = sha256_hex(canonical(record))
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                row = self.conn.execute("SELECT chain_hash FROM artifacts ORDER BY seq DESC LIMIT 1").fetchone()
                prev = row["chain_hash"] if row else GENESIS
                chain = sha256_hex((prev + record_hash).encode())
                self.conn.execute(
                    "INSERT INTO artifacts(id,run_id,source,kind,label,meta,status,response_headers,body,body_path,"
                    "body_sha256,body_size,tls_cert_sha256,utc_start,utc_end,record_hash,prev_hash,chain_hash)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (art_id, run_id, source, kind, label, json.dumps(meta, default=str), status,
                     json.dumps(response_headers or {}), store_inline, body_path, body_sha, len(body),
                     tls_cert_sha256, utc_start, utc_end, record_hash, prev, chain))
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
        return self.get_artifact(art_id)  # type: ignore[return-value]

    def _row_to_artifact(self, r: sqlite3.Row) -> Artifact:
        return Artifact(
            seq=r["seq"], id=r["id"], run_id=r["run_id"], source=r["source"], kind=r["kind"],
            label=r["label"], meta=json.loads(r["meta"] or "{}"), status=r["status"],
            response_headers=json.loads(r["response_headers"] or "{}"), body_sha256=r["body_sha256"],
            body_size=r["body_size"], body_path=r["body_path"], tls_cert_sha256=r["tls_cert_sha256"],
            utc_start=r["utc_start"], utc_end=r["utc_end"], record_hash=r["record_hash"],
            prev_hash=r["prev_hash"], chain_hash=r["chain_hash"], _vault=self)

    _ART_COLS = ("seq,id,run_id,source,kind,label,meta,status,response_headers,body_path,body_sha256,"
                 "body_size,tls_cert_sha256,utc_start,utc_end,record_hash,prev_hash,chain_hash")

    def get_artifact(self, art_id: str) -> Artifact | None:
        r = self.conn.execute(f"SELECT {self._ART_COLS} FROM artifacts WHERE id=?", (art_id,)).fetchone()
        return self._row_to_artifact(r) if r else None

    def artifacts_for_run(self, run_id: str, source: str | None = None) -> list[Artifact]:
        q, args = f"SELECT {self._ART_COLS} FROM artifacts WHERE run_id=?", [run_id]
        if source:
            q += " AND source=?"
            args.append(source)
        return [self._row_to_artifact(r) for r in self.conn.execute(q + " ORDER BY seq", args)]

    def artifact_body(self, art_id: str) -> bytes:
        r = self.conn.execute("SELECT body, body_path FROM artifacts WHERE id=?", (art_id,)).fetchone()
        if not r:
            raise KeyError(art_id)
        if r["body_path"]:
            return (self.blob_dir / r["body_path"]).read_bytes()
        return bytes(r["body"] or b"")

    # -------------------------------------------------------------- findings
    def add_finding(self, run_id: str, f: Finding) -> Finding:
        f.id = uuid.uuid4().hex
        f.run_id = run_id
        f.created = utcnow()
        data = f.data()
        payload = {"id": f.id, "run_id": run_id, "source": f.source, "tier": f.tier, "category": f.category,
                   "severity": f.severity, "confidence": f.confidence, "title": f.title, "data": data,
                   "evidence_ids": f.evidence_ids or [], "parser_version": f.parser_version, "created": f.created}
        with self.lock:
            self.conn.execute(
                "INSERT INTO findings(id,run_id,source,tier,category,severity,confidence,title,data,evidence_ids,"
                "parser_version,created,finding_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f.id, run_id, f.source, f.tier, f.category, f.severity, f.confidence, f.title,
                 json.dumps(data, default=str), json.dumps(f.evidence_ids or []), f.parser_version, f.created,
                 sha256_hex(canonical(payload))))
        return f

    def findings_for_run(self, run_id: str) -> list[Finding]:
        out = []
        for r in self.conn.execute("SELECT * FROM findings WHERE run_id=? ORDER BY seq", (run_id,)):
            data = json.loads(r["data"] or "{}")
            out.append(Finding(
                source=r["source"], tier=r["tier"], category=r["category"], title=r["title"],
                severity=r["severity"], confidence=r["confidence"], detail=data.get("detail"),
                evidence_ids=json.loads(r["evidence_ids"] or "[]"), locator=data.get("locator"),
                identity_attrs=data.get("identity_attrs"), accessibility=data.get("accessibility"),
                connection=data.get("connection"), url=data.get("url"), dates=data.get("dates"),
                id=r["id"], run_id=r["run_id"], created=r["created"], parser_version=r["parser_version"]))
        return out

    def get_finding(self, finding_id: str) -> Finding | None:
        r = self.conn.execute("SELECT run_id FROM findings WHERE id=?", (finding_id,)).fetchone()
        if not r:
            return None
        return next((f for f in self.findings_for_run(r["run_id"]) if f.id == finding_id), None)

    # ------------------------------------------------------- signing / manifest
    def _signing_key(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        p = self.path.parent / "keys" / "ed25519.pem"
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists():
            return serialization.load_pem_private_key(p.read_bytes(), password=None)
        key = Ed25519PrivateKey.generate()
        p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
        return key

    def public_key_pem(self) -> bytes:
        from cryptography.hazmat.primitives import serialization
        return self._signing_key().public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def build_manifest(self, run_id: str) -> dict:
        run = self.get_run(run_id) or {}
        arts = self.artifacts_for_run(run_id)
        finds = self.conn.execute("SELECT id, finding_hash FROM findings WHERE run_id=? ORDER BY seq", (run_id,)).fetchall()
        head = self.conn.execute("SELECT chain_hash FROM artifacts ORDER BY seq DESC LIMIT 1").fetchone()
        return {
            "run_id": run_id, "email": run.get("email"), "aliases": run.get("aliases"),
            # signed, so a report cannot later claim a verification that did not happen
            "level": run.get("level"), "verification": (run.get("params") or {}).get("verification"),
            "started": run.get("started"), "finished": run.get("finished") or utcnow(),
            "tool_version": __version__, "chain_scope": "global",
            "artifacts": [{"seq": a.seq, "id": a.id, "source": a.source, "label": a.label,
                           "body_sha256": a.body_sha256, "record_hash": a.record_hash,
                           "chain_hash": a.chain_hash} for a in arts],
            "findings": [{"id": r["id"], "finding_hash": r["finding_hash"]} for r in finds],
            "head_hash": head["chain_hash"] if head else GENESIS,
        }

    def finalize_run(self, run_id: str, status: str = "finished") -> dict:
        manifest = self.build_manifest(run_id)
        manifest["finished"] = utcnow()
        mbytes = canonical(manifest)
        sig = self._signing_key().sign(mbytes).hex()
        with self.lock:
            self.conn.execute(
                "UPDATE runs SET finished=?, status=?, head_hash=?, manifest=?, signature=? WHERE id=?",
                (manifest["finished"], status, manifest["head_hash"], mbytes.decode("utf-8"), sig, run_id))
        return manifest

    def add_tsa_token(self, run_id: str, tsa_url: str, imprint: str, token: bytes, gen_time: str) -> None:
        with self.lock:
            self.conn.execute(
                "INSERT INTO tsa_tokens(run_id,tsa_url,imprint,token,gen_time,created) VALUES(?,?,?,?,?,?)",
                (run_id, tsa_url, imprint, token, gen_time, utcnow()))

    def tsa_tokens(self, run_id: str) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM tsa_tokens WHERE run_id=? ORDER BY seq", (run_id,))]

    # ----------------------------------------------------------------- verify
    def verify(self) -> dict:
        """Recompute every body hash, record hash and chain link; check run signatures and TSA imprints."""
        errors: list[str] = []
        prev = GENESIS
        count = 0
        for r in self.conn.execute(f"SELECT {self._ART_COLS} FROM artifacts ORDER BY seq"):
            a = self._row_to_artifact(r)
            count += 1
            try:
                body = self.artifact_body(a.id)
            except FileNotFoundError:
                errors.append(f"artifact {a.seq}: blob missing")
                body = b""
            if sha256_hex(body) != a.body_sha256:
                errors.append(f"artifact {a.seq}: body hash mismatch")
            record = {
                "id": a.id, "run_id": a.run_id, "source": a.source, "kind": a.kind, "label": a.label,
                "meta": a.meta, "status": a.status, "response_headers": a.response_headers,
                "body_sha256": a.body_sha256, "body_size": a.body_size, "tls_cert_sha256": a.tls_cert_sha256,
                "utc_start": a.utc_start, "utc_end": a.utc_end,
            }
            if sha256_hex(canonical(record)) != a.record_hash:
                errors.append(f"artifact {a.seq}: record hash mismatch (metadata altered)")
            if a.prev_hash != prev:
                errors.append(f"artifact {a.seq}: chain broken (prev hash mismatch)")
            if sha256_hex((a.prev_hash + a.record_hash).encode()) != a.chain_hash:
                errors.append(f"artifact {a.seq}: chain hash mismatch")
            prev = a.chain_hash
        from cryptography.exceptions import InvalidSignature
        pub = self._signing_key().public_key()
        runs_checked = 0
        for run in self.conn.execute("SELECT id, manifest, signature FROM runs WHERE manifest IS NOT NULL"):
            runs_checked += 1
            mbytes = run["manifest"].encode("utf-8")
            try:
                pub.verify(bytes.fromhex(run["signature"]), mbytes)
            except (InvalidSignature, ValueError):
                errors.append(f"run {run['id']}: manifest signature invalid")
            manifest = json.loads(mbytes)
            for item in manifest.get("artifacts", []):
                a = self.get_artifact(item["id"])
                if not a or a.chain_hash != item["chain_hash"]:
                    errors.append(f"run {run['id']}: artifact {item['id']} differs from manifest")
            digest = sha256_hex(mbytes)
            for tok in self.tsa_tokens(run["id"]):
                if tok["imprint"] != digest:
                    errors.append(f"run {run['id']}: TSA token from {tok['tsa_url']} does not cover the manifest")
        return {"ok": not errors, "artifacts_checked": count, "runs_checked": runs_checked,
                "head_hash": prev, "errors": errors}
