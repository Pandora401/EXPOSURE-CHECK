"""Run orchestration: collect -> parse -> store findings -> seal (signed manifest + RFC 3161)."""
from __future__ import annotations

import asyncio
import hashlib
import traceback

from . import tsa
from .collectors import Context, registry
from .config import Settings
from .identity import Identity
from .locator import SNAPSHOT_SOURCE
from .net import EgressBlocked, SafeClient
from .vault import Vault, utcnow

STATUS: dict[str, dict] = {}


def artifacts_for_parse(vault: Vault, run_id: str, name: str):
    own = vault.artifacts_for_run(run_id, name)
    snaps = [a for a in vault.artifacts_for_run(run_id, SNAPSHOT_SOURCE) if a.meta.get("found_by") == name]
    return own + snaps


async def execute_run(vault: Vault, settings: Settings, identity: Identity, run_id: str,
                      names: list[str], options: dict, transport=None) -> dict:
    status = STATUS.setdefault(run_id, {"state": "running", "collectors": {}, "started": utcnow()})
    reg = registry()
    selected = []
    for n in names:
        c = reg.get(n)
        if not c:
            continue
        ok, why = c.available(settings, identity)
        if ok:
            selected.append(c)
            status["collectors"][n] = {"title": c.title, "state": "queued"}
        else:
            status["collectors"][n] = {"title": c.title, "state": "skipped", "error": why}
    try:
        async with SafeClient(settings, vault, run_id, transport=transport) as http:
            ctx = Context(run_id=run_id, identity=identity, http=http, vault=vault, settings=settings, options=options)
            sem = asyncio.Semaphore(4)

            async def one(c):
                st = status["collectors"][c.name]
                async with sem:
                    st.update(state="running", started=utcnow())
                    try:
                        await c.collect(ctx)
                        st["state"] = "parsing"
                        arts = artifacts_for_parse(vault, run_id, c.name)
                        findings = c.parse(arts, identity)
                        for f in findings:
                            if not f.evidence_ids:
                                f.evidence_ids = [a.id for a in arts]
                            vault.add_finding(run_id, f)
                        st.update(state="done", findings=len(findings))
                    except EgressBlocked:
                        raise
                    except Exception as exc:
                        st.update(state="error", error=f"{type(exc).__name__}: {exc}",
                                  trace=traceback.format_exc(limit=3))
                    finally:
                        arts = vault.artifacts_for_run(run_id, c.name)
                        st["artifacts"] = len(arts)
                        st["last_hash"] = arts[-1].chain_hash if arts else None
                        st["finished"] = utcnow()

            await asyncio.gather(*(one(c) for c in selected))
        status["state"] = "sealing"
    except EgressBlocked as exc:
        status.update(state="blocked", error=str(exc))
        for st in status["collectors"].values():
            if st.get("state") in ("queued", "running", "parsing"):
                st.update(state="blocked", error="nothing sent (kill switch)")
    await seal(vault, settings, run_id, status)
    if status["state"] == "sealing":
        status["state"] = "finished"
    return status


async def seal(vault: Vault, settings: Settings, run_id: str, status: dict | None = None) -> None:
    """Sign the run manifest and timestamp its digest (only the digest leaves the machine)."""
    vault.finalize_run(run_id, status=(status or {}).get("state", "finished").replace("sealing", "finished"))
    run = vault.get_run(run_id)
    mbytes = (run or {}).get("manifest", "").encode("utf-8")
    digest = hashlib.sha256(mbytes).digest()
    results = []
    try:
        for t in await tsa.timestamp(settings, digest):
            if "token" in t:
                vault.add_tsa_token(run_id, t["tsa_url"], digest.hex(), t["token"], t["gen_time"])
                results.append({"tsa_url": t["tsa_url"], "gen_time": t["gen_time"]})
            else:
                results.append(t)
    except EgressBlocked as exc:
        results.append({"error": str(exc)})
    if status is not None:
        status["tsa"] = results


def needs_reseal(vault: Vault, run_id: str) -> bool:
    import json
    run = vault.get_run(run_id)
    if not run or not run.get("manifest"):
        return True
    m = json.loads(run["manifest"])
    return (len(m.get("artifacts", [])) != len(vault.artifacts_for_run(run_id))
            or len(m.get("findings", [])) != len(vault.findings_for_run(run_id)))


def reparse(vault: Vault, run_id: str, identity: Identity) -> dict[str, int]:
    """Re-derive findings from stored evidence without network access (reproducibility check)."""
    counts = {}
    for name, c in registry().items():
        arts = artifacts_for_parse(vault, run_id, name)
        if arts:
            counts[name] = len(c.parse(arts, identity))
    return counts
