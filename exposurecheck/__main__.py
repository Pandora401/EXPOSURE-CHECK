"""Command line.

    python -m exposurecheck serve [--port 8765] [--host 127.0.0.1] [--no-browser]
    python -m exposurecheck scan  [--email ADDRESS] [--sources default|all|a,b,c] [--bundle] [--keep-data]
    python -m exposurecheck wipe  [--yes] [--forget-settings]
    python -m exposurecheck keys list | set NAME | delete NAME
    python -m exposurecheck verify
    python -m exposurecheck settings
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
import webbrowser
from dataclasses import asdict


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="exposurecheck")
    sub = p.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve", help="start the web UI")
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--host", default="127.0.0.1",
                    help="listen address; keep 127.0.0.1 except inside a container (see docker-compose.yml)")
    sv.add_argument("--no-browser", action="store_true")
    sc = sub.add_parser("scan", help="headless: check, save the HTML report, wipe, exit")
    sc.add_argument("--email", help="omit to be asked (keeps the address out of shell history and container config)")
    sc.add_argument("--sources", default="default", help="default | all | comma-separated collector names")
    sc.add_argument("--last-password-change", default="", help="YYYY-MM-DD, downgrades older breaches")
    sc.add_argument("--no-aliases", action="store_true", help="query only the exact address")
    sc.add_argument("--bundle", action="store_true", help="also save the evidence bundle (.zip)")
    sc.add_argument("--keep-data", action="store_true", help="do not wipe after saving the report")
    sc.add_argument("--list-sources", action="store_true", help="list collectors and exit")
    w = sub.add_parser("wipe", help="overwrite and delete all stored checks")
    w.add_argument("--yes", action="store_true")
    w.add_argument("--forget-settings", action="store_true")
    k = sub.add_parser("keys", help="manage API keys in the OS keyring")
    k.add_argument("action", choices=["list", "set", "delete"])
    k.add_argument("name", nargs="?")
    sub.add_parser("verify", help="re-verify every evidence hash, chain link and signature")
    sub.add_parser("settings", help="print non-secret settings")
    args = p.parse_args(argv)

    from .config import SECRET_NAMES, Settings, configured_secrets, delete_secret, ensure_dirs, set_secret
    ensure_dirs()

    if args.cmd == "keys":
        if args.action == "list":
            for name, ok in configured_secrets().items():
                print(f"{name:20} {'set' if ok else '-':5} {SECRET_NAMES[name]}")
            return 0
        if not args.name or args.name not in SECRET_NAMES:
            print("Name must be one of: " + ", ".join(SECRET_NAMES), file=sys.stderr)
            return 2
        if args.action == "set":
            value = getpass.getpass(f"{args.name} (input hidden): ").strip()
            if not value:
                print("Empty value; nothing stored.", file=sys.stderr)
                return 1
            set_secret(args.name, value)
            print(f"Stored {args.name} in the OS keyring.")
        else:
            delete_secret(args.name)
            print(f"Deleted {args.name}.")
        return 0

    if args.cmd == "settings":
        print(json.dumps(asdict(Settings.load()), indent=2))
        return 0

    if args.cmd == "verify":
        from .vault import Vault
        res = Vault().verify()
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1

    if args.cmd == "wipe":
        from .config import OUT_DIR
        from .finalize import wipe
        from .vault import Vault
        v = Vault()
        n = len(v.list_runs())
        if not args.yes:
            ans = input(f"Overwrite and delete all {n} stored check(s) in {v.path.parent}? Type 'wipe' to confirm: ")
            if ans.strip().lower() != "wipe":
                print("Nothing wiped.")
                return 1
        res = wipe(v, [OUT_DIR], forget_settings=args.forget_settings)
        print(f"Wiped {res['files_removed']} file(s), {res['bytes']:,} bytes."
              + (f" Errors: {'; '.join(res['errors'])}" if res["errors"] else ""))
        return 0 if not res["errors"] else 1

    if args.cmd == "scan":
        return asyncio.run(_scan(args))

    if args.cmd == "serve":
        import uvicorn

        from .config import verification_required
        from .web import AppState, create_app
        state = AppState(port=args.port, launch_token=os.environ.get("EXPOSURECHECK_LAUNCH_TOKEN"))
        app = create_app(state)
        config = uvicorn.Config(app, host=args.host, port=args.port, log_level="warning", access_log=False,
                                server_header=False, date_header=False, proxy_headers=False)
        server = uvicorn.Server(config)

        def stop() -> None:
            server.should_exit = True
        state.shutdown = stop
        where = "this machine only (127.0.0.1)" if args.host == "127.0.0.1" else \
            f"{args.host} inside the container; published to 127.0.0.1 on the host"
        print(f"\n  Exposure check is running on {where}.")
        if not verification_required():
            print("  TESTING MODE: ownership verification is OFF.")
        if not os.environ.get("EXPOSURECHECK_LAUNCH_TOKEN"):
            print(f"  Open this link (it contains a one-time launch token):\n\n    {state.launch_url}\n")
        print("  Press Ctrl+C to stop.\n")
        if not args.no_browser:
            webbrowser.open(state.launch_url)
        server.run()
        return 0
    return 2


async def _scan(args) -> int:
    """Headless run. Prints progress without the address, so container logs never hold it."""
    from . import finalize, runner
    from .collectors import registry
    from .config import OUT_DIR, Settings, verification_required
    from .identity import Identity, aliases, normalize
    from .verification import VerificationError, Verifier, send_mail
    from .vault import Vault

    settings = Settings.load()
    reg = registry()
    if args.list_sources:
        for n, c in reg.items():
            ok, why = c.available(settings, Identity("x@example.com", level=2))
            print(f"{n:16} {'ready' if ok else why:45} {'(default)' if c.default_enabled else ''}")
        return 0
    try:
        email = normalize(args.email or input("Address to check: "))
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2

    if verification_required():
        if not settings.smtp_host:
            print("Verification is on and no mail relay is configured (settings.json). See README.", file=sys.stderr)
            return 2
        ver = Verifier(settings)
        try:
            await asyncio.to_thread(ver.start_otp, "cli", email, "http://127.0.0.1", send_mail)
            code = input("A verification code was emailed to the address. Enter it: ")
            ver.check_code("cli", code)
        except (VerificationError, OSError) as exc:
            print(f"Verification failed: {exc}", file=sys.stderr)
            return 1
        ident, methods = Identity(email=email, aliases=aliases(email), level=1), ["A"]
    else:
        print("TESTING MODE: ownership verification is OFF; the report will say so.")
        ident, methods = Identity(email=email, aliases=aliases(email), level=2), ["testing"]

    if args.sources == "all":
        names = list(reg)
    elif args.sources == "default":
        names = [n for n, c in reg.items() if c.default_enabled]
    else:
        names = [n.strip() for n in args.sources.split(",") if n.strip() in reg]
    names = [n for n in names if reg[n].available(settings, ident)[0]]
    if not names:
        print("No usable sources (missing keys or optional packages). Try --list-sources.", file=sys.stderr)
        return 2

    vault = Vault()
    options = {"include_aliases": not args.no_aliases, "last_password_change": args.last_password_change}
    run_id = vault.create_run(email, ident.aliases, {"collectors": names, "options": options,
                                                     "verification": {"required": verification_required(),
                                                                      "methods": methods}}, ident.level)
    print(f"Checking {len(names)} source(s): {', '.join(names)}")
    status = await runner.execute_run(vault, settings, ident, run_id, names, options)
    for n, st in status["collectors"].items():
        print(f"  {n:16} {st.get('state'):8} findings={st.get('findings', 0)} {st.get('error') or ''}")
    if status.get("error"):
        print(f"  run: {status['error']}")
    saved = finalize.save_report(vault, run_id, OUT_DIR, bundle=args.bundle)
    print(f"\nReport saved: {saved['report']} in {saved['out_label']}\n  SHA-256 {saved['sha256']}")
    if saved.get("bundle"):
        print(f"Evidence bundle: {saved['bundle']}  SHA-256 {saved['bundle_sha256']}")
    if args.keep_data:
        print("Data kept (--keep-data).")
        return 0
    res = finalize.wipe(vault, [OUT_DIR])
    print(f"Wiped {res['files_removed']} file(s), {res['bytes']:,} bytes."
          + (f" Errors: {'; '.join(res['errors'])}" if res["errors"] else ""))
    return 0 if not res["errors"] else 1


if __name__ == "__main__":
    sys.exit(main())
