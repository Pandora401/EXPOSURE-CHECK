# Is it safe to run? What does it expose?

## Short answer

- **Nothing about your computer is sent anywhere.** That means no hostname, Windows username, file paths, OS details or files. The one thing every online service sees is your **public IP address**, as with any website you visit. Each source you tick also receives your **email address, or a hash of it**: that is the question being asked.
- **Use a VPN.** It is the only way to hide your home IP from the sources you query and from the sites you open. Details are in the next section.
- **Run it in Docker (`docker.ps1`).** On Windows, Docker Desktop runs containers inside a small virtual machine (WSL 2), so you get VM-style separation from Windows without setting up a VM yourself. The tool's working data lives in RAM only and vanishes when the container stops. A full VM (VirtualBox/VMware) adds little on top, except for the one case below: opening live leak pages in a browser.

## Should I use a VPN and/or a VM?

| Setup | Hides your home IP | Isolates your PC from hostile content | When to use |
|---|---|---|---|
| Plain (no VPN) | No | Partly (see below) | Testing with sanctions lists only (they send nothing about you) |
| **System-wide VPN** (recommended) | Yes: covers HTTP, DNS, SMTP and Google sign-in | Partly | Normal use |
| **Docker + system-wide VPN** (recommended) | Yes | Yes for everything the tool itself fetches and parses | Normal use, holehe, unknown PDFs/Office files |
| Docker + VPN container (`-Vpn`, untested) | Yes, with a kill switch that does not depend on Windows | Same as above | If your VPN client is not system-wide or leaks |
| VPN + full VM, browser inside the VM | Yes | Yes, including your browser | Opening live leak/paste pages (your browser runs outside Docker) |

**VPN tips**
- Use the VPN client's own kill switch, so traffic stops if the tunnel drops.
- Before each run, click **Show my public IP** on the New check page. It should show the VPN's IP, not yours.
- To force all of the tool's HTTP traffic through a SOCKS proxy (some VPNs offer one, as does Tor), set it on Settings and tick **Kill switch**. The tool then refuses to send any HTTP request without the proxy.
- Some services sit behind Cloudflare and may block or challenge VPN IP addresses (HIBP and Hudson Rock are examples). If a source returns HTTP 403 or 429, try another VPN server.
- Google may ask for extra confirmation when you sign in from a VPN.

**VM tips (Windows 11 Home)**
- Hyper-V and Windows Sandbox are not available on Home. Use VirtualBox or VMware Workstation Player with a Windows or Linux guest.
- Copy the repository folder into the VM, leaving out `.venv` and `data`, then run `run.ps1` (Windows) or set up a venv with `requirements.txt` (Linux).
- Run the VPN inside the VM, or on the host if it is system-wide.

## Running in Docker: what is isolated, and what is not

| Control (docker-compose.yml) | Effect |
|---|---|
| `read_only: true` | Code and system files cannot be changed by anything inside, including a malicious PDF exploiting a parser bug. |
| `tmpfs` for `/data` and `/tmp` (mode 700, `noexec`) | Evidence, raw responses, uploads and the signing key exist only in RAM. Nothing written there can be executed. |
| `cap_drop: ALL`, `no-new-privileges`, user 10001 | No root, no capabilities, no way to gain them. |
| `ports: 127.0.0.1:8765` | Reachable from this PC only. The launch token and host allow-list still apply. |
| `./reports:/out` | The only folder on your PC the container can write to. It cannot see anything else on the drive. |
| `logging: none` | Docker keeps no log file of what the tool prints. The headless scan never prints your address anyway. |
| `pids_limit`, `mem_limit` | A hostile file cannot exhaust the machine. |
| `docker.ps1` always runs `docker compose down` | The container, its settings (including the API keys and launch token passed to it) and its RAM disappear when you stop. |

Verified on this build: it runs as user 10001 with zero effective capabilities and `NoNewPrivs`; writes to `/app` and `/usr` are refused; `/data` and `/tmp` are tmpfs; `pip` is not present in the image; the image is built from prebuilt wheels only, except `dkimpy`, which is pure Python and is built in the discarded build stage.

**Not isolated by Docker:**
- **Your IP address.** The container uses your normal internet connection, so use a system-wide VPN (most cover Docker Desktop's traffic, but not all) or the VPN container. Check with **Show my public IP**.
- **Your browser.** The UI and the "open live page" links run in your normal browser, outside the container. For hostile leak or paste sites, use a VM with its own browser.
- **Container escape.** A kernel-level escape would land in Docker Desktop's WSL 2 VM, which can reach your Windows drives through Docker's file sharing. Keep Docker Desktop updated.
- **RAM can be swapped to disk.** The WSL 2 VM may write RAM pages to its swap file. For a strict "never touches disk" guarantee:
  1. Add `swap=0` under `[wsl2]` in `%UserProfile%\.wslconfig`.
  2. Run `wsl --shutdown`.
  3. Restart Docker Desktop.

## Wipe: what is removed and what remains

**Finish** (or `python -m exposurecheck wipe`, or the end of a headless scan) saves the report first, then:
- Overwrites every file the tool stored with zeros, flushes it, and deletes it: the evidence database and its journal, raw responses, uploads, snapshots and the signing key. It refuses to run on any folder that does not hold its evidence database.
- Drops sessions, run status and pending codes from memory, and by default ends the process. In Docker, the container stops and the RAM-only `/data` is discarded.

**How strong the overwrite is.** On an SSD, overwriting a file in place cannot guarantee that the old flash blocks are unreadable, because of wear levelling. In Docker the data never reached the disk, so the overwrite hardly matters there. Without Docker, the real protection is drive encryption (BitLocker / Device Encryption).

**What remains by design or outside the tool:**

| Remains | Contains | What to do |
|---|---|---|
| `reports\*.html` (and `*-evidence.zip` if ticked) | Your findings: personal data | Keep on an encrypted drive; delete when done |
| Windows Credential Manager / `secrets.env` | API keys | Intended; delete with `keys delete NAME` |
| Browser history | Page addresses: run IDs and the one-time launch link; never your email address | Optional: clear history for 127.0.0.1 |
| Browser cache | Nothing (all pages are sent with `Cache-Control: no-store`) | Nothing to do |
| Windows DNS cache | Names of the services contacted, not your address | Optional: `ipconfig /flushdns` |
| PowerShell history | Nothing (the scan asks for the address instead of taking it as an argument) | Never type the address as an argument |
| Docker image and build cache | Code and libraries only | Nothing to do |
| Without Docker: pagefile, hibernation file | Possibly fragments of process memory | Drive encryption |

## Exactly what leaves the machine

| Action | Who receives what |
|---|---|
| Verification code | Your SMTP provider sends one email to your address. The tool announces itself as `localhost` (Python normally sends your PC name) and stamps the message in UTC, so neither your PC name nor your time zone is revealed. |
| Sanctions lists | Nothing about you: the public files are downloaded and searched on this PC. |
| HIBP, Hudson Rock, Intelligence X, EmailRep, OTX, PGP keyservers, GitHub, WhoisXML, Brave | Your address, over TLS, plus your IP. |
| StopForumSpam | Only an MD5 hash of the address. |
| Gravatar | Only a SHA-256 hash of the address. |
| Spamhaus HBL | A DNS query containing a SHA-1 hash, sent through your system DNS resolver. |
| urlscan.io | Your address in plain, URL-encoded and base64 forms, as search terms. |
| Pwned Passwords | The first 5 characters of the password's SHA-1 hash, with padding requested. The password itself is hashed in the browser and never sent, even to the local server. |
| Search result pages (Brave) and "Capture snapshot" | A plain download of that page. The site sees your IP, as with any visit. No JavaScript runs. |
| "Open live page" buttons | Your normal browser visits the site. The highlight instruction (`#:~:text=`) stays in the browser, and no referrer is sent. You are asked to confirm first. |
| holehe (off by default) | About 120 websites receive your address and IP directly. Modules that would send you password-reset emails are excluded. |
| Gmail check (optional) | Google receives a read-only API request using a token that is held in memory only. |
| Trusted timestamps | Only the SHA-256 digest of the run manifest goes to freetsa.org and digicert.com. |
| JustDeleteMe lookup | A download of a public list from GitHub. Nothing about you is sent. |

Every outbound request uses the same generic User-Agent (`exposurecheck/0.1`), sends no cookies, and ignores system proxy auto-discovery.

## How the local app is protected

- **Local only, with a launch link:** it listens on `127.0.0.1`, so other devices on your network can't reach it. You open it with a one-time launch link printed in the terminal.
- **Blocks hijacking from other websites:**
  - an allow-list of host names, so other websites can't reach it through DNS tricks ("DNS rebinding");
  - an `Origin` check and a CSRF token on every form, so another site can't submit requests for you.
- **No scripts from anywhere else:** the strict Content-Security-Policy allows no inline scripts and no third-party resources.
- **Ownership gate:** the verification gate binds every run and every piece of evidence to the address you proved you own. Note that it is a policy control. It stops casual misuse, and every verification is recorded in the evidence chain, but someone who edits the code could bypass it.
  - It is **on by default**. `-Testing` on `docker.ps1` or `run.ps1` switches it off for that one run only, for development. While it is off, the tool will check any address you type. The launch token still limits use to whoever started it on this PC, a red banner is shown on every page, and every report states, in signed form, that ownership was not verified.

## Handling hostile content

Pages, pastes and leak files can be hostile. The tool:
- never executes page JavaScript; it does not use a browser engine to fetch anything;
- shows snapshots from a cleaned copy (scripts, frames, forms, links and resource URLs removed), served with a sandbox policy that blocks every external load, so viewing a snapshot never contacts the original site;
- parses XML with entity expansion and network access turned off (no XXE);
- caps download sizes, zip contents and PDF pages;
- offers raw evidence as a download only, never displayed in the browser;
- never opens phishing URLs from urlscan live; you see urlscan's screenshot instead.

**Remaining risk:** a bug in PyMuPDF or lxml when parsing a deliberately malicious PDF or HTML file. In Docker, such a bug is contained by the read-only, capability-free, RAM-only container. Rebuild regularly to pick up fixes: `docker compose build --pull --no-cache ui`.

## Data at rest

In Docker, nothing below is ever written to disk: it lives in the container's RAM. Without Docker, the `data\` folder in the repository holds what the tool finds about you until you click Finish or run `wipe`:
- breach details;
- leak excerpts containing your own lines only (other people's lines are discarded);
- snapshots;
- the evidence database;
- the Ed25519 signing key.

Store it on an encrypted drive. Windows 11 Home has Device Encryption on most hardware: Settings > Privacy & security > Device encryption. Do not sync the folder to cloud storage.

API keys and the SMTP password are kept in Windows Credential Manager (or in environment variables), never in files.
