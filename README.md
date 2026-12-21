# Exposure check

A local, owner-only tool. For an email address you prove you own, it checks:
- whether the address appears in breaches;
- whether it shows up in infostealer logs or on sanctions lists;
- whether it is flagged for spam or fraud;
- whether the account is being misused (if you upload your own records or sign in with Google);
- whether it can be traced back to you.

It ranks the top 5 identity connections with exact fix steps. For every web page or document where the address appears, it can open that page with the address highlighted.

It runs on your own computer: there is no server, account or telemetry. The design is in [docs/PLAN.md](docs/PLAN.md). Before you run it, read **[docs/SAFETY.md](docs/SAFETY.md)**: it covers exactly what leaves your machine, and when to use a VPN or VM.

> **Status: early release.** The test suite runs every source against recorded (mocked) responses. The real endpoints and response formats follow each provider's public documentation but have not all been exercised live, so check the per-source status after your first real run. Please report anything that breaks (see [Contributing](#contributing)).

## Responsible use

This tool is for checking **your own** address. By default it will not run until you prove you control the mailbox (a one-time code sent to it; optionally a DKIM-signed reply or a Google sign-in), and every check and piece of evidence is bound to that verified address.
- Do not use it, or modify it, to look up other people. Doing so is likely to break data-protection law where you live, as well as the terms of the services it queries.
- Each source has its own terms of use and rate limits. Use your own API keys and follow those terms.
- Facebook, LinkedIn, Instagram and X forbid automated lookups, so the tool guides you through checking those yourself.

## Quick start: Docker (recommended)

Needs Docker Desktop running. From PowerShell:

```powershell
.\docker.ps1
```

Run it from the repository folder. This builds the image, starts the web UI in a hardened container and opens it in your browser. When you click **Finish** in the app (or press Ctrl+C in the PowerShell window), the container is removed, and everything it held in RAM goes with it. Reports stay in the `reports` folder.

Headless, with no web UI. It asks for the address, saves the HTML report, wipes and exits:

```powershell
.\docker.ps1 scan
```

Add `-Sources all` (or `-Sources sanctions,hudsonrock,...`) and `-Bundle` (also save the evidence zip) as needed. If a session was left behind after a crash, `docker.ps1 down` removes it.

**What the container setup does**
- The app runs as an unprivileged user with no Linux capabilities, on a read-only filesystem.
- All working data (`/data`) and temp files (`/tmp`) live in RAM, so they never touch the disk.
- The only folder it can write to on your PC is `reports`.
- The app is published on `127.0.0.1` only, so nothing else on your network can reach it.
- There are no container log files.
- API keys are passed in when the container starts and are never built into the image.

[docs/SAFETY.md](docs/SAFETY.md) explains what this does and does not protect against. Docker is not required on other platforms: `docker compose run --rm scan` works anywhere Docker runs, and the `docker.ps1` wrapper only adds the Windows conveniences (key hand-over, launch token, automatic clean-up).

## Quick start: without Docker

```powershell
.\run.ps1
```

This creates `.venv` on first use, prints a launch link and opens your browser. Data is kept in `data\` until you click **Finish** or run `python -m exposurecheck wipe`.

## Verification and testing mode

Ownership verification is **on by default**. For development there is a testing mode that switches it off for a single run:

```powershell
.\docker.ps1 -Testing
```
```powershell
.\run.ps1 -Testing
```

In testing mode:
- a red banner is shown on every page;
- you can enter any address, with no code sent;
- every report says, in bold, that ownership was **not** verified. This is also recorded in the signed manifest, so it can't be edited out later.

The setting (`EXPOSURECHECK_VERIFICATION`) is read once at start-up, and nothing in the browser can change it. Only use testing mode with addresses you own.

## Finish: save the report, then wipe

At the bottom of the Findings page, **Finish** does the following:
1. **Saves one self-contained HTML file** to `reports\` (the file name never contains your address), plus a `.sha256` file holding its hash. The HTML contains:
   - every finding, the top 5 fixes, the timeline, and the signed manifest with its timestamps;
   - excerpts with your address highlighted, and PDF pages with it boxed.

   It contains no scripts and loads nothing from the internet. The only links that go online are the ones marked ↗, such as "open the live page with your address highlighted", and only when you click them.
2. **Optionally saves the evidence bundle (.zip)** if you tick that option. It contains raw responses and signatures, for independent verification later.
3. **Wipes all stored checks.** The evidence database, raw responses, uploads, snapshots and the signing key are overwritten with zeros and then deleted.
4. **Clears memory:** sessions and pending codes are dropped, and by default the tool shuts down. In Docker, that stops the container and its RAM-only storage disappears.

## One-time setup

### 1. Mail relay for the verification code (only when verification is on)

When verification is on, the tool emails a one-time code to the address before it will check anything. Any SMTP account works. With Gmail:

1. Turn on 2-Step Verification on the Google account that will **send** the codes.
2. Create an App Password (Google Account > Security > App passwords).
3. In the tool, open **Settings** and enter:
   - host `smtp.gmail.com`
   - port `587`
   - username: that Gmail address
   - From: the same address
4. Store the app password in Windows Credential Manager. Type it at the hidden prompt:
   ```powershell
   .\.venv\Scripts\python.exe -m exposurecheck keys set SMTP_PASSWORD
   ```

### 2. API keys (each one optional; sources without a key are skipped)

Store keys in Windows Credential Manager with the commands below; `docker.ps1` hands them to the container. If you use Docker only, with no local `.venv`, copy `secrets.env.example` to `secrets.env` instead. That file is plain text on disk, so Credential Manager is better.

```powershell
.\.venv\Scripts\python.exe -m exposurecheck keys list
```
```powershell
.\.venv\Scripts\python.exe -m exposurecheck keys set HIBP_API_KEY
```

| Key | Where to get it | Cost |
|---|---|---|
| `HIBP_API_KEY` | haveibeenpwned.com, API key page | paid subscription |
| `INTELX_API_KEY` | intelx.io, account > developer | free tier (`free.intelx.io`) |
| `SPAMHAUS_DQS_KEY` | Spamhaus free Data Query Service sign-up | free, non-commercial |
| `EMAILREP_API_KEY` | emailrep.io | free tier |
| `URLSCAN_API_KEY` | urlscan.io, sign up | free |
| `OTX_API_KEY` | otx.alienvault.com | free |
| `GITHUB_TOKEN` | GitHub > Settings > Developer settings > fine-grained token, **no permissions** | free (enables code search) |
| `BRAVE_API_KEY` | Brave Search API dashboard | free/paid tiers |
| `WHOISXML_API_KEY` | whoisxmlapi.com | free credits |
| `EU_FSF_TOKEN` | EU Financial Sanctions Files registration | free |

These need no key at all: the sanctions lists, Hudson Rock, StopForumSpam, Gravatar, the PGP keyservers, GitHub commit search and Pwned Passwords.

### 3. Optional add-ons

- **holehe:** finds sites where the address is registered. Install it with `.\.venv\Scripts\python.exe -m pip install holehe`. It is off by default; read docs/SAFETY.md before using it.
- **Gmail Tier 0 check and verification method C:**
  1. Install the package:
     ```powershell
     .\.venv\Scripts\python.exe -m pip install google-auth-oauthlib
     ```
  2. In Google Cloud Console:
     1. Create a project.
     2. Enable the Gmail API.
     3. Set up the OAuth consent screen as External, in Testing, with yourself added as a test user.
     4. Create an OAuth client ID of type **Desktop app**.
     5. Download its JSON.
  3. Put the JSON file's path on the Settings page.

### 4. Settings in Docker

Inside the container, settings saved on the Settings page last only until it stops. To keep them, copy `config\settings.example.json` to `config\settings.json` and edit it. The container reads it read-only at start-up.

## Using it

1. **Verify:** enter your address and type the emailed code. This gives level 1. (In testing mode you just enter the address.)
   - Optional step-up to level 2: send yourself the challenge email and upload it (a DKIM-signed `.eml`), or sign in with Google.
   - Level 2 unlocks the matching lines from original leak files (Intelligence X) and the Gmail settings check.
2. **New check:** tick the sources you want. Each row says exactly what leaves the machine. Run it.
3. **Findings:**
   - Results are sorted by severity, with confidence based on how many independent sources agree.
   - The timeline sets breach dates against your last password change.
   - **Show where** opens the location view:
     - for web pages: the live page with your address highlighted (URL text fragment), plus an offline snapshot;
     - for PDFs: the page with the address boxed;
     - for Word and Excel files: the paragraph or cell;
     - for GitHub: the exact line at a fixed commit;
     - for leak files: the exact matching line.
   - You can also test a password against Pwned Passwords; it is hashed in your browser.
   - You can upload a suspicious `.eml`, a Google Takeout access log or a DMARC report.
4. **Identity:**
   - The identity graph and top 5 connections, each scored as identifiability × accessibility × confidence.
   - Exact settings to change for each, with a button to open the setting.
   - An erasure-request letter generator and JustDeleteMe deletion links.
   - Guided manual checks for Facebook, Google, X, LinkedIn and Instagram. These platforms forbid automated lookups, so you do them yourself and record the result. Re-check after fixing; the newest result replaces the old one.
5. **Export:** a zip with the report (HTML/JSON), every raw response, a signed manifest, RFC 3161 timestamp tokens, a WARC file and VERIFY.txt, which explains how to check it all independently.
6. **Finish:** save the report, then wipe (see above).

**Verify evidence** (in the menu), or this command, re-checks every hash, chain link and signature:
```powershell
.\.venv\Scripts\python.exe -m exposurecheck verify
```

## Limits

- **A clean result** means "not found in the sources queried at that time", not "never exposed".
- **Facebook, LinkedIn, Instagram and X** are checked by hand. Automated lookups would break their terms of use and need fake accounts.
- **Remediation steps** in `exposurecheck/remediation.json` have not been checked live on each platform. Platforms move settings around; confirm each step and fill in `last_verified`.
- **Live endpoints:** the source URLs and response formats follow each provider's public API documentation. The test suite uses fake responses, and no source has yet been called live by this build, so check the first real run's per-source status.
- **Microsoft Graph** (Outlook rules) is not implemented. It needs an Azure app registration.
- **VPN container:** `docker-compose.vpn.yml` (`docker.ps1 -Vpn`) has not been tested, because it needs your VPN account details.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```
```powershell
.\.venv\Scripts\python.exe -m pytest -q tests
```

## Contributing

Issues and pull requests are welcome.
- **Never put real personal data** (addresses, breach data, screenshots of results) in issues, pull requests or test fixtures. Use `example.com` addresses, as the test suite does.
- **Security problems** go through private reporting, not public issues: see [SECURITY.md](SECURITY.md).
- New sources should follow the collector contract: `collect()` only stores raw responses, `parse()` is pure and re-runnable. Each needs a test with mocked responses and a one-line statement of exactly what it sends.

## License

[MIT](LICENSE).
