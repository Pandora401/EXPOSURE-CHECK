> **Design document.** This is the original technical plan the tool was built from. Where the implementation differs, the code and [SAFETY.md](SAFETY.md) are authoritative. For example, pages are fetched without a browser engine (no Playwright) so no page JavaScript ever runs, and PDFs are rendered with PyMuPDF rather than PDF.js.

# Email Exposure, Misuse & Identity-Linkage Check — Technical Plan

**Scope:** Owner-only self-check. You prove you control the mailbox. The tool then queries primary and near-raw sources for five things: breaches, credential theft, abuse and sanctions flags, active account misuse, and identity linkage. Every result is stored as verifiable evidence and opens at its exact location.

## 1. Principles
1. **Ownership gate:** no collector runs without a verified session. Queries are bound to the verified address and its provable aliases.
2. **Closest source wins:** first-party logs > official publisher files > raw-file indexers > curated aggregators > heuristics. Every finding is labelled with its tier.
3. **Evidence integrity:** raw response bytes are stored verbatim, hashed, chained and timestamped. Findings point to the evidence; they never replace it.
4. **No third-party data hoarding:** the tool never downloads or hosts combolists or stealer dumps, which would bring legal exposure (e.g., UK DPA 2018 s.170) and malware risk. Tier-2 indexers keep the original file and return only your rows.
5. **Local-first:** runs on your machine, keeps secrets in the OS keyring, and sends a hash instead of the address wherever a source accepts one. Social platforms forbid automated access, so those checks are ones you do yourself, guided by the tool (§5).

## 2. Architecture
```
UI ─► FastAPI core ─► Verification ─► session {email, aliases, exp}
          ▼
   Collector bus (async plugins, per-source rate limit + ToS profile)
          ▼
   Evidence vault (raw bytes / WARC, SHA-256 chain, RFC 3161; SQLite append-only)
          ▼
   Normaliser ─► Finding{source, tier, type, dates, attributes, locator, evidence_id}
          ▼
   Correlator ─► Identity graph ─► Report + Locator viewer
```
**Stack:** Python 3.12, FastAPI, httpx, lxml `iterparse`, SQLite in WAL mode (triggers block UPDATE/DELETE on evidence tables), Playwright (isolated Chromium profile), `warcio`, PyMuPDF, PDF.js, `dkimpy`, `rfc3161ng`, `keyring` and HTMX.

**Plugin contract:** `collect(identity) -> RawArtifact[]` and `parse(RawArtifact) -> Finding[]`. `parse` is pure, versioned and can be re-run on stored evidence.

## 3. Ownership Verification
| Method | Proves | Implementation |
|---|---|---|
| A. OTP / magic link (required) | You can read the mailbox | 32-byte CSPRNG token. Only its SHA-256 is stored. 10-min TTL, single use, bound to the session; 5 attempts, then lockout. Sent from your own relay with SPF, DKIM and DMARC aligned. |
| B. DKIM-signed reply (step-up) | You can send from the mailbox | You reply with a nonce. The tool checks that DKIM `d=` aligns with the address's domain and that `t=` is fresh. A forwarded copy of the code can pass A but not B. |
| C. OAuth/OIDC (step-up) | You control the account | Requires `email_verified=true`. Read-only scopes unlock Tier 0. |

Full-detail mode needs A plus either B or C. The aliases queried are: the lowercase form, the Gmail form with dots removed, its `googlemail.com` twin, the form with `+tag` removed, and any extra aliases you verify separately.

## 4. Exposure Collectors
**Tier 0: first-party records (the only authority on active misuse).**
- **APIs:** the Gmail API with `gmail.readonly` (`settings.filters.list`, `forwardingAddresses.list`, `getAutoForwarding`, `sendAs.list`) and Microsoft Graph `me/mailFolders/inbox/messageRules`.
- **Uploads:**
  - Google Takeout *Access log activity*: sign-in IPs are mapped to ASNs via Team Cymru and checked for impossible travel.
  - Connected OAuth apps and "Sign in with" grants.
  - Suspect `.eml` files: the Received chain and ARC headers are parsed and DKIM is re-verified locally.
  - DMARC `rua` reports, if you own the domain.

**Tier 1: official raw files.** These are fetched daily. Each fetch records the URL, ETag, TLS certificate hash and file SHA-256.

| Source | Artifact and match |
|---|---|
| OFAC SDN | `SDN_ADVANCED.XML`, matched on the ID type "Email Address" |
| UN Security Council | `scsanctions.un.org/resources/xml/en/consolidated.xml`, full-text match |
| EU FSF and UK Sanctions List (FCDO) | Consolidated XML/CSV, full-text match |
| OpenSanctions | The `email` property in `entities.ftm.json`. Cross-check only; findings cite the upstream list. |
| Pwned Passwords | `range/{5-hex}` with `Add-Padding: true`, or the official offline corpus. Your password is hashed in the browser (WebCrypto) and never leaves it in plain text. |

**Tier 2: raw-file indexers.**
- **Intelligence X** (`/intelligent/search` → `/result` → `/file/read?systemid=`) covers original leak files, pastes and darknet sources. The tool stores the systemid, bucket, date and byte offset of each hit.
- **Hudson Rock Cavalier** (`search-by-email`) reports infostealer infections, with date, OS and malware path. This is the highest-severity finding, because stolen session cookies bypass MFA.
- **HIBP stealer-log endpoints** (higher subscription tier) provide corroboration.

**Tier 3: curated aggregators.**
- **HIBP v3:** `breachedaccount/{email}?truncateResponse=false`, `pasteaccount/{email}` and `breach/{name}` (dates, `DataClasses`, `IsVerified`, `IsFabricated`). Included because HIBP verifies each breach against its source. Sensitive breaches only come through its verified notifications, so the address is subscribed there too.
- **LeakCheck and DeHashed** (optional): field-level rows. Results without a named source are downgraded.

**Tier 4: reputation and abuse.**

| Source | What it shows |
|---|---|
| Spamhaus HBL, queried via `base32(sha1(lc(email)))._email.<key>.hbl.dq.spamhaus.net` | Whether the address is listed for spam, fraud or malware |
| StopForumSpam, queried with `emailhash=<md5>` | Registration and forum abuse |
| EmailRep | `malicious_activity`, `credentials_leaked` and `spoofable` flags |
| OTX pulses | Whether the address appears as an indicator in threat reports |
| urlscan.io, searched for the plain, URL-encoded and base64 forms | Targeted phishing pages that embed your address |
| holehe (runs locally) | Sites where the address is registered; any you don't recognise suggest impersonation |

## 5. Identity-Linkage Module
This module answers one question: *could someone holding only this address resolve it to me, and how?*

**5.1 Resolution sources.** Every result is stored as an evidence artifact.

| Source | Method | What it exposes |
|---|---|---|
| Breach rows from Tiers 2–3 | Reused, no new query | Name, phone, DOB, address, employer. This exposure is permanent. |
| Reverse WHOIS (WhoisXML, historic records) | API, raw WHOIS text | Registrant name, postal address, phone |
| PGP keyservers: `keys.openpgp.org/vks/v1/by-email/` and `keyserver.ubuntu.com/pks/lookup?op=index&search=` | Raw HKP/VKS responses | Full name in the key's user ID, key dates |
| GitHub: `search/commits?q=author-email:` and `search/users?q=<email> in:email` | API | Username, real name, employer, location |
| Gravatar v3 `profiles/{sha256}` | API | Name, photo, linked accounts |
| GHunt (open source, using your own Google session) | Runs locally | Google name, photo, public Maps reviews and Calendar |
| Brave Search API, exact match on the address and its obfuscated forms | API, independent index | Pages that print your address next to your name |
| Facebook, LinkedIn, Instagram, X, and other sites holehe finds | **You do this step yourself:** the tool opens the platform's "find your account" page, you enter the address, you stop before any reset is sent, and the tool records a screenshot | Whether the platform shows your name, photo or a masked phone number to anyone who has the address |

**5.2 Top-5 ranking.** `Score = Identifiability × Accessibility × Confidence`.
- **Identifiability** (capped at 10): address 4, name 3, photo 3, phone 3, employer 2, DOB 2, username 1.
- **Accessibility:** public and anonymous 1.0, visible to logged-in users 0.7, breach or criminal markets 0.5.
- **Confidence:** 1.0 if 2 or more sources agree, 0.6 if only one source.

The top 5 are shown as an identity graph (email → account → attributes). Each one comes with its evidence, the reason it links to you, and a fixability rating of **yes**, **partial** or **no**.

**5.3 Remediation library.** This is a versioned JSON file. Each entry holds the platform, the exact setting path, a deep link to that setting, a `last_verified` date and a re-check step. After you change something, re-run the module to confirm the link is gone.

| Platform | What to change |
|---|---|
| Facebook | Privacy → *How people find and contact you* → "Who can look you up using the email address you provided?" → the most restrictive option. Set contact info to Only me. |
| LinkedIn | Visibility → "Who can discover your profile from your email address" → Nobody. Set "Who can see or download your email address" to Only you. |
| X | Privacy and safety → Discoverability and contacts → turn off email discovery |
| Meta Accounts Center / Instagram | Remove the email from public contact options and turn off contact syncing |
| Google | Personal info → set email visibility to private. Make Maps contributions private. Use "Results about you" to request removals. |
| GitHub | Turn on "Keep my email address private" and "Block command line pushes that expose my email". Past commits stay public. |
| Gravatar | Remove the address from your account, or hide the profile |
| PGP | On keys.openpgp.org, delete the identity through its manage link. Servers on the old SKS network can't delete keys, so revoke the user ID instead. |
| Connected logins | Google → Security → *Your connections to third-party apps*; Facebook → *Apps and websites*. Revoke anything unused. |
| Unknown registrations | Look up each site's deletion URL in the open-source JustDeleteMe dataset; otherwise send a GDPR Art. 17 erasure request |
| WHOIS, data brokers, search results | Turn on registrar privacy. Send GDPR Art. 17 or CCPA deletion letters; the tool generates templates with the evidence attached. |
| Breach data | Can't be removed. Rotate your credentials and use a masked-alias service for new sign-ups. |

## 6. Occurrence Locator (click → open → highlight)
Every web or document hit stores a **locator**, not just a URL.
- **Capture:** Playwright fetches the page in an isolated browser profile. The tool saves a WARC (ISO 28500), a full-page screenshot with the match boxed, and the DOM path.
- **Match normaliser:** catches plain addresses, `mailto:` links, HTML entities, percent-encoding, base64, and "[at]"/"[dot]" spellings. It also decodes Cloudflare-obfuscated addresses (`data-cfemail` / `email-protection#<hex>`), where the first byte XOR-decodes the rest.
- **Locator format:** W3C Web Annotation selectors (TextQuoteSelector with exact/prefix/suffix, TextPositionSelector, and a CSS/XPath).

| Hit type | What a click does |
|---|---|
| Live web page | Opens `URL#:~:text=prefix-,exact,-suffix` (URL Text Fragments, supported in Chromium, Safari and Firefox 131+) in the isolated profile. The browser scrolls to the match and highlights it, and the fragment is never sent to the server. If the text has changed, it falls back to the snapshot. |
| Snapshot (always available) | The stored WARC is rendered in a sandboxed iframe with no scripts and a strict CSP, with a `<mark>` highlight on a render copy. The stored bytes are never changed. |
| PDF | PyMuPDF `search_for()` finds the page and quads; the bundled PDF.js opens at `#page=N` with the match highlighted |
| DOCX, XLSX, PPTX | The OOXML parts are parsed and the paragraph or `Sheet!Cell` is shown highlighted |
| GitHub | Permalink `blob/<commit-sha>/<path>#L<n>`. It never changes, and GitHub highlights the line itself. |
| Paste or leak file | Opens in the built-in viewer, jumps to the byte offset and highlights the line and column |
| Phishing page (from urlscan) | **Never opened live.** The urlscan screenshot and DOM are shown with the highlight instead. |

## 7. Evidence & Integrity
- **Record:** each request becomes a `RawArtifact`: source, URL, headers (API keys redacted), response bytes or WARC, server certificate fingerprint, UTC start/end, `sha256`, chain hash, TSA token.
- **Chain:** `chain_hash = SHA-256(prev_hash ‖ sha256 ‖ utc_end)`. Each run's end is anchored with RFC 3161 timestamps from two separate authorities.
- **Manifest:** artifact hashes, DB hash, parser versions and tool commit, signed with Ed25519. `verify` recomputes everything and fails the report on any mismatch. Passwords are never stored.

## 8. Scoring & Interface

**Severity:**

| Level | Findings |
|---|---|
| **Critical** | Stealer infection; rules or forwarding you didn't create; foreign sign-ins; sanctions hit |
| **High** | Verified breach with a plaintext or weakly hashed password, added after your last password change; your current password found in Pwned Passwords; an identity score of 7 or more that is publicly accessible |
| **Medium** | PII-only breach; reputation listing |
| **Low** | Public exposure that doesn't reveal your identity |

**Confidence:** High when 2 or more independent tiers agree. Medium or Low for a single Tier 3 or 4 source. `IsFabricated` breaches are Informational. Duplicates are merged when breach/domain, date (±30 days) and data classes match.

**Timeline:** compares breach date, `AddedDate`, your password changes and sign-in anomalies.

**Screens:** verify → choose modules → live run (status and hash per collector) → findings by severity (click opens the locator) → identity graph and Top 5 with fix checklist → export (HTML/PDF, JSON, evidence bundle with signed manifest) → weekly re-run showing changes.

## 9. Build Phases
1. Core, evidence vault, verification method A, HIBP, Pwned Passwords, sanctions files.
2. IntelX, Hudson Rock, Tier 4 sources, and the locator for web pages, GitHub and pastes.
3. Tier 0, verification methods B and C, the identity-linkage module, the remediation library, and PDF/OOXML locators.
4. Correlator, identity graph, signed reports, `verify` CLI, scheduled re-runs with diffs.

## 10. Limits
- A clean result means "not found in the queried sources at time T (UTC)". Every report says this.
- API keys are needed for HIBP, IntelX, Spamhaus DQS, EmailRep, urlscan, WhoisXML, Brave and GitHub.
- Platform settings paths change. Remediation entries carry a `last_verified` date and are re-checked quarterly.
- Out of scope: acquiring dump files, stealer-log markets, sock-puppet contact-sync lookups, and any query on an unverified address.
