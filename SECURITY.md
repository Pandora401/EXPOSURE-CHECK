# Security policy

For what the tool sends, stores and isolates, see [docs/SAFETY.md](docs/SAFETY.md).

## Reporting a vulnerability

Please report privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability**. Do not open a public issue for a security problem.

Do not include real personal data in a report. Reproduce with `example.com` addresses and mocked responses, as the test suite does.

You can expect an acknowledgement within a week. Fixes go to the `main` branch; there are no separately maintained release branches.

## In scope

- **The verification gate.** Running a check, or reading another address's results, without completing ownership verification while verification is on.
- **The local web UI:**
  - the launch token;
  - the host allow-list (DNS rebinding);
  - the CSRF and Origin checks;
  - the Content-Security-Policy;
  - session handling.
- **Untrusted content:**
  - the snapshot sanitiser;
  - HTML, PDF, OOXML and XML parsing (including XXE);
  - size limits;
  - anything that makes a viewed snapshot or saved report contact a third party.
- **Evidence integrity:** making the vault, the signed manifest or the timestamp checks accept altered evidence.
- **Unexpected data leaving the machine:** the checked address or machine details (hostname, username, paths, time zone) reaching anyone not listed in docs/SAFETY.md.
- **Container hardening:** the Dockerfile and docker-compose.yml.
- **The wipe:** Finish, `wipe` or a headless scan leaving data behind in the data folder.

## Out of scope

- Testing mode (`-Testing`), which switches verification off on purpose.
- Bugs or data quality issues in the third-party sources themselves.
- Attacks that need an attacker who already controls your user account or your Docker daemon.
