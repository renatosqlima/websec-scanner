# Security policy

websec-scanner is a study project that sends traffic to third-party sites, so security reports are
very welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through
[GitHub private vulnerability reporting](../../security/advisories/new)
(Security tab > "Report a vulnerability").

Include the affected endpoint or module, steps to reproduce and the impact you expect. You should
get a first answer within a few days.

## Scope

Of special interest:

- SSRF: any way to make the scanner reach internal, private or cloud-metadata addresses
  (`TargetGuard`, `GuardedHttpClient`, DNS rebinding, redirects).
- Running an active scan against a domain without proving ownership.
- One user reading another user's scans, targets or findings.
- Command injection through the external tools (`ProcessRunner`).
- Leaks of the authenticated-scan credentials or session tokens.

Out of scope: findings that need a compromised server or `.env`, denial of service by volume, and
reports from automated scanners without a working proof of concept.

## Supported versions

Only the latest commit on `main` is supported.
