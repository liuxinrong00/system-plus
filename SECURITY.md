# Security Policy

## Supported versions

Only the newest published System Plus release line receives security fixes. The project is currently in the `0.x` SemVer series, so a minor release may include incompatible changes. When a corrected release supersedes an older release, the older release is unsupported unless the release notes explicitly say otherwise. No fixed support duration or response SLA is promised.

A deployment is supportable only while its database migration version is within the release's `release.json` supported range. Operators must verify that range before upgrade or rollback.

## Reporting a vulnerability

Use GitHub's **Report a vulnerability** private-reporting form in the repository Security tab. Do not put vulnerability details, credentials, tokens, private URLs, personal data, or exploit material in a public issue or discussion.

A useful report includes:

- the affected release version, full release SHA, and deployment mode;
- the affected component and security boundary;
- minimal, non-secret reproduction steps;
- observed and expected behavior;
- impact and prerequisite access;
- whether exploitation may mutate NewAPI or expose persisted data; and
- any proposed embargo or disclosure constraints.

Use synthetic identifiers and redacted evidence. Maintainers may request additional information through the private report. Reporter and maintainers should coordinate disclosure after a corrected release or documented mitigation is available; neither party should assume a fixed deadline.

## Repository controls and hosted settings

This policy and the release workflow are committed controls. The repository owner must separately enable and periodically verify GitHub private vulnerability reporting, rulesets, secret scanning and alerts, least-privilege Actions policy, protected release tags, and immutable Releases. The presence of this file does not prove those hosted settings are enabled.

If the private-reporting form is absent, the hosted reporting control is unavailable. Do not disclose sensitive details publicly; repository owners must enable the form before this policy can provide a private intake channel. This project does not publish an email address, encryption key, bug bounty, or guaranteed response time.

## Handling principles

Security corrections preserve credential zero-persistence, durable intent before external mutation, one fenced mutation attempt, read-after-write verification, and reconciliation after ambiguous outcomes. A correction is released as a new immutable version; published tags, archives, checksums, SBOMs, or attestations are never replaced in place.
