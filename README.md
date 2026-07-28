# System Plus

System Plus is a dependency-light Node.js 24 control plane for administering NewAPI channel pools. The current repository runs as a local Node process with SQLite persistence and provides an operator CLI, an HTTP API, and a browser interface.

## Current scope

The implemented runtime includes:

- local SQLite-backed users, sessions, operations, jobs, audit records, and migration history;
- role-aware, independently approved operation flows;
- durable mutation intent, one fenced NewAPI mutation attempt, read-after-write verification, and observation-based reconciliation;
- operator commands for runtime initialization, configuration checks, migrations, user administration, signed backup/restore, audit verification/export/checkpoints, and diagnostics; and
- reproducible local build and release-artifact verification.

Cloudflare Workers, D1, R2, Queues, Cron, hosted deployment, and hosted GitHub repository settings are not implemented or enabled by the files in this repository. A future platform adapter must satisfy the same safety contracts rather than treating this repository as evidence that provider controls exist.

## Requirements

- Node.js 24 (`>=24 <25`)
- npm with lockfile support

Install the locked dependency graph:

```sh
npm ci
```

Display the operator command surface:

```sh
npm run cli -- help
```

Runtime secrets are file-based operator inputs and must not be placed in command-line arguments, configuration JSON, logs, or release artifacts.

## Development and verification

Run the CLI and release focused suites, or the registered integration suite:

```sh
npm run test:cli
npm run test:release
npm test
```

Create and verify a development build:

```sh
npm run build
npm run verify-build
```

Create the deterministic archive and verify its checksum, closed file set, content, and normalized archive metadata:

```sh
npm run package-release
npm run verify-release
```

Local builds deliberately identify their source as `development`. The tag-only release workflow supplies an exact full Git commit SHA, matching `v<package-version>` tag, and `SOURCE_DATE_EPOCH`; malformed or inconsistent release metadata fails before publication.

## Project policies

- [Security policy](SECURITY.md)
- [Release and support policy](RELEASES.md)
- [Apache License 2.0](LICENSE)

The workflow, ownership, and dependency-update files are committed controls. Private vulnerability reporting, tag protection, immutable GitHub Releases, repository rulesets, environment approvals, secret scanning, and hosted attestations remain owner-configured GitHub settings and require independent verification.
