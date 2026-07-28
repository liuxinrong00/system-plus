# Release and Support Policy

## Versioning and support

System Plus uses Semantic Versioning. During the current `0.x` series, a minor version may contain incompatible application, API, configuration, or operational changes; patch versions contain compatible corrections for that minor line. The newest published release line is the only supported line unless release notes explicitly name an additional supported line. The project makes no fixed release-cadence or support-duration commitment.

The version in `package.json`, the immutable `release.json` contract, the archive name, and the release tag `v<version>` must match exactly. Corrections are always published under a new version and tag. A published tag, release archive, checksum, SBOM, attestation, or release record must not be moved, replaced, or deleted to revise a release.

## Release gates and evidence

The tag-only GitHub Actions workflow checks out the exact tag commit with stored credentials disabled and fails closed unless all of these values agree:

- the full Git source SHA;
- the exact `v<package-version>` tag;
- the package version and Apache-2.0 metadata;
- the release artifact format and source epoch;
- the supported and current database migration versions; and
- every path, byte count, and SHA-256 digest in the closed build manifest.

A release contains the deterministic `system-plus-<version>.tar.gz` archive, its `.sha256` file, and an SPDX 2.3 JSON dependency SBOM. In the read-only-permission build job, the repository-native generator derives the SBOM deterministically from `package-lock.json`, binds it to the exact archive SHA-256, verifies the closed build manifest, archive, checksum, and SBOM, records each transferred file digest, and uploads those exact bytes.

The privileged release job does not check out source, install tools, rebuild, or generate release content. It downloads the build artifact, verifies the recorded archive, checksum-file, and SBOM digests plus the checksum-to-archive binding, creates provenance for all three files and an SBOM attestation for the same archive bytes, verifies those attestations against the exact source SHA, and rechecks that the remote tag still resolves to that source commit immediately before release creation. It then assembles the verified assets on a draft release with an existing tag and publishes the draft. It leaves the `latest` designation to GitHub's automatic date-and-version policy, so publishing or rerunning an older tag never forcibly moves `latest` backward. There is no Cloudflare deployment job in the current repository.

Release notes must describe operator-visible changes, security relevance, configuration changes, database migration compatibility, rollback limits, and known issues. Sensitive provider identifiers, credentials, signed URLs, raw upstream responses, and personal data are prohibited from release evidence.

## Database compatibility

`release.json` declares `migrations.minimum`, `migrations.maximum`, and `migrations.current`. Runtime and release verification reject malformed metadata, writable POSIX release metadata, and incompatible package, source-SHA, or migration expectations. A production deployment must provide its expected source SHA through an independently trusted assembly capability; equality between `release.json` and another file from the same build is not provenance. Migrations are append-only and previously published migration checksums remain immutable.

Upgrade may apply only migrations owned by the target release. Application rollback is allowed only when the existing database version is within the older release's declared supported range. Rollback never replays an ambiguous external mutation or treats application rollback as database/provider rollback.

## Consumer verification

Download the project-produced archive, checksum, and SPDX JSON from the GitHub Release. Verify the checksum and hosted evidence before installation:

```sh
sha256sum --check system-plus-<version>.tar.gz.sha256
gh attestation verify system-plus-<version>.tar.gz -R liuxinrong00/system-plus
gh attestation verify system-plus-<version>.tar.gz -R liuxinrong00/system-plus --predicate-type https://spdx.dev/Document/v2.3
gh release verify v<version> -R liuxinrong00/system-plus
gh release verify-asset v<version> system-plus-<version>.tar.gz -R liuxinrong00/system-plus
```

The generated GitHub source archives are not substitutes for the project-produced deterministic archive. Local source checkouts can additionally run `npm run verify-build` and `npm run verify-release` against artifacts they build themselves.

## Repository controls versus owner settings

The pinned workflow, closed manifests, verifier, CODEOWNERS file, and Dependabot configuration are committed controls. Protected/signed tag custody, non-author approval rules, immutable Releases, private vulnerability reporting, environment approvals, Actions allowlists, secret scanning, and the availability/validity of hosted attestations are GitHub owner settings or hosted evidence. They must be independently checked and are not proven enabled by this policy.
