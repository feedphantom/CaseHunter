# Changelog

All notable changes to CaseHunter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut; no tag or GitHub Release has
been published yet.

## [Unreleased]

### Added

- STIX 2.1 and MISP import in the Import tab: third-party bundles/events
  (10 MiB / 5,000-object caps) preview and import through the deduplicating
  bundle path, always unverified with unassessed confidence; declared
  confidence/`to_ids`/distribution kept as provenance only, local paths and
  credential-looking values redacted, MISP attachment payloads never
  imported, STIX relationships not recreated as case links. Compatible
  with the MISP event shape CaseHunter exports.
- `CONTRIBUTING.md`, `SECURITY.md` (private reporting via GitHub's Security
  tab, synthetic reproducers only) and issue/PR templates.

## [1.1.0] - 2026-12-17

### Fixed

- Bundle import now accepts the entity types ReverseHunter emits
  (`hash_md5`, `hash_sha1`, `hash_sha256`, `registry_key`, `mutex`);
  previously a ReverseHunter bundle with those entities was rejected
  whole, so the suite demo case could not reach its documented
  16 findings in CaseHunter.

### Added

- STIX 2.1 export from the Export tab: identity, case grouping and report,
  observables and `unknown`-type indicators, finding notes and observed
  data, analyst links as `related-to`, and attachment hashes, with
  unverified/disputed labeling, deterministic ids, and no raw evidence,
  attachment contents, custody log or local paths. No automatic attribution
  and no TLP marking; see the README for the exact limits.

- Versioned-release groundwork: `VERSION`, this changelog and
  `RELEASING.md`, so HunterSuite can pin known-good combinations of the
  suite once tags are published.
- Shared-code divergence check: `shared_code_manifest.json` pins the
  SHA-256 of `hunter_common.py` and `hunter_bridge.py` (copied across the
  suite) and `tests/test_shared_code_manifest.py` enforces it in the
  existing CI, with any pre-existing divergence recorded explicitly.

- Evidence attachments with SHA-256 hashes and a chain-of-custody log.
- Printable case report with unverified items explicitly marked.
- Shared code unified across the suite: every repository now carries
  the same `hunter_common.py` (suite sidebar includes ReverseHunter)
  and the same `hunter_bridge.py` (including the prior-mentions
  helpers), with `shared_code_manifest.json` back to `canonical`
  for both files. No behaviour change beyond the sidebar entry and
  the newly available bridge helpers.

## [1.0.0] - baseline (not yet tagged)

- Baseline recorded for the existing local-first application, before the
  first published release. Where the package already defined
  `__version__`, `VERSION` matches it.
