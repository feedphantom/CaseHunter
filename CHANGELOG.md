# Changelog

All notable changes to CaseHunter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut; tags and GitHub Releases are published on GitHub.

## [Unreleased]

### Fixed

- Changelog check: corrected the grep pattern so added `Unreleased`
  entries are detected.

### Changed

- Release automation documented: a monthly workflow prepares the
  release PR from the `Unreleased` changelog entries (merge to
  publish; nothing is auto-merged), and a changelog check requires
  every PR to add its `Unreleased` entry (`no-changelog` label for
  docs/CI-only changes). `RELEASING.md` and the PR template updated
  to match; `release.yml` already creates the tag and GitHub
  Release on merge.
- `hunter-shared` pin bumped to v0.3.0 (full commit SHA): FTS5 search
  engine in the shared index (multi-term/phrase/prefix queries, accent
  folding, BM25 ranking, snippets, severity/kind/entity-type/case/date
  filters, facets and index pruning helpers). No behaviour change in
  this tool beyond the shared search index.

## [1.2.0] - 2026-12-19

### Changed

- `ui_states.py` moved into `hunter-shared` v0.2.0
  (`hunter_shared.ui_states`, pin bumped by full commit SHA); the
  local file is now a thin compatibility shim re-exporting it,
  like `hunter_common.py` / `hunter_bridge.py`. No behaviour
  change.

- Documentation cleanup after the `hunter-shared` migration:
  `RELEASING.md`, `CONTRIBUTING.md`, `README.md`, `docs/` and the pull
  request template no longer describe the retired
  `shared_code_manifest.json` / vendored `hunter_common.py` copies;
  they now document the thin local shims and the `hunter-shared`
  v0.1.1 pin by full commit SHA. `ui_states.py` is still vendored
  locally and is documented as such.

- Migration to the shared `hunter-shared` package (v0.1.1, pinned by
  full commit SHA in `requirements.txt`, `requirements-lock.txt` and
  `pyproject.toml`), following the DetectionHunter pilot:
  `hunter_common.py` and `hunter_bridge.py` are now thin
  compatibility shims re-exporting from `hunter_shared.common` /
  `hunter_shared.bridge` / `hunter_shared.ui`, including the suite
  branding helpers (`setup_page`, brand header/footer, icon/version
  resolution via this checkout as `base_dir`), so
  `shared_code_manifest.json` is retired in favour of a pin test.
  Bundle/index contract unchanged; rollback is reverting this change.

### Added

- Per-case task checklist (**Tasks** tab, ES/EN): assignee as
  analyst-declared text (no accounts or notifications), status
  (to do/doing/blocked/done), priority and optional due date, stored in
  SQLite scoped to the case, included in the snapshot, the JSON bundle
  `tasks` extension and the HTML report. The synthetic demo case carries
  two demo tasks.
- Unified timeline: findings (`event_at`/`observed_at` still separate),
  entities, notes, evidence attachments and custody events, and task
  creation/due/completion in one searchable, type-filterable list, in the
  UI and the HTML report.
- Professional PDF case report from the Export tab (Spanish/English):
  cover, contents, executive summary, findings and entities with
  verification state, timeline, static evidence graph (capped at 60
  nodes, truncation stated), recorded ATT&CK techniques only, and an
  evidence annex with attachment SHA-256 hashes, custody log and
  per-finding provenance. Unverified/disputed items stay marked, no
  automatic attribution, attachment contents and local paths excluded.
- TLP classification (CLEAR/GREEN/AMBER/RED, default AMBER) selectable
  at export: banner/watermark and metadata in the PDF, banner/metadata
  in the HTML report, metadata in the JSON bundle, and a STIX 2.1
  marking definition on every object. Sharing instruction only; files
  are not encrypted and CSV carries no TLP mark. Adds the
  `reportlab==4.4.4` dependency (same pin as InfoHunter).
- Suite visual polish: common dark theme, header/footer with version and suite link, and a per-tool SVG icon/favicon (shared crosshair system). README corrected to seven tools with release links; `run.sh` added for macOS/Linux.
- ATT&CK Navigator layer and MISP event exports from the Export tab,
  alongside STIX 2.1. The Navigator layer (format 4.5) contains only
  technique IDs recorded as technique entities or mentioned in finding
  entity values, scored by analyst confidence with not-corroborated
  techniques marked; it assumes the `enterprise-attack` domain because
  cases record no ATT&CK domain, version or tactic. The MISP event is
  exported unpublished, distribution "your organisation only", with
  `to_ids: false` on every attribute and source labels kept out of the
  Attribution category. Neither export includes raw evidence, attachment
  contents, custody logs or local paths, and neither makes an automatic
  attribution; see the README for the exact limits.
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
