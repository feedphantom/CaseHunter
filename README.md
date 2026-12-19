# CaseHunter

<img src="assets/casehunter-icon.svg" width="72" alt="CaseHunter icon">

[![Tests](https://github.com/feedphantom/CaseHunter/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/CaseHunter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Local management of investigation cases for the Hunter suite. Stores evidence, entities, links, and notes in SQLite, plus evidence file attachments with SHA-256 hashes and a chain-of-custody log; distinguishes observations from conclusions and makes no automatic attributions. Interface available in Spanish and English.

![CaseHunter with the synthetic demo case](assets/casehunter-overview.png)![CaseHunter second view](assets/casehunter-second-view.png)

## Part of the Hunter suite

CaseHunter is one of seven local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite
- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [DetectionHunter](https://github.com/feedphantom/DetectionHunter) — Windows/Sysmon log review and indicator matching
- [ReverseHunter](https://github.com/feedphantom/ReverseHunter) — static triage of PE/ELF/Mach-O files and sandbox-report ingest; samples are never executed

See the [end-to-end demo](https://github.com/feedphantom/HunterSuite/tree/main/examples/demo) for a synthetic case that walks through all seven tools. Releases: [CaseHunter releases](https://github.com/feedphantom/CaseHunter/releases) · [HunterSuite releases](https://github.com/feedphantom/HunterSuite/releases).

On macOS/Linux, start it with `bash run.sh` (equivalent of `run.ps1` on Windows; `bash run.sh --install-only` only prepares `.venv`). It serves on `http://127.0.0.1:8512`. For a reproducible install of the pinned stack, `requirements-lock.txt` freezes the full dependency set (see the header of that file for the Python versions it covers); `requirements.txt` remains the direct-dependency list.

## Quick start on Windows

Requires Python 3.11 or later. From PowerShell, in this folder:

```powershell
.\run.ps1
```

The launcher creates `.venv`, installs the versions specified in `requirements.txt` if they have changed, and runs Streamlit with the configuration in `.streamlit/config.toml`. The initial installation requires access to the Python packages. After that, the application and demo work offline. Open `http://127.0.0.1:8512` when the server is ready. To stop it, press `Ctrl+C` in its terminal.

Prepare without starting the server:

```powershell
.\run.ps1 -InstallOnly
```

Manual startup if you have already installed the dependencies:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8512
```

You can also open this folder in VS Code and use the `.venv\Scripts\python.exe` interpreter.

## Walkthrough

1. Create a case in the sidebar, or click **Create synthetic demo**. The demo creates a case, two entities, a link, a finding, a synthetic evidence attachment, and a note, all clearly labeled as fictional. Each click creates a new demo.
2. Select the active case. In **Case**, update its title, description, priority, and tags, or change its status between open, in progress, and closed. A case can be reopened; closing it records the closure date.
3. In **Findings**, add manual observations with a source, optional URL, JSON evidence, severity, confidence, and verification status. Only HTTP(S) links without credentials are accepted. The analyst determines confidence and corroboration. You can revise that assessment later.
4. In **Evidence**, attach evidence files (up to 25 MiB each) with a description, declared source, who collected the file and when, and an optional link to a finding. Adding a file records its SHA-256 and opens its chain-of-custody log; see [Evidence attachments and chain of custody](#evidence-attachments-and-chain-of-custody) for exactly what that does and does not prove. **Verify SHA-256 and custody chain** re-hashes the stored file and logs the result; downloading a file logs an export event; you can also record access, transfer (recipient and reason required), and note events. Files are never executed or previewed.
5. In **Entities**, record domains, IP addresses, organizations, actors, URLs, hashes, keywords, CVEs, products, techniques, and other items. The **interactive graph** lets you select nodes and links; view their source, confidence, and evidence; drag, zoom, and filter. Blue represents unclassified entities or values mentioned in the data; orange represents findings. Dashed lines indicate an exact mention, while solid lines indicate an analyst annotation. Up to 240 nodes are displayed; if that limit is exceeded, the total is shown. **Search entire graph** also searches omitted nodes and includes their direct neighbors; the filter inside the graph only dims visible nodes. All data stays local; the graph does not load remote libraries. Add a rationale for each link. A link does not automatically imply attribution or causality.
6. Add persistent **Notes** with UTC timestamps. **Timeline** is unified: findings, entities, notes, evidence attachments with their custody events, and tasks in one searchable, type-filterable list. It still distinguishes `event_at` (when something happened) from `observed_at` (when it was observed); everything else uses its local creation time, and a task due date is a calendar date. Both finding dates may be shown, even if they are the same. Entered dates must use ISO 8601 with a time zone, for example `2026-01-15T10:00:00+00:00`. **Tasks** is a per-case checklist with assignee (analyst-declared text — no accounts or notifications), status (to do / doing / blocked / done), priority and optional due date; open tasks sort before completed ones, earliest due first, and creation/due/completion appear on the timeline. Tasks travel in the JSON bundle (`tasks` extension) and the HTML report; importing a bundle does not recreate them, like notes and attachments.
7. Filter findings by text, severity, and verification status. You can also search the timeline and choose its entry types.
8. **Export** lets you pick a TLP classification (TLP:CLEAR/GREEN/AMBER/RED, default TLP:AMBER) and download a professional PDF case report (cover, contents, executive summary, findings/entities with verification state, timeline, a static evidence-graph image capped at 60 nodes, recorded ATT&CK techniques, and an evidence annex with attachment SHA-256 hashes, custody log and per-finding provenance; evidence JSON is bounded per finding and attachment contents/local paths are never embedded), a standalone HTML case report (in Spanish or English), a JSON bundle, a findings CSV, and CTI exports for other tools: a STIX 2.1 bundle (see [STIX 2.1 export](#stix-21-export)), an ATT&CK Navigator layer and a MISP event (see [ATT&CK Navigator and MISP export](#attck-navigator-and-misp-export)). The TLP label is printed as a banner and watermark in the PDF, in the HTML banner/metadata, in PDF and bundle metadata, and as a STIX marking definition on every object (TLP:CLEAR maps to the STIX 2.1 `white` value). It is a sharing instruction, not a technical control: exports are not encrypted, and the CSV carries no TLP mark. The report opens with a summary — case metadata plus finding, entity, link, and note counts broken down by validation status — followed by findings with their evidence, entities and links, a chronological timeline, a deduplicated sources and provenance section, and notes. Unverified or disputed findings are flagged with a ⚠ banner in the summary, a badge on the finding, and a marker in the timeline, so they are not mistaken for confirmed facts; corroborated findings carry a distinct badge, and validation remains an analyst assessment, never an automatic attribution. The report and the JSON bundle also include each evidence attachment's metadata, SHA-256, and custody log — never the file contents. The HTML is printable (print CSS with page margins, page-break rules, and link URLs shown on paper); the PDF is generated locally with ReportLab (the one added dependency, `reportlab==4.4.4`, shared with InfoHunter). Empty cases still produce a complete report with explicit empty sections. The CSV prefixes possible formulas with an apostrophe, even when they have leading spaces.

To delete a case, expand the deletion section and enter its exact title. Its findings, evidence attachments (files and custody log), entities, links, notes, and tasks are also deleted. Individual attachments cannot be deleted from the interface, so the custody log cannot be quietly shortened; deleting the whole case is the only removal path. This deletion cannot be undone through the interface; export or back up the database first if needed.

## STIX 2.1 export

**Export → Download STIX 2.1** builds a STIX 2.1 bundle locally, with no new
dependency and no network access. The case becomes a `grouping` and a
`report` (published at export time) created by a `CaseHunter` system
`identity`. Entities map to observables (`domain-name`, `ipv4-addr`,
`ipv6-addr`, `url`, `email-addr`, `user-account`, `file` by hash, and
`software` for products), `identity` (organizations and generic actors),
`threat-actor`, `malware`, `attack-pattern` (with a MITRE ATT&CK external
reference when the value is a technique ID), and `vulnerability` (with a CVE
external reference when the value is a CVE ID). Keywords and values that do
not validate for their declared type are kept as `note` objects instead of
being forced into a wrong type. Each observable entity also gets an
`indicator` with a STIX pattern, and each finding becomes a `note` (title,
summary, source, provenance, dates) plus an `observed-data` object when it
mentions mappable observables. Analyst links become `related-to`
relationships whose description keeps the analyst's rationale. Evidence
attachments contribute a `file` observable with their SHA-256, size, declared
type and filename, plus a metadata note.

Limits, deliberately:

- **No invented attribution or maliciousness.** Indicators use
  `indicator_types: ["unknown"]`: presence in a case does not establish that
  an entity is malicious. `threat-actor` and `malware` objects are source
  labels, marked `source-label`; no `attributed-to` or `indicates`
  relationship is generated, and links never become causality claims.
- **Validation state travels with the data.** Findings that are not
  corroborated are labeled `unverified` or `disputed` on their note,
  observed-data and the case grouping/report (`contains-unverified-findings`);
  corroborated findings are labeled `corroborated`. Analyst confidence maps
  to STIX `confidence` as low 30, medium 60, high 90, and is omitted when
  unassessed. Severity and finding kind travel as labels. An entity's labels
  reflect the findings that mention it; an entity mentioned by no finding is
  `unverified`.
- **Deterministic IDs.** SCO ids follow the STIX 2.1 UUIDv5
  contributing-properties algorithm; other ids are UUIDv5 values derived from
  the stable local ids, so re-exporting an unchanged case yields the same
  object ids (some validators warn that SDO ids are not UUIDv4 — that is the
  trade-off for stable ids). External references carry no `hashes`, because
  CaseHunter does not fetch the referenced content.
- **What is left out.** Raw finding `evidence` JSON, attachment file
  contents, the chain-of-custody log (only its event count), local storage
  paths and internal database ids are not embedded. Local-path-looking text
  and credential-looking values (`token=...`, credential URL parameters) in
  exported text are redacted. Use the `hunter.bundle/v1` export or the HTML
  report when the full evidence or custody detail is needed.
- **TLP marking.** The analyst-selected TLP level (default TLP:AMBER)
  is applied as a marking definition to every object; TLP:CLEAR uses
  the STIX 2.1 `white` value. It is a sharing instruction, not access
  control.

## ATT&CK Navigator and MISP export

**Export → Download ATT&CK Navigator layer** builds a Navigator layer file
(layer format 4.5) locally, with no new dependency and no network access.
Only technique IDs (`T####` / `T####.###`) recorded as `technique` entities
or mentioned in a finding's entity values become layer techniques; free
text, summaries and raw evidence are never scanned for technique IDs, and a
technique entity without an ID cannot be placed on the matrix, so it is
counted in the layer description instead of being guessed at. Each
technique carries a comment with its origin in the case (entity label,
mentioning findings with their validation and confidence, finding
sources), metadata (validation, analyst confidence, finding count) and a
link to the technique on attack.mitre.org. The score is the highest
analyst confidence among mentioning findings (low 30, medium 60, high 90,
disputed findings excluded); a technique whose confidence was not assessed
is left unscored rather than given an invented score. Techniques that are
not corroborated are marked ⚠ in their comment. Recording a technique in
a case does not attribute activity to any actor, and the layer names no
actor. Limits: CaseHunter records no ATT&CK domain, version or tactic, so
the layer assumes `enterprise-attack`, omits `versions.attack` (Navigator
then assumes its current ATT&CK version — check revoked or renamed
techniques when you open it) and omits `tactic`, so each annotation shows
under every tactic the technique belongs to. An empty case still exports
a valid layer with no techniques.

**Export → Download MISP event** builds a MISP event JSON locally.
Entities become attributes (domain, IP, URL, email, hashes including the
ReverseHunter `hash_md5`/`hash_sha1`/`hash_sha256` types, registry key,
mutex, CVE), untyped finding entity values that validate as indicators
are included too, findings travel as context comment attributes with
their validation, confidence, severity and provenance, source URLs as
`Internal reference` links, analyst links as marked comment attributes,
and evidence attachments as their SHA-256. Deterministic UUIDs make
re-exporting an unchanged case stable. Limits, deliberately:

- **Unpublished and not actionable.** The event is exported with
  `published: false`, distribution `0` (your organisation only) and
  `to_ids: false` on every attribute: presence in a case does not
  establish that an entity is malicious or safe to detect on. Review the
  organisation, distribution and tags in MISP, and enable IDS use or
  publish only after that review. `threat_level_id` is left undefined
  (case priority is not a threat level); `analysis` follows the case
  status. No TLP tag is applied to the MISP event.
- **No invented attribution or direction.** Threat-actor and malware
  source labels, organizations, actors, usernames and products are plain
  text attributes, never MISP's `Attribution` category, and ATT&CK
  techniques are text attributes rather than galaxy clusters, because
  CaseHunter does not carry MISP galaxy cluster identity. CaseHunter
  does not record IP or email direction, so `ip-dst`/`email-dst` are
  used as the generic attribute and the comment says so.
- **Validation and confidence travel with the data.** Attribute comments
  and `casehunter:validation` / `casehunter:confidence` tags carry the
  analyst assessment from mentioning findings (disputed findings never
  raise confidence); an entity mentioned by no finding is `unverified`
  with unassessed confidence.
- **What is left out.** Raw finding `evidence` JSON, attachment file
  contents, the chain-of-custody log (only its event count), case notes,
  local storage paths and internal database ids are not embedded, and
  local-path-looking text and credential-looking values are redacted
  exactly as in the STIX export. Navigator layers are export-only: CaseHunter does
  not import them. STIX 2.1 and MISP import is separate (next section).

## STIX 2.1 and MISP import

**Import → STIX 2.1 / MISP** reads a third-party STIX 2.1 bundle or MISP
event export (standard `{"Event": {...}}` shape, including MISP objects and
galaxy clusters) locally — maximum 10 MiB and 5,000 objects/attributes —
previews the normalised findings/entities, and imports them into the active
case only after confirmation, through the same transactional,
deduplicating bundle path as suite imports (producer `stix-2.1-import` /
`misp-import` + original object id, so re-importing a file adds nothing).

Trust is not imported: **everything enters unverified with unassessed
confidence**, whatever the file claims. STIX `confidence`/labels and MISP
`to_ids`, distribution, published state and threat level are recorded as
source-declared provenance in each finding's evidence and never adopted;
severity starts at `info`. Threat-actor/malware names stay source labels,
and STIX relationships become unverified findings — they are not recreated
as analyst links and prove neither causation nor attribution.

Defensive limits: local filesystem paths, credential-looking values,
bearer tokens and private-key blocks are redacted from imported text; URLs
with embedded credentials are dropped and no URL is ever downloaded;
unknown/custom properties are not copied (only their names are listed);
revoked STIX objects and deleted MISP attributes are skipped; MISP
attachment payloads (`data`) are never imported or decoded — only a
declared hash is kept. The preview reports redactions and skipped items.
The importer also recognises the `Other`/`text` attribute shapes a
CaseHunter MISP export produces (for example
`MITRE ATT&CK technique T1059.001`), so an exported event can round-trip
back into a case — as unverified data, like everything else.

## Inter-app exchange

The integration uses **`hunter.bundle/v1`**. The **Add to case** button in the suite’s apps lets you choose an open case and creates a durable delivery in the shared store. CaseHunter consumes the inbox when it starts and checks for new deliveries every five seconds while its session is open. On import, it applies the transactional validation and deduplication described below; retrying a delivery does not duplicate its findings. If a case has been deleted or closed, the queue reports a readable error and retains the delivery. The Hub shows the status and lets you review errors. CaseHunter does not need to be open when a delivery is sent.

CaseHunter publishes the full list of cases and a local index of their metadata, notes, and findings for global Hub search. Evidence attachments and their custody logs are not published to that index. Results include the case ID; `?case_id=...` links select that case. Deleted cases are removed from the directory and index. By default, the shared store is `HunterSuite/data/exchange.sqlite3` in the sibling folder; `HUNTER_SUITE_DIR` changes its location. This index is not sent to external services.

Indexing uses bounded batches to support cases larger than a bundle. If a finding has more than 256 KiB of evidence, the index stores a notice and the case ID; the complete evidence remains available in CaseHunter and in exports that comply with the contract’s size limit.

A mode with explicit mapping and preview is available for older JSON/CSV exports and other sources. InfoHunter PDFs are not a supported import format.

Bundle format:

```json
{
  "schema": "hunter.bundle/v1",
  "producer": "WatchHunter",
  "exported_at": "2026-01-20T12:00:00+00:00",
  "findings": [{
    "id": "stable-source-id",
    "title": "Observation title",
    "summary": "Source observation, not an attribution claim",
    "source": "Source name",
    "source_url": "https://example.com",
    "observed_at": "2026-01-20T12:00:00+00:00",
    "event_at": "2026-01-19T10:00:00+00:00",
    "entity_values": ["example.test"],
    "severity": "info",
    "kind": "observation",
    "evidence": {"synthetic": true}
  }],
  "entities": [{"type": "domain", "value": "example.test", "label": "Synthetic"}]
}
```

`producer`, `findings`, IDs, and titles are required; the shared contract provides default values for the other finding fields. CaseHunter additionally validates dates with time zones and requires the listed entity types. If `observed_at` is missing, the import time is recorded; `event_at` may be left blank. Severity can be `info`, `low`, `medium`, `high`, or `critical`. `entities` is optional. UTF-8 files up to 10 MB and bundles with up to 10,000 findings are supported.

Manual import only writes data after you click **Confirm and import into this case**; explicit deliveries from another app are added automatically through the inbox. The full set is validated and imported in a single transaction; if an error occurs, everything is rolled back. The deduplication key is **case + producer + id**. A duplicate finding is skipped without replacing its evidence or assessments. The same ID from another source or in another case is treated as separate. Entities are deduplicated by case, type, and value.

Imported findings start with **unrated** confidence and **unverified** status, even if the source provides another assessment. The original record and its metadata are preserved in `evidence._casehunter_import`. The original `source`, `source_url`, `event_at`, `observed_at`, severity, and evidence fields are retained. URLs are not queried or downloaded.

A bundle exported by CaseHunter uses `producer: "CaseHunter"` and stable local IDs. It preserves prior provenance in additional fields and in the evidence. It includes `case`, `notes`, `entity_links`, and `attachments` extensions for document portability. The `attachments` extension carries metadata, SHA-256 hashes, and custody logs only — never file contents or local storage paths. Import adds **findings and entities** to the selected case; it does not automatically create or merge cases, notes, links, or attachments from those extensions. The HTML report is the complete, human-readable export.

### Legacy JSON/CSV and mapping

In **Import**, choose JSON/CSV mode. CSV files with a single header row are supported, as is JSON in the form of a list of objects or an object containing a list whose key you select. Rows with a different number of values than the header are not accepted. The first ten records are shown before mapping. Choose the source and map the columns for title, description, source, URL, ID, dates, severity, entities, and type. Entity values are separated by semicolons. Review the normalized result and confirm.

The **APTHunter** template suggests `Name` → title, `ATT&CK ID` → ID, `Description` → description, and `MITRE` → URL. The other original columns, including aliases, countries, sectors, tactics, and techniques, are preserved in full inside the `legacy_record` evidence; they are not turned into conclusions. You can change all mappings before importing. The **InfoHunter** template only suggests exact contract field names when they are present; adapt the mapping to the actual exported JSON.

If there is no ID, a deterministic SHA-256 hash of the original record is calculated. If there is no observation date, the import time is used; if there is no severity, `info` is used. The original data and mapping are stored as evidence. Changing the source or the content of a record without an ID changes its deduplication key. Apostrophes may be retained when importing CSVs that were neutralized for spreadsheets; use the bundle for exchanges without that alteration.

Try the synthetic files in `examples/`:

- `synthetic.bundle.json`: import directly in bundle mode.
- `apthunter-synthetic.csv`: map using the APTHunter template; its ID is deliberately fictional.
- `infohunter-synthetic.json`: select the `results` key and review the mapping. This is an instructional sample, not a claim about InfoHunter’s actual export format.

## Data, local security, and backups

### Evidence attachments and chain of custody

In **Evidence** you can attach a file to a case (optionally linked to one of its findings), with a description, a declared source, who collected it, and when. CaseHunter stores the exact bytes in an `attachments/<case-id>/` folder next to the database under a generated name — the original filename is kept only as a display label, so a path-like name cannot escape that folder — and records the file's size, declared content type, and **SHA-256**. Files up to 25 MiB are accepted, including empty files. The same content can be attached more than once; each attachment is a separate acquisition with its own log. Attachments are never executed, previewed, or sent anywhere, and downloads are always served as `application/octet-stream` so a browser does not render the evidence as a page. Reading a file back refuses to return bytes that no longer match the recorded SHA-256.

Every attachment has a **chain-of-custody log**: an opening `added` event, `verified` / `verification_failed` events written by the application when you run verification, an `exported` event when you download the file, and analyst-recorded `accessed`, `transferred`, and `note` events. Each event stores the attachment's SHA-256 and the hash of the previous event, and its own hash covers all of its fields, so editing, reordering, or deleting a recorded event breaks verification of the chain.

What this proves, and what it does not:

- A matching SHA-256 shows the stored file is byte-for-byte the file that was added, **provided the database and log have not also been altered**. The hash chain is tamper-evident, not tamper-proof: someone who can rewrite the whole database could rebuild a consistent chain, and there are no digital signatures, trusted timestamps, or external anchors. Event times come from the local clock.
- The hash says nothing about where the file came from or whether its contents are authentic, true, or safe. Source, collector, and collection time are analyst-declared text, and each custody event's actor is a name you type — CaseHunter has no accounts, so nothing here authenticates who acted. Treat the log as a disciplined record, not as proof of identity or origin, and not as a substitute for a forensic acquisition process where one is required.
- Attachment files are stored **unencrypted** next to the database, with the same access caveats as the database itself (below). Exports (HTML report, JSON bundle, CSV) include attachment metadata, hashes, and custody logs, but never file contents; to hand over the evidence itself, copy the files and record a `transferred` event.

### On-demand OSINT enrichment

In **Entities → Explicit OSINT enrichment**, select an indicator and click **Query selected indicator**. Only that value is sent to the specified public source; all entities are not queried automatically. CIRCL and RIPEstat work without an API key; AbuseIPDB requires one. No additional dependencies are needed.

- [CIRCL Hashlookup](https://www.circl.lu/services/hashlookup/) accepts MD5, SHA-1, or SHA-256 hashes and returns metadata about known files. A match, or the absence of one, does not establish whether a file is malicious or safe. Attribution to CIRCL and the source of its metadata are preserved.
- [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info) returns the announced prefix and ASNs associated with a public IP address. This is routing context; it does not establish host ownership, reputation, or attribution.
- [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint) can query the community reputation of a public IPv4/IPv6 address: available abuse score (0–100), reports, reporters, most recent report, country, and network context. Select a window from 1 to 365 days (30 by default). Zero reports do not establish that an IP is safe; an IP’s country does not attribute it to an attacker.

Enter the AbuseIPDB key in the hidden query field (for the current session only), or set `ABUSEIPDB_API_KEY` before starting the app. The key comes from your [AbuseIPDB account](https://www.abuseipdb.com/account/api) and is sent in the `Key` header; it is not stored in the case, index, or exports. Only the CHECK endpoint is used; no reports are submitted. Quotas depend on your account; HTTP 429 means the limit has been reached. Saved queries are reused by IP and time window.

Private, reserved, local, or multicast IPs are rejected before any request. These sources do not query domains; indicator URLs and `.onion` addresses are never visited. Each query is a single GET to a fixed HTTPS endpoint, verifies TLS, rejects redirects, uses an eight-second timeout, and limits the response to 256 KiB. There are no automatic retries. A CIRCL or RIPEstat 404 is saved as “no match”; AbuseIPDB errors are not turned into fabricated reputation data. Network, TLS, rate-limit, or format errors are shown without inventing evidence.

The response is saved as an unverified informational finding, including the indicator, endpoint, documentation, query time, and context. The same query is reused within the case; to contact the provider again, enable **Query this source again**. A content-based ID prevents duplicate identical responses and preserves changes in context as separate evidence. OSINT results are included in the case bundle, report, and CSV. Tests use simulated responses identified as fixtures; the demo does not query these sources.

By default, the database is stored in **`data/casehunter.db` alongside `app.py`**, with evidence attachments in **`data/attachments/`** next to it, resolved relative to the code location regardless of the working directory from which it is launched. To use another location:

```powershell
$env:CASEHUNTER_DATA_DIR = 'D:\HunterData\CaseHunter'
.\run.ps1
```

That folder is created if it does not exist. There are no accounts, authentication, per-user permissions, or built-in encryption: everyone who can access the file or server has the same access. The tested isolation is between cases within the application, not between identities or tenants. Keep the server bound to `127.0.0.1`; exposing the port requires designing authentication and external controls. The suite’s navigation URLs can be configured with `APTHUNTER_URL`, `INFOHUNTER_URL`, `WATCHHUNTER_URL`, and `DETECTIONHUNTER_URL`.

Depending on your computer’s settings, the Desktop folder may be synced with OneDrive. If you need to keep evidence outside that sync, set `CASEHUNTER_DATA_DIR` to a suitable local folder. Do not use the SQLite database as a shared file edited simultaneously by multiple computers.

No network queries run when the application starts, the demo loads, or data is imported or exported. External links only open when clicked. Reports escape all case-provided text (titles, summaries, evidence, entity labels, link relations, notes, and sources) and only generate validated HTTP(S) links; they include no JavaScript or remote resources. The HTML includes a restrictive content security policy.

For a complete backup, stop CaseHunter and copy `data/casehunter.db` (or the configured path) **together with the `attachments/` folder next to it**; copying only the database loses the evidence files while keeping their hashes and custody logs. To restore, stop the server and place both back at that location. Reports and bundles are useful for sharing, but the database plus attachments folder is the backup that preserves the exact state and local IDs.

## Checks

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests use temporary directories and synthetic files, and cover: evidence attachments (SHA-256 recording, filename and content-type sanitization, case scoping, size limit, custody hash chain, tampered/missing file and rewritten-log detection, migration of databases created before attachments existed, export metadata without contents, and file removal on case deletion); creating, editing, closing, and reopening cases; persistent notes; case separation; rejected cross-case links; foreign keys and cascading deletion; deduplication; invalid imports without writes; rollback after an SQLite failure during a transaction; provenance preservation; HTML report sections, unverified/disputed marking, empty-case reports, and exports against XSS and dangerous links; CSV formula neutralization; explicit mapping; STIX 2.1, ATT&CK Navigator layer and MISP event exports (structure, deterministic ids, confidence scoring, unverified/disputed labeling, no local paths/secrets/raw evidence, empty cases); and basic Streamlit navigation in Spanish and English with synthetic data.

## Structure

`app.py` contains the interface. `casehunter/storage.py` handles SQLite, validation, evidence attachments, and the custody log. `casehunter/interchange.py` implements mapping, timelines, and exports; `casehunter/stix_export.py` builds the STIX 2.1 bundle and `casehunter/navigator_misp_export.py` builds the ATT&CK Navigator layer and MISP event, and `casehunter/cti_import.py` parses STIX 2.1/MISP imports into unverified bundles. `hunter_common.py` and `hunter_bridge.py` are thin local compatibility shims re-exporting from the shared `hunter-shared` package (v0.1.1, pinned by full commit SHA `62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8` in `requirements.txt`, `requirements-lock.txt` and `pyproject.toml`); new code imports `hunter_shared` directly. `ui_states.py` is still vendored locally. No sibling repositories are modified.

## Quality checks / Comprobaciones de calidad

Lint (ruff) and a coverage threshold (79%, a ratchet set
below the measured baseline) are configured in `pyproject.toml`; the
bundle contract tests (`tests/test_bundle_contract.py`, synthetic and
offline) check that this tool's `hunter.bundle/v1` output is accepted by
CaseHunter/HunterSuite. Dev tools: `python -m pip install -r
requirements-dev.txt`, then `python -m ruff check .` and
`python -m coverage run -m unittest discover -s tests &&
python -m coverage report`. Details, limits (E501/`ruff format` not yet
enforced) and the exact CI workflow still to apply through the GitHub
web UI: [docs/quality.md](docs/quality.md).

Lint (ruff) y umbral de cobertura (79%, trinquete por
debajo de la línea base medida) están en `pyproject.toml`; los tests de
contrato del bundle (`tests/test_bundle_contract.py`, sintéticos y sin
red) comprueban que la salida `hunter.bundle/v1` de esta herramienta la
aceptan CaseHunter/HunterSuite. Detalle y workflow exacto pendiente de
aplicar por la web de GitHub: [docs/quality.md](docs/quality.md).


## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, ground rules (local-first,
no automatic attribution, synthetic data only, ES/EN strings) and the PR
checklist. Security reports follow [SECURITY.md](SECURITY.md): private
first, synthetic reproducers only.

## License

MIT License. See [LICENSE](LICENSE).
