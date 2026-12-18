"""STIX 2.1 export of a case snapshot.

The export is a one-way, local transformation: nothing is fetched, no
attribution is invented, and findings keep the analyst's validation state as
explicit labels. Observable entities also become STIX indicators, but with
``indicator_types: ["unknown"]`` — CaseHunter records observations, it does
not establish that an entity is malicious, so no ``malicious-activity``
claim is made. Raw finding evidence, attachment contents, custody logs and
local storage paths are never embedded; use the ``hunter.bundle/v1`` export
or the HTML report when that detail is needed.

IDs are deterministic: SCO ids follow the STIX 2.1 UUIDv5 contributing-
properties algorithm, and SDO/SRO ids are UUIDv5 values derived from the
stable local ids, so re-exporting an unchanged case yields the same object
ids. A TLP marking definition (analyst-selected, default TLP:AMBER) is
applied to every object; it is a sharing instruction, not a technical
control, so review the bundle before sharing it.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone

from hunter_common import safe_web_url, utc_now

from .tlp import normalize_tlp, stix_marking

_SPEC_VERSION = "2.1"
# STIX 2.1 deterministic SCO id namespace (spec section on SCO ids).
_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/feedphantom/CaseHunter/stix")
# The producer identity is a fixed tool identity, not a claim about a person,
# so it carries a fixed timestamp instead of changing on every export.
_IDENTITY_CREATED = "2025-01-01T00:00:00.000Z"
_CONFIDENCE = {"low": 30, "medium": 60, "high": 90}
_HASH_ALGORITHMS = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
_TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.I)
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|token|password|passwd|secret|authorization)\b"
    r"(\s*[:=]\s*)(\S+)")
_CREDENTIAL_QUERY = re.compile(
    r"(?i)([?&](?:key|api_key|apikey|token|access_token|password|secret)=)[^&\s\"']+")
_LOCAL_PATHS = (
    re.compile(r"(?i)\bfile://[^\s\"'<>]+"),
    re.compile(r"[A-Za-z]:\\[^\s\"'<>|]+"),
    re.compile(r"\\\\[^\s\"'<>]+"),
    re.compile(r"(?<![\w:/])/(?:home|Users|tmp|var|etc|opt|root|mnt|media)/[^\s\"'<>]+"),
)


def _scrub(value) -> str:
    """Remove local paths and credential-looking values from exported text.

    Case content is the analyst's to share, but a path or secret typed into a
    note should not silently leave the machine inside a STIX bundle.
    """
    text = "" if value is None else str(value)
    for pattern in _LOCAL_PATHS:
        text = pattern.sub("[local-path-redacted]", text)
    text = _CREDENTIAL_QUERY.sub(r"\1redacted", text)
    return _SENSITIVE_ASSIGNMENT.sub(r"\1\2[redacted]", text)


def _timestamp(value, fallback: str) -> str:
    """Normalize an ISO 8601 timestamp to STIX form (UTC, milliseconds, Z)."""
    for candidate in (value, fallback):
        if isinstance(candidate, str) and candidate.strip():
            try:
                parsed = datetime.fromisoformat(candidate.strip().replace("Z", "+00:00"))
            except ValueError:
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return _IDENTITY_CREATED


def _id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(_NAMESPACE, ':'.join((kind, *parts)))}"


def _sco_id(kind: str, contributing: dict) -> str:
    canonical = json.dumps(contributing, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(_SCO_NAMESPACE, canonical)}"


def _label(value) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", _scrub(value).strip().casefold()).strip("-")
    return text[:80]


def _labels(*values) -> list[str]:
    result = []
    for value in values:
        label = _label(value)
        if label and label not in result:
            result.append(label)
    return result


def _validation(row: dict) -> str:
    # Anything not explicitly corroborated/disputed stays unverified: an
    # unknown state must never look verified to a STIX consumer.
    value = row.get("validation")
    return value if value in ("unverified", "corroborated", "disputed") else "unverified"


def _external_references(source: str, url: str, external_id: str = "") -> list[dict]:
    reference = {}
    if _scrub(source).strip():
        reference["source_name"] = _scrub(source).strip()[:200]
    safe_url = safe_web_url(url) if isinstance(url, str) else ""
    if safe_url:
        reference["url"] = _CREDENTIAL_QUERY.sub(r"\1redacted", safe_url)
    if external_id:
        reference["external_id"] = _scrub(external_id).strip()[:500]
    # STIX requires description, external_id or url in an external
    # reference; a bare source name is already kept in the note text.
    return [reference] if ("url" in reference or "external_id" in reference) else []


def _pattern_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _observable(entity_type: str, value: str):
    """Map one typed entity value to (SCO, pattern) or (None, "").

    Values that do not validate for their declared type are not forced into
    an SCO; the caller represents them as a note instead.
    """
    value = value.strip()
    if entity_type == "domain" and _DOMAIN.match(value):
        sco = {"type": "domain-name", "value": value.casefold()}
        pattern = f"[domain-name:value = '{_pattern_escape(sco['value'])}']"
    elif entity_type == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None, ""
        kind = "ipv4-addr" if address.version == 4 else "ipv6-addr"
        sco = {"type": kind, "value": str(address)}
        pattern = f"[{kind}:value = '{sco['value']}']"
    elif entity_type == "url":
        safe_url = safe_web_url(value)
        if not safe_url:
            return None, ""
        sco = {"type": "url", "value": _CREDENTIAL_QUERY.sub(r"\1redacted", safe_url)}
        pattern = f"[url:value = '{_pattern_escape(sco['value'])}']"
    elif entity_type == "email" and _EMAIL.match(value):
        sco = {"type": "email-addr", "value": value}
        pattern = f"[email-addr:value = '{_pattern_escape(value)}']"
    elif entity_type == "username" and value:
        sco = {"type": "user-account", "account_login": value}
        pattern = f"[user-account:account_login = '{_pattern_escape(value)}']"
    elif entity_type == "hash":
        algorithm = _HASH_ALGORITHMS.get(len(value)) if re.fullmatch(r"[0-9a-fA-F]+", value) else None
        if not algorithm:
            return None, ""
        digest = value.casefold()
        sco = {"type": "file", "hashes": {algorithm: digest}}
        pattern = f"[file:hashes.'{algorithm}' = '{digest}']"
    else:
        return None, ""
    contributing = {key: sco[key] for key in ("value", "account_login", "hashes") if key in sco}
    sco = {"type": sco["type"], "spec_version": _SPEC_VERSION,
           "id": _sco_id(sco["type"], contributing),
           **{key: item for key, item in sco.items() if key != "type"}}
    return sco, pattern


def _infer_observable(value: str):
    """Infer an observable type for a finding's untyped entity value."""
    text = value.strip()
    if safe_web_url(text):
        return _observable("url", text)
    try:
        ipaddress.ip_address(text)
        return _observable("ip", text)
    except ValueError:
        pass
    if _EMAIL.match(text):
        return _observable("email", text)
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}", text):
        return _observable("hash", text)
    if _DOMAIN.match(text):
        return _observable("domain", text)
    return None, ""


def _sdo(kind: str, object_id: str, created: str, modified: str, identity_id: str,
         **properties) -> dict:
    result = {"type": kind, "spec_version": _SPEC_VERSION, "id": object_id,
              "created_by_ref": identity_id, "created": created,
              "modified": max(created, modified)}
    result.update({key: value for key, value in properties.items()
                   if value not in (None, "", [], {})})
    return result


def export_stix(snapshot: dict, exported_at: str | None = None,
                tlp: str | None = None) -> bytes:
    """Build a STIX 2.1 bundle (JSON bytes) from a ``Store.snapshot`` dict."""
    exported = _timestamp(exported_at or utc_now(), utc_now())
    case = snapshot.get("case") or {}
    findings = snapshot.get("findings") or []
    entities = snapshot.get("entities") or []
    links = snapshot.get("links") or []
    notes = snapshot.get("notes") or []
    attachments = snapshot.get("attachments") or []
    case_id = str(case.get("id") or "case")
    case_created = _timestamp(case.get("created_at"), exported)
    case_modified = _timestamp(case.get("updated_at"), case_created)

    identity_id = _id("identity", "casehunter")
    identity = {
        "type": "identity", "spec_version": _SPEC_VERSION, "id": identity_id,
        "created": _IDENTITY_CREATED, "modified": _IDENTITY_CREATED,
        "name": "CaseHunter", "identity_class": "system",
        "description": "Local-first case management in the Hunter suite. "
                       "Exports record analyst observations and assessments; "
                       "they do not perform automatic attribution.",
        "labels": ["hunter-suite"],
    }

    grouping_id = _id("grouping", case_id)
    report_id = _id("report", case_id)
    objects: dict[str, dict] = {identity_id: identity}

    def add(obj: dict) -> dict:
        existing = objects.get(obj["id"])
        if existing is None or len(obj) > len(existing):
            objects[obj["id"]] = obj
        return objects[obj["id"]]

    # Validation/confidence context per entity value, from mentioning findings.
    mentions: dict[str, list[dict]] = {}
    for finding in findings:
        for value in finding.get("entity_values") or []:
            mentions.setdefault(str(value).strip().casefold(), []).append(finding)

    def entity_assessment(value: str):
        rows = mentions.get(value.strip().casefold(), [])
        states = {_validation(row) for row in rows}
        if states == {"corroborated"}:
            labels = ["analyst-corroborated"]
        elif "disputed" in states:
            labels = ["disputed"]
        else:
            labels = ["unverified"]
        confidence = max((_CONFIDENCE[row["confidence"]] for row in rows
                          if row.get("confidence") in _CONFIDENCE), default=None)
        return labels, confidence

    # --- Entities ---------------------------------------------------------
    entity_objects: dict[str, str] = {}   # local entity id -> STIX id
    value_objects: dict[str, str] = {}    # casefolded value -> STIX id
    indicator_ids: list[str] = []
    for entity in entities:
        entity_type = str(entity.get("type") or "other")
        value = str(entity.get("value") or "").strip()
        if not value:
            continue
        created = _timestamp(entity.get("created_at"), case_created)
        label_text = _scrub(entity.get("label")).strip()
        labels, confidence = entity_assessment(value)
        sco, pattern = _observable(entity_type, value)
        if sco is not None:
            add(sco)
            stix_id = sco["id"]
            display = (sco.get("value") or sco.get("account_login")
                       or next(iter(sco.get("hashes", {}).values()), value))
            indicator = _sdo(
                "indicator", _id("indicator", pattern), created, created, identity_id,
                name=f"{entity_type}: {display}"[:200],
                description="Pattern derived from a case entity. Presence in this "
                            "case does not establish that the entity is malicious; "
                            "see labels for the analyst validation state."
                            + (f" Analyst label: {label_text}" if label_text else ""),
                indicator_types=["unknown"], pattern=pattern, pattern_type="stix",
                valid_from=created, labels=labels, confidence=confidence)
            add(indicator)
            indicator_ids.append(indicator["id"])
        elif entity_type in ("organization", "actor"):
            stix_id = _id("identity", case_id, entity_type, value.casefold())
            add(_sdo("identity", stix_id, created, created, identity_id,
                     name=_scrub(value)[:200],
                     identity_class="organization" if entity_type == "organization" else "unknown",
                     description=label_text or "Entity recorded in the case; "
                     "no identity or attribution claim is made.",
                     labels=labels, confidence=confidence))
        elif entity_type == "threat-actor":
            stix_id = _id("threat-actor", case_id, value.casefold())
            add(_sdo("threat-actor", stix_id, created, created, identity_id,
                     name=_scrub(value)[:200],
                     description="Source label recorded in the case, not a verified "
                                 "attribution." + (f" {label_text}" if label_text else ""),
                     labels=[*labels, "source-label"], confidence=confidence))
        elif entity_type == "malware":
            stix_id = _id("malware", case_id, value.casefold())
            add(_sdo("malware", stix_id, created, created, identity_id,
                     name=_scrub(value)[:200], is_family=False,
                     description="Source label recorded in the case; family status "
                                 "and maliciousness are not verified."
                                 + (f" {label_text}" if label_text else ""),
                     labels=[*labels, "source-label"], confidence=confidence))
        elif entity_type == "technique":
            stix_id = _id("attack-pattern", value.casefold())
            references = []
            if _TECHNIQUE_ID.match(value):
                technique = value.upper()
                references = [{"source_name": "mitre-attack", "external_id": technique,
                               "url": "https://attack.mitre.org/techniques/"
                                      + technique.replace(".", "/") + "/"}]
            add(_sdo("attack-pattern", stix_id, created, created, identity_id,
                     name=_scrub(value)[:200],
                     description=label_text or "Technique recorded in the case; "
                     "recording it does not attribute activity to any actor.",
                     external_references=references,
                     labels=labels, confidence=confidence))
        elif entity_type == "cve":
            stix_id = _id("vulnerability", value.upper())
            references = ([{"source_name": "cve", "external_id": value.upper(),
                            "url": f"https://www.cve.org/CVERecord?id={value.upper()}"}]
                          if _CVE_ID.match(value) else [])
            add(_sdo("vulnerability", stix_id, created, created, identity_id,
                     name=_scrub(value)[:200],
                     description=label_text or "Vulnerability recorded in the case.",
                     external_references=references,
                     labels=labels, confidence=confidence))
        elif entity_type == "product":
            # Software is an SCO in STIX 2.1: it carries no labels or
            # description, so the analyst context goes in a companion note.
            name = _scrub(value)[:200]
            stix_id = _sco_id("software", {"name": name})
            add({"type": "software", "spec_version": _SPEC_VERSION,
                 "id": stix_id, "name": name})
            add(_sdo("note", _id("note", case_id, "product", value.casefold()),
                     created, created, identity_id,
                     abstract=f"Product entity: {name}"[:200],
                     content=label_text or "Product recorded in the case; "
                     "recording it does not establish that it is affected or "
                     "compromised.",
                     object_refs=[stix_id], labels=labels, confidence=confidence))
        else:
            # keyword/other, or a value that does not validate for its type:
            # keep it visible as a note rather than forcing a wrong SCO type.
            stix_id = _id("note", case_id, "entity", entity_type, value.casefold())
            add(_sdo("note", stix_id, created, created, identity_id,
                     abstract=f"{entity_type} entity"[:200],
                     content=f"{entity_type}: {_scrub(value)}"
                             + (f"\n{label_text}" if label_text else ""),
                     object_refs=[grouping_id],
                     labels=[*labels, f"entity-{_label(entity_type) or 'other'}"],
                     confidence=confidence))
        if entity.get("id"):
            entity_objects[str(entity["id"])] = stix_id
        value_objects.setdefault(value.casefold(), stix_id)

    # --- Findings ---------------------------------------------------------
    finding_notes: dict[str, str] = {}
    for finding in findings:
        observed = _timestamp(finding.get("observed_at"), exported)
        created = _timestamp(finding.get("created_at"), observed)
        modified = _timestamp(finding.get("updated_at"), created)
        state = _validation(finding)
        confidence = _CONFIDENCE.get(finding.get("confidence"))
        labels = _labels(state, f"severity-{finding.get('severity') or 'info'}",
                         finding.get("kind") or "finding",
                         "confidence-unassessed" if confidence is None else "")
        references = _external_references(
            finding.get("source") or finding.get("producer") or "",
            finding.get("source_url") or "",
            str(finding.get("external_id") or ""))
        observable_ids = []
        for value in finding.get("entity_values") or []:
            text = str(value).strip()
            if not text:
                continue
            known = value_objects.get(text.casefold())
            if known and "--" in known and objects[known]["type"] in (
                    "domain-name", "ipv4-addr", "ipv6-addr", "url",
                    "email-addr", "user-account", "file"):
                observable_ids.append(known)
                continue
            sco, _pattern = _infer_observable(text)
            if sco is not None:
                add(sco)
                observable_ids.append(sco["id"])
        observable_ids = list(dict.fromkeys(observable_ids))
        related = list(observable_ids)
        if observable_ids:
            observed_data = _sdo(
                "observed-data",
                _id("observed-data", case_id, str(finding.get("id") or finding.get("title"))),
                created, modified, identity_id,
                first_observed=observed, last_observed=observed,
                number_observed=1, object_refs=observable_ids,
                labels=labels, confidence=confidence,
                external_references=references)
            add(observed_data)
            related.append(observed_data["id"])
        provenance = []
        if finding.get("producer"):
            provenance.append(f"Producer: {_scrub(finding['producer'])}")
        if finding.get("external_id"):
            provenance.append(f"External ID: {_scrub(finding['external_id'])}")
        if finding.get("source"):
            provenance.append(f"Source: {_scrub(finding['source'])}")
        if finding.get("event_at"):
            provenance.append(f"event_at: {_timestamp(finding['event_at'], observed)}")
        provenance.append(f"observed_at: {observed}")
        provenance.append(f"Validation: {state}; analyst confidence: "
                          f"{finding.get('confidence') or 'unknown'}; "
                          f"severity: {finding.get('severity') or 'info'}")
        if state != "corroborated":
            provenance.append("This finding is not corroborated and must not be "
                              "treated as a confirmed fact or an attribution.")
        content = "\n\n".join(part for part in (
            _scrub(finding.get("summary")).strip(), "\n".join(provenance)) if part)
        note = _sdo(
            "note", _id("note", case_id, "finding",
                        str(finding.get("id") or finding.get("title"))),
            created, modified, identity_id,
            abstract=_scrub(finding.get("title") or "Finding")[:200],
            content=content or _scrub(finding.get("title") or "Finding"),
            object_refs=related or [grouping_id], labels=labels, confidence=confidence,
            external_references=references)
        add(note)
        if finding.get("id"):
            finding_notes[str(finding["id"])] = note["id"]

    # --- Analyst links ------------------------------------------------------
    for link in links:
        source_id = entity_objects.get(str(link.get("source_id") or ""))
        target_id = entity_objects.get(str(link.get("target_id") or ""))
        if not source_id or not target_id or source_id == target_id:
            continue
        created = _timestamp(link.get("created_at"), case_created)
        relation = _scrub(link.get("relation")).strip()
        add(_sdo(
            "relationship",
            _id("relationship", source_id, target_id, relation.casefold()),
            created, created, identity_id,
            relationship_type="related-to", source_ref=source_id,
            target_ref=target_id,
            description=(relation + " " if relation else "")
                        + "(Analyst annotation; a link does not prove causation "
                          "or attribution.)",
            labels=["analyst-annotation", "unverified"]))

    # --- Case notes ---------------------------------------------------------
    for note_row in notes:
        created = _timestamp(note_row.get("created_at"), case_created)
        add(_sdo("note", _id("note", case_id, "case-note",
                             str(note_row.get("id") or note_row.get("body"))),
                 created, created, identity_id,
                 abstract="Case note",
                 content=_scrub(note_row.get("body")).strip() or "Case note",
                 object_refs=[grouping_id], labels=["analyst-note"]))

    # --- Evidence attachments (metadata and hash only) ----------------------
    for attachment in attachments:
        digest = str(attachment.get("sha256") or "").casefold()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            continue
        created = _timestamp(attachment.get("created_at"), case_created)
        file_sco = {"type": "file", "spec_version": _SPEC_VERSION,
                    "id": _sco_id("file", {"hashes": {"SHA-256": digest}}),
                    "hashes": {"SHA-256": digest}}
        if isinstance(attachment.get("size_bytes"), int):
            file_sco["size"] = attachment["size_bytes"]
        filename = _scrub(attachment.get("filename")).strip()
        if filename:
            file_sco["name"] = filename[:255]
        content_type = str(attachment.get("content_type") or "")
        if re.fullmatch(r"[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*", content_type):
            file_sco["mime_type"] = content_type
        add(file_sco)
        custody = attachment.get("custody_events") or []
        detail = [f"Evidence attachment: {filename or 'unnamed'}",
                  f"SHA-256: {digest}"]
        if attachment.get("description"):
            detail.append(_scrub(attachment["description"]).strip())
        if attachment.get("source"):
            detail.append(f"Declared source: {_scrub(attachment['source'])}")
        if attachment.get("collected_by"):
            detail.append(f"Collected by (analyst-declared): "
                          f"{_scrub(attachment['collected_by'])}")
        if attachment.get("collected_at"):
            detail.append(f"Collected at: {_timestamp(attachment['collected_at'], created)}")
        detail.append(f"Custody events recorded in CaseHunter: {len(custody)} "
                      "(the custody log itself is not exported to STIX; the hash "
                      "shows the file has not changed since it was added only if "
                      "the local log is unaltered).")
        related = [file_sco["id"]]
        linked = finding_notes.get(str(attachment.get("finding_id") or ""))
        if linked:
            related.append(linked)
        add(_sdo("note", _id("note", case_id, "attachment",
                             str(attachment.get("id") or digest)),
                 created, created, identity_id,
                 abstract=f"Evidence attachment: {filename or digest[:16]}"[:200],
                 content="\n".join(detail), object_refs=related,
                 labels=["evidence-attachment", "unverified"],
                 external_references=_external_references(
                     attachment.get("source") or "", "")))

    # --- Case grouping and report -------------------------------------------
    content_ids = [object_id for object_id in objects if object_id != identity_id]
    unverified = sum(1 for row in findings if _validation(row) != "corroborated")
    case_labels = _labels("casehunter-case", f"status-{case.get('status') or 'open'}",
                          f"priority-{case.get('priority') or 'medium'}",
                          *(case.get("tags") or []),
                          "contains-unverified-findings" if unverified else "")
    description = "\n\n".join(part for part in (
        _scrub(case.get("description")).strip(),
        f"{len(findings)} finding(s), {unverified} not corroborated. "
        "Unverified or disputed findings are labeled as such and must not be "
        "treated as confirmed facts. Observations and analyst links do not "
        "constitute automatic attribution. Raw finding evidence, attachment "
        "contents and custody logs are not included in this STIX export.",
    ) if part)
    title = _scrub(case.get("title") or "CaseHunter case").strip() or "CaseHunter case"
    grouping = _sdo("grouping", grouping_id, case_created,
                    case_modified, identity_id, name=title[:200],
                    description=description, context="unspecified",
                    object_refs=content_ids or [identity_id], labels=case_labels)
    # published/modified move with each export: same id, new version.
    report = _sdo("report", report_id, case_created, max(case_modified, exported),
                  identity_id, name=title[:200], description=description,
                  report_types=["threat-report"], published=exported,
                  object_refs=content_ids or [identity_id], labels=case_labels)
    add(grouping)
    add(report)

    marking = stix_marking(normalize_tlp(tlp), _NAMESPACE, exported)
    for obj in objects.values():
        obj["object_marking_refs"] = [marking["id"]]
    ordered = [marking, identity, grouping, report]
    ordered.extend(obj for object_id, obj in objects.items()
                   if object_id not in {identity_id, grouping["id"], report["id"]})
    bundle = {"type": "bundle",
              "id": _id("bundle", case_id, exported),
              "objects": ordered}
    return json.dumps(bundle, ensure_ascii=False, indent=2,
                      allow_nan=False).encode("utf-8")
