"""ATT&CK Navigator layer and MISP event exports of a case snapshot.

Both exports are one-way, local transformations in the same spirit as the
STIX 2.1 export (``casehunter.stix_export``): nothing is fetched, no
attribution is invented, findings keep the analyst's validation state and
confidence explicit, and raw finding evidence, attachment contents, custody
logs and local storage paths are never embedded. Text is scrubbed with the
exact redaction the STIX export uses, so a local path or credential-looking
value typed into a note does not silently leave the machine.

Navigator: only technique IDs (``T####`` / ``T####.###``) recorded as
``technique`` entities or mentioned in a finding's ``entity_values`` become
layer techniques. Free text and raw evidence are not scanned for technique
IDs, and technique entities without an ID cannot be placed on the matrix, so
they are counted in the layer description instead of being guessed at.
CaseHunter records neither the ATT&CK domain/version nor tactics, so the
layer assumes ``enterprise-attack``, omits ``versions.attack`` (Navigator
then assumes its current ATT&CK version) and omits ``tactic`` (the
annotation shows under every tactic the technique belongs to). Review those
assumptions before sharing the layer.

MISP: the event is exported unpublished with distribution ``0`` (your
organisation only) and every attribute has ``to_ids: false`` — presence in a
case does not establish that an entity is malicious or actionable, so an
analyst must review, set the organisation/distribution/tags and only then
publish or enable IDS use in MISP. Source labels for threat actors and
malware are exported as plain text, never in MISP's ``Attribution``
category, and ATT&CK techniques are text attributes rather than galaxy
clusters, because CaseHunter does not carry MISP galaxy cluster identity.
No TLP tag is applied, exactly as the STIX export applies no marking.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone

from hunter_common import safe_web_url, utc_now

# Reuse the STIX export's redaction and assessment rules verbatim so the
# three CTI exports cannot drift apart on what is safe to share.
from casehunter.stix_export import (
    _CONFIDENCE,
    _CREDENTIAL_QUERY,
    _CVE_ID,
    _DOMAIN,
    _EMAIL,
    _TECHNIQUE_ID,
    _scrub,
    _validation,
)

_NAMESPACE = uuid.uuid5(
    uuid.NAMESPACE_URL, "https://github.com/feedphantom/CaseHunter/cti-exports")
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_TYPED_HASH_LENGTHS = {"hash_md5": 32, "hash_sha1": 40, "hash_sha256": 64}
_ANALYSIS = {"open": "0", "in_progress": "1", "closed": "2"}


def _exported_at(exported_at: str | None) -> datetime:
    for candidate in (exported_at, utc_now()):
        if isinstance(candidate, str) and candidate.strip():
            try:
                parsed = datetime.fromisoformat(
                    candidate.strip().replace("Z", "+00:00"))
            except ValueError:
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def _mentions(findings: list[dict]) -> dict[str, list[dict]]:
    """Findings mentioning each entity value, keyed case-insensitively."""
    result: dict[str, list[dict]] = {}
    for finding in findings:
        for value in finding.get("entity_values") or []:
            result.setdefault(str(value).strip().casefold(), []).append(finding)
    return result


def _assessment(rows: list[dict]) -> tuple[str, str | None, int | None]:
    """(validation summary, confidence name, confidence score) for mentions.

    Disputed findings never raise the confidence: a disputed claim must not
    make an entity or technique look better supported than it is. Anything
    not explicitly corroborated stays unverified.
    """
    states = {_validation(row) for row in rows}
    if not rows:
        validation = "unverified"
    elif states == {"corroborated"}:
        validation = "corroborated"
    elif states == {"disputed"}:
        validation = "disputed"
    elif "corroborated" in states:
        validation = "mixed (includes corroborated and not corroborated)"
    elif "disputed" in states:
        validation = "mixed (includes disputed)"
    else:
        validation = "unverified"
    assessed = [(row["confidence"], _CONFIDENCE[row["confidence"]])
                for row in rows
                if _validation(row) != "disputed"
                and row.get("confidence") in _CONFIDENCE]
    if not assessed:
        return validation, None, None
    name, score = max(assessed, key=lambda item: item[1])
    return validation, name, score


def _finding_titles(rows: list[dict], limit: int = 5) -> str:
    titles = []
    for row in rows[:limit]:
        title = _scrub(row.get("title") or "Finding").strip()[:200]
        titles.append(
            f'"{title}" ({_validation(row)}, '
            f'confidence {row.get("confidence") or "unknown"})')
    if len(rows) > limit:
        titles.append(f"and {len(rows) - limit} more")
    return "; ".join(titles)


# --- ATT&CK Navigator layer -------------------------------------------------

def export_navigator_layer(snapshot: dict,
                           exported_at: str | None = None) -> bytes:
    """Build an ATT&CK Navigator layer (JSON bytes) from a snapshot dict."""
    exported = _exported_at(exported_at)
    case = snapshot.get("case") or {}
    findings = snapshot.get("findings") or []
    entities = snapshot.get("entities") or []
    mentions = _mentions(findings)

    techniques: dict[str, dict] = {}
    unmapped = 0
    for entity in entities:
        if str(entity.get("type") or "") != "technique":
            continue
        value = str(entity.get("value") or "").strip()
        if not _TECHNIQUE_ID.match(value):
            unmapped += 1
            continue
        entry = techniques.setdefault(value.upper(), {"labels": [], "recorded": True})
        label = _scrub(entity.get("label")).strip()
        if label and label not in entry["labels"]:
            entry["labels"].append(label)
    for finding in findings:
        for value in finding.get("entity_values") or []:
            text = str(value).strip()
            if _TECHNIQUE_ID.match(text):
                techniques.setdefault(text.upper(), {"labels": [], "recorded": False})

    layer_techniques = []
    unverified_count = 0
    for technique_id in sorted(techniques):
        rows = mentions.get(technique_id.casefold(), [])
        validation, confidence_name, score = _assessment(rows)
        if validation != "corroborated":
            unverified_count += 1
        origin = []
        labels = techniques[technique_id]["labels"]
        if techniques[technique_id]["recorded"]:
            origin.append("recorded as a technique entity in the case"
                          + (f" (analyst label: {'; '.join(labels)[:300]})"
                             if labels else ""))
        if rows:
            origin.append(f"mentioned in {len(rows)} finding(s): "
                          + _finding_titles(rows))
            sources = sorted({_scrub(row.get("source") or row.get("producer"))
                              .strip() for row in rows} - {""})
            if sources:
                origin.append("finding source(s): "
                              + "; ".join(sources)[:300])
        marker = ("" if validation == "corroborated"
                  else "⚠ NOT CORROBORATED — ")
        comment = (
            f"{marker}Validation: {validation}; analyst confidence: "
            f"{confidence_name or 'unassessed'}. "
            f"Origin in CaseHunter: {'; '.join(origin)}. "
            "Recording this technique in the case does not attribute "
            "activity to any actor.")
        links = [{"label": f"MITRE ATT&CK {technique_id}",
                  "url": "https://attack.mitre.org/techniques/"
                         + technique_id.replace(".", "/") + "/"}]
        for row in rows:
            url = safe_web_url(row.get("source_url") or "")
            if url:
                url = _CREDENTIAL_QUERY.sub(r"\1redacted", url)
                if all(link["url"] != url for link in links):
                    links.append({"label": "Finding source", "url": url})
            if len(links) >= 6:
                break
        entry = {
            "techniqueID": technique_id,
            "comment": comment[:2000],
            "enabled": True,
            "metadata": [
                {"name": "source", "value": "CaseHunter case"},
                {"name": "validation", "value": validation},
                {"name": "analyst_confidence",
                 "value": confidence_name or "unassessed"},
                {"name": "finding_count", "value": str(len(rows))},
                {"name": "entity_recorded",
                 "value": "yes" if techniques[technique_id]["recorded"] else "no"},
            ],
            "links": links,
        }
        # Unscored when confidence is unassessed (or only disputed): an
        # invented score would look like an assessment nobody made.
        if score is not None:
            entry["score"] = score
        layer_techniques.append(entry)

    title = _scrub(case.get("title") or "CaseHunter case").strip() \
        or "CaseHunter case"
    description = (
        f"Techniques recorded in the CaseHunter case \"{title[:200]}\", "
        f"exported {exported.strftime('%Y-%m-%dT%H:%M:%SZ')}. "
        f"{len(layer_techniques)} technique(s), {unverified_count} not "
        "corroborated (marked ⚠ in their comment). Only technique IDs "
        "recorded as technique entities or mentioned in finding entity "
        "values are included; free text and raw evidence are not scanned, "
        "and no attribution to any actor is made or implied. Score is the "
        "highest analyst confidence among mentioning findings (low 30, "
        "medium 60, high 90; disputed findings excluded); unscored means "
        "confidence was not assessed. CaseHunter records no ATT&CK "
        "domain, version or tactic, so this layer assumes "
        "enterprise-attack, Navigator will assume its current ATT&CK "
        "version, and each annotation shows under every tactic the "
        "technique belongs to.")
    if unmapped:
        description += (
            f" {unmapped} technique entit"
            f"{'y' if unmapped == 1 else 'ies'} without a technique ID "
            "could not be placed on the matrix and "
            f"{'is' if unmapped == 1 else 'are'} not in this layer.")
    if not layer_techniques:
        description += " This case records no technique IDs yet."
    layer = {
        "name": f"CaseHunter: {title}"[:200],
        # Layer format 4.5; 4.9.0 is the oldest Navigator that reads it.
        # versions.attack is omitted on purpose (see module docstring).
        "versions": {"navigator": "4.9.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "filters": {},
        "sorting": 0,
        "hideDisabled": False,
        "techniques": layer_techniques,
        "gradient": {"colors": ["#f2f2f2", "#74a9cf", "#045a8d"],
                     "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Score = highest analyst confidence among mentioning "
                      "findings (low 30 / medium 60 / high 90)",
             "color": "#045a8d"},
            {"label": "Unscored = confidence unassessed; ⚠ in comment = "
                      "not corroborated",
             "color": "#f2f2f2"},
        ],
        "metadata": [
            {"name": "source", "value": "CaseHunter"},
            {"name": "exported_at",
             "value": exported.strftime("%Y-%m-%dT%H:%M:%SZ")},
            {"name": "attribution",
             "value": "none — techniques recorded in the case only"},
            {"name": "contains_not_corroborated",
             "value": "true" if unverified_count else "false"},
        ],
    }
    return json.dumps(layer, ensure_ascii=False, indent=2,
                      allow_nan=False).encode("utf-8")


# --- MISP event ---------------------------------------------------------------

def _tag(name: str, colour: str = "#6c757d") -> dict:
    return {"name": name[:200], "colour": colour, "exportable": True,
            "id": "0"}


def _attribute(case_id: str, category: str, type_: str, value: str,
               comment: str, timestamp: int, tags: list[dict]) -> dict:
    return {
        "uuid": str(uuid.uuid5(
            _NAMESPACE, f"misp-attribute:{case_id}:{category}:{type_}:"
                        f"{value.casefold()}")),
        "id": "0",
        "event_id": "0",
        "category": category,
        "type": type_,
        "value": value,
        # Never actionable on export: presence in a case does not
        # establish maliciousness; an analyst enables IDS use in MISP.
        "to_ids": False,
        "distribution": "5",  # inherit the event distribution
        "sharing_group_id": "0",
        "timestamp": str(timestamp),
        "comment": comment[:2000],
        "deleted": False,
        "Tag": tags,
    }


def _entity_attribute(entity_type: str, value: str):
    """Map one typed entity to (category, type, value, note) for MISP.

    Values that do not validate for their declared type, and labels whose
    MISP category would assert more than the case records (attribution,
    targeting, malware type), become plain text instead.
    """
    value = value.strip()
    if entity_type == "domain" and _DOMAIN.match(value):
        return "Network activity", "domain", value.casefold(), ""
    if entity_type == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            address = None
        if address is not None:
            return ("Network activity", "ip-dst", str(address),
                    "CaseHunter does not record IP direction; ip-dst is "
                    "used as the generic IP attribute — review in MISP.")
    if entity_type == "url":
        safe_url = safe_web_url(value)
        if safe_url:
            return ("Network activity", "url",
                    _CREDENTIAL_QUERY.sub(r"\1redacted", safe_url), "")
    if entity_type == "email" and _EMAIL.match(value):
        return ("Network activity", "email-dst", value,
                "CaseHunter does not record email direction; email-dst "
                "is used as the generic email attribute — review in MISP.")
    if entity_type == "hash" or entity_type in _TYPED_HASH_LENGTHS:
        expected = _TYPED_HASH_LENGTHS.get(entity_type)
        if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) in _HASH_TYPES \
                and (expected is None or len(value) == expected):
            return ("Artifacts dropped", _HASH_TYPES[len(value)],
                    value.casefold(), "")
    if entity_type == "registry_key":
        return "Artifacts dropped", "regkey", _scrub(value), ""
    if entity_type == "mutex":
        return "Artifacts dropped", "mutex", _scrub(value), ""
    if entity_type == "cve" and _CVE_ID.match(value):
        return "External analysis", "vulnerability", value.upper(), ""
    if entity_type == "technique" and _TECHNIQUE_ID.match(value):
        return ("Other", "text",
                f"MITRE ATT&CK technique {value.upper()}",
                "Exported as text, not a MISP galaxy cluster: CaseHunter "
                "does not carry galaxy cluster identity.")
    labels = {
        "threat-actor": "Threat actor (source label, not verified "
                        "attribution)",
        "malware": "Malware (source label, not verified)",
        "organization": "Organization",
        "actor": "Actor (source label)",
        "username": "Username",
        "product": "Product",
        "keyword": "Keyword",
        "technique": "Technique (no technique ID recorded)",
    }
    prefix = labels.get(entity_type, entity_type or "other")
    return "Other", "text", f"{prefix}: {_scrub(value)}", ""


def _infer_attribute(value: str):
    """Infer a MISP attribute for a finding's untyped entity value."""
    text = value.strip()
    if _TECHNIQUE_ID.match(text):
        return _entity_attribute("technique", text)
    if _CVE_ID.match(text):
        return _entity_attribute("cve", text)
    if safe_web_url(text):
        return _entity_attribute("url", text)
    try:
        ipaddress.ip_address(text)
        return _entity_attribute("ip", text)
    except ValueError:
        pass
    if _EMAIL.match(text):
        return _entity_attribute("email", text)
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}"
                    r"|[0-9a-fA-F]{128}", text):
        return _entity_attribute("hash", text)
    if _DOMAIN.match(text):
        return _entity_attribute("domain", text)
    return None


def export_misp(snapshot: dict, exported_at: str | None = None) -> bytes:
    """Build a MISP event (JSON bytes) from a ``Store.snapshot`` dict."""
    exported = _exported_at(exported_at)
    timestamp = int(exported.timestamp())
    case = snapshot.get("case") or {}
    findings = snapshot.get("findings") or []
    entities = snapshot.get("entities") or []
    links = snapshot.get("links") or []
    attachments = snapshot.get("attachments") or []
    case_id = str(case.get("id") or "case")
    mentions = _mentions(findings)
    title = _scrub(case.get("title") or "CaseHunter case").strip() \
        or "CaseHunter case"
    not_corroborated = sum(1 for row in findings
                           if _validation(row) != "corroborated")

    attributes: dict[tuple, dict] = {}

    def add(category, type_, value, comment, tags=()):
        key = (category, type_, value.casefold())
        existing = attributes.get(key)
        if existing is None:
            attributes[key] = _attribute(case_id, category, type_, value,
                                         comment, timestamp, list(tags))
        elif comment and comment not in existing["comment"]:
            existing["comment"] = (existing["comment"] + " " + comment)[:2000]
            for tag in tags:
                if tag not in existing["Tag"]:
                    existing["Tag"].append(tag)
        return attributes[key]

    def context_comment(value: str, label: str, note: str) -> tuple:
        rows = mentions.get(value.strip().casefold(), [])
        validation, confidence_name, _score = _assessment(rows)
        parts = []
        if label:
            parts.append(f"Analyst label: {label}.")
        if note:
            parts.append(note)
        parts.append(
            f"Validation: {validation}"
            + (f" (mentioned in {len(rows)} finding(s))"
               if rows else " (mentioned in no finding)")
            + f"; analyst confidence: {confidence_name or 'unassessed'}. "
            "Presence in this case does not establish that the entity is "
            "malicious; to_ids is false until an analyst reviews it in "
            "MISP.")
        tags = [_tag(f'casehunter:validation="{validation.split(" ")[0]}"',
                     "#28a745" if validation == "corroborated" else "#ffc107"),
                _tag(f'casehunter:confidence='
                     f'"{confidence_name or "unassessed"}"')]
        return " ".join(parts), tags

    # Case context first, so even an empty case exports a readable event.
    description = _scrub(case.get("description")).strip()
    add("Other", "comment",
        (f"CaseHunter case \"{title[:200]}\". "
         + (description + " " if description else "")
         + f"{len(findings)} finding(s), {not_corroborated} not "
         "corroborated; unverified or disputed findings are marked as "
         "such and must not be treated as confirmed facts. No automatic "
         "attribution is made. Raw finding evidence, attachment contents, "
         "custody logs and local paths are not included. Review the "
         "organisation, distribution and tags in MISP before publishing "
         "or enabling IDS use.")[:2000],
        "Exported from CaseHunter; unpublished, distribution: your "
        "organisation only.",
        [_tag("casehunter")])

    # --- Entities, then untyped finding mentions not already covered. ---
    covered: set[str] = set()
    for entity in entities:
        entity_type = str(entity.get("type") or "other")
        value = str(entity.get("value") or "").strip()
        if not value:
            continue
        category, type_, mapped, note = _entity_attribute(entity_type, value)
        if not mapped:
            continue
        comment, tags = context_comment(
            value, _scrub(entity.get("label")).strip()[:300], note)
        add(category, type_, mapped, comment, tags)
        covered.add(value.casefold())
    for finding in findings:
        for value in finding.get("entity_values") or []:
            text = str(value).strip()
            if not text or text.casefold() in covered:
                continue
            inferred = _infer_attribute(text)
            if inferred is None:
                continue
            category, type_, mapped, note = inferred
            comment, tags = context_comment(text, "", note)
            add(category, type_, mapped, comment, tags)
            covered.add(text.casefold())

    # --- Findings as context comments (never raw evidence). ---
    for finding in findings:
        state = _validation(finding)
        marker = "" if state == "corroborated" else "⚠ NOT CORROBORATED — "
        parts = [f"{marker}Finding: "
                 f"{_scrub(finding.get('title') or 'Finding').strip()[:300]}"]
        summary = _scrub(finding.get("summary")).strip()
        if summary:
            parts.append(summary[:1000])
        provenance = []
        if finding.get("producer"):
            provenance.append(f"Producer: {_scrub(finding['producer'])}")
        if finding.get("source"):
            provenance.append(f"Source: {_scrub(finding['source'])}")
        if finding.get("observed_at"):
            provenance.append(f"observed_at: {finding['observed_at']}")
        if finding.get("event_at"):
            provenance.append(f"event_at: {finding['event_at']}")
        provenance.append(
            f"Validation: {state}; analyst confidence: "
            f"{finding.get('confidence') or 'unknown'}; severity: "
            f"{finding.get('severity') or 'info'}; kind: "
            f"{_scrub(finding.get('kind') or 'finding')}")
        if state != "corroborated":
            provenance.append("This finding is not corroborated and must "
                              "not be treated as a confirmed fact or an "
                              "attribution.")
        parts.append(". ".join(provenance))
        add("Other", "comment", "\n\n".join(parts)[:2000],
            "Finding context from CaseHunter; raw evidence is not "
            "exported to MISP.",
            [_tag(f'casehunter:validation="{state}"',
                  "#28a745" if state == "corroborated" else "#ffc107"),
             _tag(f'casehunter:confidence='
                  f'"{finding.get("confidence") or "unknown"}"')])
        url = safe_web_url(finding.get("source_url") or "")
        if url:
            add("Internal reference", "link",
                _CREDENTIAL_QUERY.sub(r"\1redacted", url),
                f"Source link for finding "
                f"\"{_scrub(finding.get('title') or 'Finding').strip()[:200]}\""
                f" (validation: {state}). CaseHunter does not fetch it.",
                [_tag(f'casehunter:validation="{state}"')])

    # --- Analyst links and attachment hashes (metadata only). ---
    for link in links:
        source = _scrub(link.get("source_value")).strip()
        target = _scrub(link.get("target_value")).strip()
        relation = _scrub(link.get("relation")).strip()
        if source and target:
            add("Other", "comment",
                f"Analyst link: {source} — {relation or 'related to'} → "
                f"{target}. Analyst annotation; a link does not prove "
                "causation or attribution.",
                "Analyst annotation from CaseHunter.",
                [_tag('casehunter:validation="unverified"', "#ffc107")])
    for attachment in attachments:
        digest = str(attachment.get("sha256") or "").casefold()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            continue
        filename = _scrub(attachment.get("filename")).strip()[:255]
        custody = attachment.get("custody_events") or []
        add("Artifacts dropped", "sha256", digest,
            f"Evidence attachment SHA-256"
            + (f" ({filename})" if filename else "")
            + f"; custody events recorded in CaseHunter: {len(custody)} "
            "(file contents and the custody log itself are not exported). "
            "Validation: unverified; to_ids is false until an analyst "
            "reviews it in MISP.",
            [_tag('casehunter:validation="unverified"', "#ffc107")])

    org_uuid = str(uuid.uuid5(_NAMESPACE, "misp-org:casehunter"))
    org = {"id": "0", "name": "CaseHunter", "uuid": org_uuid}
    created = _exported_at(case.get("created_at")) \
        if case.get("created_at") else exported
    event_tags = [_tag("casehunter"),
                  _tag(f'casehunter:status="{case.get("status") or "open"}"')]
    if not_corroborated:
        event_tags.append(_tag("casehunter:contains-not-corroborated-findings",
                               "#ffc107"))
    for tag in case.get("tags") or []:
        cleaned = re.sub(r"\s+", "-", _scrub(tag).strip())[:100]
        if cleaned:
            event_tags.append(_tag(cleaned))
    event = {
        "uuid": str(uuid.uuid5(_NAMESPACE, f"misp-event:{case_id}")),
        "id": "0",
        "published": False,
        "info": f"CaseHunter case: {title}"[:256].replace("\n", " "),
        # Case priority is not a threat level; leave it undefined.
        "threat_level_id": "4",
        "analysis": _ANALYSIS.get(case.get("status"), "0"),
        "date": created.strftime("%Y-%m-%d"),
        "timestamp": str(timestamp),
        "publish_timestamp": "0",
        "org_id": "0",
        "orgc_id": "0",
        "attribute_count": str(len(attributes)),
        # Your organisation only until an analyst decides otherwise.
        "distribution": "0",
        "sharing_group_id": "0",
        "Org": org,
        "Orgc": dict(org),
        "Tag": event_tags,
        "Attribute": list(attributes.values()),
    }
    return json.dumps({"Event": event}, ensure_ascii=False, indent=2,
                      allow_nan=False).encode("utf-8")
