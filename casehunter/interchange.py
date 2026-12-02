"""Offline import previews and escaped, portable exports."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
from datetime import datetime

from hunter_common import make_bundle, safe_web_url, utc_now

MAX_UPLOAD = 10 * 1024 * 1024


def read_legacy(data: bytes, extension: str, record_key: str = "") -> list[dict]:
    if len(data) > MAX_UPLOAD:
        raise ValueError("File exceeds 10 MB")
    text = data.decode("utf-8-sig")
    if extension.lower() == "csv":
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or any(not name for name in reader.fieldnames) or len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise ValueError("CSV needs a unique, nonempty header for each column")
        try:
            rows = list(reader)
        except csv.Error as error:
            raise ValueError(f"Invalid CSV: {error}") from error
        if any(None in row or any(value is None for value in row.values()) for row in rows):
            raise ValueError("CSV row length does not match the header")
    else:
        try:
            root = json.loads(text)
        except (ValueError, RecursionError) as error:
            raise ValueError("Invalid JSON") from error
        if isinstance(root, dict):
            if not record_key or record_key not in root:
                raise ValueError("Select the JSON array key explicitly")
            rows = root[record_key]
        else:
            rows = root
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Expected an array of record objects")
    if len(rows) > 20000:
        raise ValueError("Maximum 20,000 records")
    return rows


def mapped_bundle(rows: list[dict], mapping: dict[str, str], producer: str) -> dict:
    if not producer.strip():
        raise ValueError("Producer is required")
    if not mapping.get("title"):
        raise ValueError("Select a title column")
    findings = []
    now = utc_now()
    for row in rows:
        def val(key, default=""):
            column = mapping.get(key)
            result = row.get(column, default) if column else default
            if result is None:
                return default
            if not isinstance(result, (str, int, float, bool)):
                raise ValueError(f"Mapped column {column} must contain scalar values")
            return str(result).strip()
        entities = val("entity_values")
        stable = json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False)
        findings.append({
            "id": val("id") or hashlib.sha256(stable.encode("utf-8")).hexdigest(),
            "title": val("title"), "summary": val("summary"), "source": val("source", producer),
            "source_url": val("source_url"), "observed_at": val("observed_at") or now,
            "event_at": val("event_at"), "severity": val("severity") or "info",
            "kind": val("kind") or "legacy_import", "entity_values": [part.strip() for part in entities.split(";") if part.strip()],
            "evidence": {"legacy_record": row, "mapping": mapping},
        })
    return make_bundle(producer.strip(), findings)


def export_bundle(snapshot: dict) -> bytes:
    findings = [{key: row[key] for key in ("id", "title", "summary", "source", "source_url", "observed_at", "event_at", "entity_values", "severity", "kind", "evidence", "confidence", "validation", "producer", "external_id", "imported_at")} for row in snapshot["findings"]]
    entities = [{key: row[key] for key in ("type", "value", "label")} for row in snapshot["entities"]]
    result = make_bundle("CaseHunter", findings, entities)
    result["case"] = snapshot["case"]
    result["notes"] = snapshot["notes"]
    result["entity_links"] = snapshot["links"]
    return json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")


def csv_safe(value) -> str:
    text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value or "")
    # Also neutralize formulas preceded by whitespace or control characters.
    if text.lstrip(" \t\r\n\ufeff").startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def export_csv(snapshot: dict) -> bytes:
    output = io.StringIO(newline="")
    fields = ["id", "title", "summary", "source", "source_url", "observed_at", "event_at", "entity_values", "severity", "kind", "confidence", "validation", "producer", "external_id", "imported_at", "evidence"]
    writer = csv.writer(output)
    writer.writerow(fields)
    for row in snapshot["findings"]:
        writer.writerow([csv_safe(row.get(key, "")) for key in fields])
    return ("\ufeff" + output.getvalue()).encode("utf-8")


def timeline(snapshot: dict, search: str = "") -> list[dict]:
    items = []
    for row in snapshot["findings"]:
        for field in ("event_at", "observed_at"):
            if row[field]:
                items.append({"date": row[field], "type": field, "title": row["title"], "detail": row["summary"], "source": row["producer"], "id": row["id"]})
    for row in snapshot["notes"]:
        items.append({"date": row["created_at"], "type": "note", "title": row["body"], "detail": "", "source": "CaseHunter", "id": row["id"]})
    needle = search.strip().casefold()
    items = [row for row in items if not needle or needle in " ".join(str(v) for v in row.values()).casefold()]
    return sorted(items, key=lambda row: datetime.fromisoformat(row["date"].replace("Z", "+00:00")), reverse=True)


def export_html(snapshot: dict, language: str = "es") -> bytes:
    def tr(es, en):
        return es if language == "es" else en
    def esc(value):
        return html.escape(str(value), quote=True)
    def block(value):
        return f'<div class="text">{esc(value)}</div>'
    def link(value):
        url = safe_web_url(value) if isinstance(value, str) else ""
        return f'<a href="{esc(url)}" rel="noopener noreferrer" target="_blank">{esc(value)}</a>' if url else esc(value)
    case = snapshot["case"]
    content = [f'<h1>{esc(case["title"])}</h1>', block(case["description"]), f'<p>{esc(tr("Estado", "Status"))}: {esc(case["status"])} · {esc(tr("Prioridad", "Priority"))}: {esc(case["priority"])}</p>', f'<p>{esc(tr("Etiquetas", "Tags"))}: {esc(", ".join(case["tags"]))}</p>', f'<p>{esc(tr("Creado", "Created"))}: {esc(case["created_at"])} · {esc(tr("Actualizado", "Updated"))}: {esc(case["updated_at"])}</p>', f'<p class="muted">{esc(tr("Informe local. Las observaciones y relaciones no constituyen atribución automática. La confianza y la validación son valoraciones del analista.", "Local report. Observations and relations do not constitute automatic attribution. Confidence and validation are analyst assessments."))}</p>', f'<h2>{esc(tr("Hallazgos", "Findings"))} ({len(snapshot["findings"])})</h2>']
    for row in snapshot["findings"]:
        content.extend([f'<article><h3>{esc(row["title"])}</h3>', block(row["summary"]), f'<p>{esc(row["severity"])} · {esc(row["confidence"])} · {esc(row["validation"])} · {esc(row["kind"])}</p>', f'<p>{esc(tr("Fuente", "Source"))}: {esc(row["source"])} {link(row["source_url"])}</p>', f'<p>event_at: {esc(row["event_at"])} · observed_at: {esc(row["observed_at"])}</p>', f'<p>{esc(tr("Procedencia", "Provenance"))}: {esc(row["producer"])} · {esc(row.get("external_id") or row["id"])} · {esc(row["imported_at"])}</p>', f'<p>{esc(tr("Entidades", "Entities"))}: {esc(", ".join(row["entity_values"]))}</p>', f'<pre>{esc(json.dumps(row["evidence"], ensure_ascii=False, indent=2))}</pre></article>'])
    content.append(f'<h2>{esc(tr("Entidades y vínculos", "Entities and links"))}</h2><ul>')
    for row in snapshot["entities"]:
        content.append(f'<li>{esc(row["type"])}: {link(row["value"]) if row["type"] == "url" else esc(row["value"])} — {esc(row["label"])}</li>')
    for row in snapshot["links"]:
        content.append(f'<li>{esc(row["source_value"])} → {esc(row["relation"])} → {esc(row["target_value"])}</li>')
    content.append(f'</ul><h2>{esc(tr("Notas", "Notes"))}</h2>')
    for row in snapshot["notes"]:
        content.extend([f'<p class="muted">{esc(row["created_at"])}</p>', block(row["body"])])
    content.append(f'<h2>{esc(tr("Cronología", "Timeline"))}</h2><ul>')
    for row in timeline(snapshot):
        content.append(f'<li>{esc(row["date"])} · {esc(row["type"])} · {esc(row["title"])}</li>')
    content.append('</ul>')
    document = '<!doctype html><html lang="' + esc(language) + '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;"><title>' + esc(case["title"]) + '</title><style>body{font:16px/1.6 system-ui,sans-serif;max-width:1000px;margin:40px auto;padding:0 24px;color:#192838}h1,h2,h3{line-height:1.2}article{border:1px solid #ccd5de;border-radius:8px;margin:20px 0;padding:20px}.text,pre{white-space:pre-wrap;overflow-wrap:anywhere}pre{background:#f2f5f8;padding:12px}.muted{color:#526071}a{color:#065eaa}li{overflow-wrap:anywhere}@media print{body{margin:0}article{break-inside:avoid}}</style></head><body>' + ''.join(content) + '</body></html>'
    return document.encode("utf-8")
