"""Offline import previews and escaped, portable exports."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
from datetime import datetime

from hunter_common import make_bundle, safe_web_url, utc_now

from .tlp import bundle_metadata, normalize_tlp, tlp_colors, tlp_guidance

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
        def val(key, default="", row=row):  # bind loop row (B023)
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


def export_bundle(snapshot: dict, tlp: str | None = None) -> bytes:
    findings = [{key: row[key] for key in ("id", "title", "summary", "source", "source_url", "observed_at", "event_at", "entity_values", "severity", "kind", "evidence", "confidence", "validation", "producer", "external_id", "imported_at")} for row in snapshot["findings"]]
    entities = [{key: row[key] for key in ("type", "value", "label")} for row in snapshot["entities"]]
    result = make_bundle("CaseHunter", findings, entities)
    result.update(bundle_metadata(normalize_tlp(tlp)))
    result["case"] = snapshot["case"]
    result["notes"] = snapshot["notes"]
    result["entity_links"] = snapshot["links"]
    # Attachment metadata and custody log only: file contents and local
    # storage paths are never embedded in a bundle, and importing a bundle
    # does not recreate attachments.
    result["tasks"] = snapshot.get("tasks") or []
    result["attachments"] = [
        {key: value for key, value in row.items() if key != "stored_name"}
        for row in snapshot.get("attachments") or []]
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
    """Unified case timeline: findings, entities, notes, evidence, tasks.

    ``event_at`` (when it happened) and ``observed_at`` (when it was seen)
    stay separate entries; entities/attachments use their local creation
    time, custody events their log time, and tasks their creation, due
    date and completion. Older snapshots without the newer sections still
    work. Dates are shown as recorded; a task due date is a calendar date,
    not a timestamp.
    """
    items = []
    for row in snapshot.get("findings") or []:
        for field in ("event_at", "observed_at"):
            if row.get(field):
                items.append({"date": row[field], "type": field, "title": row["title"], "detail": row.get("summary", ""), "source": row.get("producer", ""), "id": row.get("id", "")})
    for row in snapshot.get("entities") or []:
        if row.get("created_at"):
            items.append({"date": row["created_at"], "type": "entity",
                          "title": f"{row.get('type', '')}: {row.get('value', '')}",
                          "detail": row.get("label", ""), "source": "CaseHunter",
                          "id": row.get("id", "")})
    for row in snapshot.get("notes") or []:
        items.append({"date": row["created_at"], "type": "note", "title": row["body"], "detail": "", "source": "CaseHunter", "id": row.get("id", "")})
    for row in snapshot.get("attachments") or []:
        if row.get("created_at"):
            items.append({"date": row["created_at"], "type": "attachment",
                          "title": row.get("filename", ""),
                          "detail": row.get("description", ""),
                          "source": row.get("source", "") or "CaseHunter",
                          "id": row.get("id", "")})
        for event in row.get("custody_events") or []:
            if event.get("created_at"):
                items.append({"date": event["created_at"], "type": "custody",
                              "title": f"{row.get('filename', '')} · {event.get('event_type', '')}",
                              "detail": event.get("note", ""),
                              "source": event.get("actor", "") or "CaseHunter",
                              "id": event.get("id", row.get("id", ""))})
    for row in snapshot.get("tasks") or []:
        detail = " · ".join(part for part in (
            row.get("status", ""), row.get("assignee", ""),
            f"due {row['due_date']}" if row.get("due_date") else "") if part)
        if row.get("created_at"):
            items.append({"date": row["created_at"], "type": "task",
                          "title": row.get("title", ""), "detail": detail,
                          "source": row.get("assignee", "") or "CaseHunter",
                          "id": row.get("id", "")})
        if row.get("due_date") and row.get("status") != "done":
            items.append({"date": row["due_date"], "type": "task_due",
                          "title": row.get("title", ""), "detail": detail,
                          "source": row.get("assignee", "") or "CaseHunter",
                          "id": row.get("id", "")})
        if row.get("completed_at"):
            items.append({"date": row["completed_at"], "type": "task_done",
                          "title": row.get("title", ""), "detail": detail,
                          "source": row.get("assignee", "") or "CaseHunter",
                          "id": row.get("id", "")})
    needle = search.strip().casefold()
    items = [row for row in items if not needle or needle in " ".join(str(v) for v in row.values()).casefold()]

    def sort_key(row):
        text = str(row["date"]).replace("Z", "+00:00")
        if len(text) == 10:  # task due calendar date
            text += "T00:00:00+00:00"
        try:
            return datetime.fromisoformat(text)
        except ValueError:
            return datetime.min.replace(tzinfo=None).astimezone()

    return sorted(items, key=sort_key, reverse=True)


def export_html(snapshot: dict, language: str = "es", tlp: str | None = None) -> bytes:
    """Build a standalone, printable HTML case report.

    Every case-provided value is escaped, only validated HTTP(S) URLs become
    links, and the document loads no scripts or external resources. Findings
    that the analyst has not corroborated are marked in the summary, on the
    finding itself, and in the timeline.
    """
    language = "es" if language == "es" else "en"

    def tr(es, en):
        return es if language == "es" else en

    def esc(value):
        return html.escape("" if value is None else str(value), quote=True)

    def block(value):
        return f'<div class="text">{esc(value)}</div>'

    def link(value):
        url = safe_web_url(value) if isinstance(value, str) else ""
        return f'<a href="{esc(url)}" rel="noopener noreferrer" target="_blank">{esc(value)}</a>' if url else esc(value)

    labels = {
        "open": ("Abierto", "Open"), "in_progress": ("En curso", "In progress"), "closed": ("Cerrado", "Closed"),
        "info": ("Informativo", "Informational"), "low": ("Bajo", "Low"), "medium": ("Medio", "Medium"),
        "high": ("Alto", "High"), "critical": ("Crítico", "Critical"),
        "unknown": ("Sin valorar", "Unassessed"), "unverified": ("Sin verificar", "Unverified"),
        "corroborated": ("Corroborado por analista", "Analyst corroborated"), "disputed": ("Cuestionado", "Disputed"),
        "domain": ("Dominio", "Domain"), "ip": ("Dirección IP", "IP address"),
        "organization": ("Organización", "Organization"), "actor": ("Actor", "Actor"), "url": ("URL", "URL"),
        "hash": ("Hash", "Hash"), "hash_md5": ("Hash MD5", "MD5 hash"), "hash_sha1": ("Hash SHA-1", "SHA-1 hash"), "hash_sha256": ("Hash SHA-256", "SHA-256 hash"), "registry_key": ("Clave de registro", "Registry key"), "mutex": ("Mutex", "Mutex"), "keyword": ("Palabra clave", "Keyword"), "cve": ("CVE", "CVE"),
        "product": ("Producto", "Product"), "technique": ("Técnica", "Technique"), "other": ("Otro", "Other"),
        "threat-actor": ("Actor de amenaza (etiqueta de fuente)", "Threat actor (source label)"),
        "malware": ("Malware (etiqueta de fuente)", "Malware (source label)"),
        "email": ("Correo electrónico", "Email"), "username": ("Nombre de usuario", "Username"),
        "event_at": ("Fecha del evento", "Event time"), "observed_at": ("Fecha de observación", "Observation time"),
        "note": ("Nota", "Note"),
        "added": ("Añadido al expediente", "Added to case"), "verified": ("Verificado (SHA-256 coincide)", "Verified (SHA-256 matches)"),
        "verification_failed": ("Verificación fallida", "Verification failed"), "accessed": ("Acceso registrado", "Access recorded"),
        "exported": ("Exportado / descargado", "Exported / downloaded"), "transferred": ("Transferido", "Transferred"),
        "entity": ("Entidad añadida", "Entity added"), "attachment": ("Adjunto de evidencia", "Evidence attachment"),
        "custody": ("Evento de custodia", "Custody event"), "task": ("Tarea creada", "Task created"),
        "task_due": ("Tarea vence", "Task due"), "task_done": ("Tarea completada", "Task completed"),
        "todo": ("Pendiente", "To do"), "doing": ("En curso", "Doing"),
        "blocked": ("Bloqueada", "Blocked"), "done": ("Hecha", "Done"),
    }

    def label(value):
        pair = labels.get(value)
        return tr(*pair) if pair else str(value or "—")

    def validation_of(row):
        # Anything not explicitly corroborated/disputed is shown as unverified:
        # an unknown state must never look verified in a shared report.
        value = row.get("validation")
        return value if value in ("unverified", "corroborated", "disputed") else "unverified"

    def badge(row):
        state = validation_of(row)
        text = {"unverified": tr("⚠ Sin verificar", "⚠ Unverified"),
                "disputed": tr("⚠ Cuestionado", "⚠ Disputed"),
                "corroborated": tr("✓ Corroborado por analista", "✓ Analyst corroborated")}[state]
        return f'<span class="badge badge-{state}">{esc(text)}</span>'

    case = snapshot.get("case") or {}
    findings = snapshot.get("findings") or []
    entities = snapshot.get("entities") or []
    links = snapshot.get("links") or []
    notes = snapshot.get("notes") or []
    attachments = snapshot.get("attachments") or []
    tasks = snapshot.get("tasks") or []
    counts = {state: sum(1 for row in findings if validation_of(row) == state)
              for state in ("unverified", "corroborated", "disputed")}

    content = [
        f'<header><p class="eyebrow">CaseHunter · {esc(tr("Informe de caso", "Case report"))}</p>',
        f'<h1>{esc(case.get("title"))}</h1>',
        f'<p class="muted">{esc(tr("Generado", "Generated"))}: {esc(utc_now())} · '
        f'{esc(tr("Informe local y autónomo; no carga recursos externos.", "Standalone local report; it loads no external resources."))}</p></header>',
    ]
    level = normalize_tlp(tlp)
    bg, fg = tlp_colors(level)
    content.insert(0, f'<p class="tlp" style="background:{bg};color:{fg}">{esc(level)}</p>')
    content.append(f'<p class="muted">{esc(level)} · {esc(tlp_guidance(level, language))}</p>')
    if counts["unverified"] or counts["disputed"]:
        warning = tr(
            f'Atención: {counts["unverified"]} de {len(findings)} hallazgos están sin verificar'
            + (f' y {counts["disputed"]} están cuestionados' if counts["disputed"] else "")
            + '. Están marcados con ⚠ en este informe y no deben tratarse como hechos confirmados.',
            f'Caution: {counts["unverified"]} of {len(findings)} findings are unverified'
            + (f' and {counts["disputed"]} are disputed' if counts["disputed"] else "")
            + '. They are marked with ⚠ in this report and must not be treated as confirmed facts.')
        content.append(f'<p class="alert" role="note">{esc(warning)}</p>')

    # --- Summary ---------------------------------------------------------
    content.append(f'<section><h2>{esc(tr("Resumen", "Summary"))}</h2>')
    if case.get("description"):
        content.append(block(case["description"]))
    else:
        content.append(f'<p class="muted">{esc(tr("Sin descripción del expediente.", "No case description."))}</p>')
    summary_rows = [
        (tr("Estado", "Status"), label(case.get("status"))),
        (tr("Prioridad", "Priority"), label(case.get("priority"))),
        (tr("Etiquetas", "Tags"), ", ".join(case.get("tags") or []) or "—"),
        (tr("Creado", "Created"), case.get("created_at") or "—"),
        (tr("Actualizado", "Updated"), case.get("updated_at") or "—"),
    ]
    if case.get("closed_at"):
        summary_rows.append((tr("Cerrado", "Closed"), case["closed_at"]))
    content.append('<dl class="meta">' + "".join(
        f'<div><dt>{esc(name)}</dt><dd>{esc(value)}</dd></div>' for name, value in summary_rows) + '</dl>')
    content.append('<ul class="counts">' + "".join(
        f'<li><strong>{esc(value)}</strong> {esc(name)}</li>' for name, value in (
            (tr("hallazgos", "findings"), len(findings)),
            (tr("sin verificar", "unverified"), counts["unverified"]),
            (tr("corroborados por analista", "analyst corroborated"), counts["corroborated"]),
            (tr("cuestionados", "disputed"), counts["disputed"]),
            (tr("entidades", "entities"), len(entities)),
            (tr("vínculos", "links"), len(links)),
            (tr("notas", "notes"), len(notes)),
            (tr("adjuntos de evidencia", "evidence attachments"), len(attachments)),
        )) + '</ul>')
    content.append(f'<p class="muted">{esc(tr("Las observaciones y relaciones no constituyen atribución automática. La confianza y la validación son valoraciones del analista.", "Observations and relations do not constitute automatic attribution. Confidence and validation are analyst assessments."))}</p></section>')

    # --- Findings --------------------------------------------------------
    content.append(f'<section><h2>{esc(tr("Hallazgos", "Findings"))} ({len(findings)})</h2>')
    if not findings:
        content.append(f'<p class="muted">{esc(tr("Este expediente no tiene hallazgos.", "This case has no findings."))}</p>')
    for row in findings:
        state = validation_of(row)
        content.append(f'<article class="finding finding-{state}"><h3>{esc(row.get("title"))} {badge(row)}</h3>')
        if row.get("summary"):
            content.append(block(row["summary"]))
        meta = [
            (tr("Severidad", "Severity"), label(row.get("severity"))),
            (tr("Confianza del analista", "Analyst confidence"), label(row.get("confidence"))),
            (tr("Validación", "Validation"), f'{label(state)} ({state})'),
            (tr("Tipo", "Kind"), row.get("kind") or "—"),
            ("event_at", row.get("event_at") or "—"),
            ("observed_at", row.get("observed_at") or "—"),
            (tr("Entidades", "Entities"), ", ".join(row.get("entity_values") or []) or "—"),
        ]
        content.append('<dl class="meta">' + "".join(
            f'<div><dt>{esc(name)}</dt><dd>{esc(value)}</dd></div>' for name, value in meta) + '</dl>')
        content.append(f'<p>{esc(tr("Fuente", "Source"))}: {esc(row.get("source") or "—")}'
                       + (f' · {link(row["source_url"])}' if row.get("source_url") else "") + '</p>')
        content.append(f'<p>{esc(tr("Procedencia", "Provenance"))}: {esc(row.get("producer") or "—")} · '
                       f'{esc(row.get("external_id") or row.get("id") or "—")}'
                       + (f' · {esc(tr("Importado", "Imported"))}: {esc(row["imported_at"])}' if row.get("imported_at") else "")
                       + '</p>')
        content.append(f'<h4>{esc(tr("Evidencia", "Evidence"))}</h4>'
                       f'<pre>{esc(json.dumps(row.get("evidence") or {}, ensure_ascii=False, indent=2))}</pre></article>')
    content.append('</section>')

    # --- Entities and links ----------------------------------------------
    content.append(f'<section><h2>{esc(tr("Entidades y vínculos", "Entities and links"))} ({len(entities)})</h2>')
    if entities:
        content.append('<ul>')
        for row in entities:
            value = link(row.get("value")) if row.get("type") == "url" else esc(row.get("value"))
            content.append(f'<li>{esc(label(row.get("type")))}: {value}'
                           + (f' — {esc(row["label"])}' if row.get("label") else "") + '</li>')
        content.append('</ul>')
    else:
        content.append(f'<p class="muted">{esc(tr("Este expediente no tiene entidades.", "This case has no entities."))}</p>')
    content.append(f'<h3>{esc(tr("Vínculos (anotaciones del analista)", "Links (analyst annotations)"))} ({len(links)})</h3>')
    if links:
        content.append('<ul>' + "".join(
            f'<li>{esc(row.get("source_value"))} → {esc(row.get("relation"))} → {esc(row.get("target_value"))}</li>'
            for row in links) + '</ul>')
    else:
        content.append(f'<p class="muted">{esc(tr("Este expediente no tiene vínculos.", "This case has no links."))}</p>')
    content.append(f'<p class="muted">{esc(tr("Un vínculo no demuestra causalidad ni atribución.", "A link does not prove causation or attribution."))}</p></section>')

    # --- Timeline (chronological in the report) --------------------------
    entries = list(reversed(timeline(snapshot)))
    by_id = {row.get("id"): row for row in findings}
    content.append(f'<section><h2>{esc(tr("Línea temporal", "Timeline"))} ({len(entries)})</h2>')
    if entries:
        content.append('<ul class="timeline">')
        for row in entries:
            finding = by_id.get(row["id"]) if row["type"] in ("event_at", "observed_at") else None
            mark = f' {badge(finding)}' if finding and validation_of(finding) != "corroborated" else ""
            detail = f'<div class="text">{esc(row["detail"])}</div>' if row.get("detail") else ""
            content.append(f'<li>{esc(row["date"])} · {esc(label(row["type"]))} · '
                           f'<strong>{esc(row["title"])}</strong>{mark}{detail}'
                           f'<div class="muted">{esc(tr("Procedencia", "Provenance"))}: {esc(row.get("source") or "—")}</div></li>')
        content.append('</ul>')
    else:
        content.append(f'<p class="muted">{esc(tr("Sin entradas en la línea temporal.", "No timeline entries."))}</p>')
    content.append('</section>')

    # --- Sources and provenance ------------------------------------------
    sources = {}
    for row in findings:
        key = (row.get("source") or "", row.get("source_url") or "", row.get("producer") or "")
        sources[key] = sources.get(key, 0) + 1
    content.append(f'<section><h2>{esc(tr("Fuentes y procedencia", "Sources and provenance"))} ({len(sources)})</h2>')
    if sources:
        content.append('<ul>')
        for (source, source_url, producer), total in sources.items():
            content.append(f'<li>{esc(source or "—")}'
                           + (f' · {link(source_url)}' if source_url else "")
                           + f' · {esc(tr("Procedencia", "Provenance"))}: {esc(producer or "—")} · '
                           + esc(tr(f"{total} hallazgo(s)", f"{total} finding(s)")) + '</li>')
        content.append('</ul>')
    else:
        content.append(f'<p class="muted">{esc(tr("Sin fuentes registradas.", "No sources recorded."))}</p>')
    content.append(f'<p class="muted">{esc(tr("La procedencia completa de cada hallazgo (productor, ID externo e importación) figura junto al hallazgo. Las URLs no se han descargado para generar este informe.", "Full provenance for each finding (producer, external ID and import time) is shown with the finding. URLs were not downloaded to generate this report."))}</p></section>')

    # --- Evidence attachments and chain of custody -------------------------
    content.append(f'<section><h2>{esc(tr("Adjuntos de evidencia y cadena de custodia", "Evidence attachments and chain of custody"))} ({len(attachments)})</h2>')
    if not attachments:
        content.append(f'<p class="muted">{esc(tr("Este expediente no tiene adjuntos de evidencia.", "This case has no evidence attachments."))}</p>')
    for row in attachments:
        content.append(f'<article><h3>{esc(row.get("filename"))}</h3>')
        if row.get("description"):
            content.append(block(row["description"]))
        meta = [
            ("SHA-256", row.get("sha256") or "—"),
            (tr("Tamaño (bytes)", "Size (bytes)"), row.get("size_bytes")),
            (tr("Tipo declarado", "Declared type"), row.get("content_type") or "—"),
            (tr("Fuente", "Source"), row.get("source") or "—"),
            (tr("Recogido por", "Collected by"), row.get("collected_by") or "—"),
            (tr("Recogido en", "Collected at"), row.get("collected_at") or "—"),
            (tr("Añadido en", "Added at"), row.get("created_at") or "—"),
            (tr("Hallazgo vinculado", "Linked finding"), row.get("finding_id") or "—"),
        ]
        content.append('<dl class="meta">' + "".join(
            f'<div><dt>{esc(name)}</dt><dd>{esc(value)}</dd></div>' for name, value in meta) + '</dl>')
        events = row.get("custody_events") or []
        content.append(f'<h4>{esc(tr("Registro de cadena de custodia", "Chain-of-custody log"))} ({len(events)})</h4>')
        if events:
            content.append('<ul class="timeline">' + "".join(
                f'<li>{esc(event.get("created_at"))} · <strong>{esc(label(event.get("event_type")))}</strong>'
                + (f' · {esc(tr("por", "by"))} {esc(event["actor"])}' if event.get("actor") else "")
                + (f'<div class="text">{esc(event["note"])}</div>' if event.get("note") else "")
                + f'<div class="muted">event_hash: {esc(event.get("event_hash"))}<br>prev_hash: {esc(event.get("prev_hash"))}</div></li>'
                for event in events) + '</ul>')
        else:
            content.append(f'<p class="muted">{esc(tr("Sin eventos de custodia registrados.", "No custody events recorded."))}</p>')
        content.append('</article>')
    content.append(f'<p class="muted">{esc(tr("Este informe incluye los metadatos, el SHA-256 y el registro de custodia de cada adjunto, pero no el contenido de los ficheros. El hash permite comprobar que un fichero no ha cambiado desde que se añadió si el registro no ha sido alterado; no demuestra el origen ni la autenticidad del contenido, y el actor de cada evento es texto declarado por el analista, sin cuentas ni firmas.", "This report includes the metadata of each attachment, SHA-256 and custody log, but not the file contents. The hash lets you check that a file has not changed since it was added if the log itself is unaltered; it does not prove the origin or authenticity of the content, and the actor of each event is analyst-declared text, with no accounts or signatures."))}</p></section>')

    # --- Tasks -------------------------------------------------------------
    content.append(f'<section><h2>{esc(tr("Tareas", "Tasks"))} ({len(tasks)})</h2>')
    if tasks:
        content.append('<ul>' + "".join(
            f'<li><strong>{esc(row.get("title"))}</strong> · {esc(label(row.get("status")))}'
            + (f' · {esc(tr("Responsable", "Assignee"))}: {esc(row["assignee"])}' if row.get("assignee") else "")
            + (f' · {esc(tr("Vence", "Due"))}: {esc(row["due_date"])}' if row.get("due_date") else "")
            + (f' · {esc(tr("Completada", "Completed"))}: {esc(row["completed_at"])}' if row.get("completed_at") else "")
            + '</li>' for row in tasks) + '</ul>')
    else:
        content.append(f'<p class="muted">{esc(tr("Este expediente no tiene tareas.", "This case has no tasks."))}</p>')
    content.append(f'<p class="muted">{esc(tr("El responsable es texto declarado por el analista: no hay cuentas ni notificaciones.", "The assignee is analyst-declared text: there are no accounts or notifications."))}</p></section>')

    # --- Notes -------------------------------------------------------------
    content.append(f'<section><h2>{esc(tr("Notas", "Notes"))} ({len(notes)})</h2>')
    if notes:
        for row in notes:
            content.append(f'<p class="muted">{esc(row.get("created_at"))}</p>' + block(row.get("body")))
    else:
        content.append(f'<p class="muted">{esc(tr("Este expediente no tiene notas.", "This case has no notes."))}</p>')
    content.append('</section>')

    style = (
        "body{font:16px/1.6 system-ui,sans-serif;max-width:1000px;margin:40px auto;padding:0 24px;color:#192838}"
        "h1,h2,h3,h4{line-height:1.25}h2{border-bottom:2px solid #ccd5de;padding-bottom:6px;margin-top:36px}"
        ".tlp{font-weight:800;text-align:center;border:1.5px solid #000;padding:6px;margin:0 0 18px;letter-spacing:.06em}"
        ".eyebrow{font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#526071}"
        "article{border:1px solid #ccd5de;border-left:6px solid #8a97a5;border-radius:8px;margin:20px 0;padding:20px}"
        "article.finding-unverified{border-left-color:#b7791f;background:#fffaf0}"
        "article.finding-disputed{border-left-color:#b42318;background:#fff5f3}"
        "article.finding-corroborated{border-left-color:#1a7f4b}"
        ".badge{display:inline-block;border:1.5px solid currentColor;border-radius:999px;padding:0 10px;"
        "font-size:.82em;font-weight:700;vertical-align:middle;white-space:nowrap}"
        ".badge-unverified{color:#8a5a00;background:#fdf0d5}.badge-disputed{color:#8f1d12;background:#fde8e4}"
        ".badge-corroborated{color:#0f5c33;background:#e2f4e9}"
        ".alert{border:1.5px solid #b7791f;background:#fdf0d5;border-radius:8px;padding:12px 16px;font-weight:600}"
        ".meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px 20px}"
        ".meta dt{font-weight:700;color:#526071}.meta dd{margin:0;overflow-wrap:anywhere}"
        ".counts{display:flex;flex-wrap:wrap;gap:8px 24px;list-style:none;padding:0}"
        ".text,pre{white-space:pre-wrap;overflow-wrap:anywhere}pre{background:#f2f5f8;padding:12px;border-radius:6px}"
        ".muted{color:#526071}a{color:#065eaa}li{overflow-wrap:anywhere}.timeline li{margin-bottom:12px}"
        "@media print{@page{margin:18mm 15mm}body{margin:0;padding:0;max-width:none;font-size:11pt;color:#000}"
        "h2,h3,h4{break-after:avoid}article,li{break-inside:avoid-page}"
        ".badge,.alert,article{-webkit-print-color-adjust:exact;print-color-adjust:exact}"
        "a{color:#000;text-decoration:underline}a[href^='http']::after{content:' (' attr(href) ')';overflow-wrap:anywhere}"
        "pre{background:none;border:1px solid #999}}"
    )
    document = (
        '<!doctype html><html lang="' + language + '"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; '
        'style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">'
        '<meta name="classification" content="' + esc(level) + '">'
        '<title>' + esc(case.get("title")) + ' · CaseHunter · ' + esc(level)
        + '</title><style>' + style + '</style></head><body>'
        + "".join(content)
        + f'<p class="tlp" style="background:{bg};color:{fg}">{esc(level)}</p>'
        + '</body></html>'
    )
    return document.encode("utf-8")
