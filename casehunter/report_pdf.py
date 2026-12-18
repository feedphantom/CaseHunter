"""Professional PDF case report, generated locally with ReportLab.

Cover with TLP classification, contents, executive summary, findings and
entities with their verification state, timeline, a static rendering of
the evidence graph, recorded ATT&CK techniques, and an evidence annex
with attachment hashes, custody log and per-finding provenance.

Limits, stated in the report itself: attachment contents and local paths
are never embedded; evidence JSON is bounded per finding; the graph is a
static snapshot capped at 60 nodes (the interactive graph in the app
shows up to 240); ATT&CK techniques are only those recorded as technique
entities or exact technique IDs in finding entity values, with no
automatic attribution; unverified/disputed findings stay marked.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter

from reportlab.graphics.shapes import Circle, Drawing, Line, String
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, Spacer

from hunter_common import utc_now

from .graph import graph_data
from .interchange import timeline
from .report_template import (build_report_pdf, bullets, data_table, esc,
                              styles, warning_box)
from .tlp import normalize_tlp, tlp_guidance

_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.I)
_MAX_GRAPH_NODES = 60
_MAX_EVIDENCE_CHARS = 4000


def _validation(row) -> str:
    value = row.get("validation")
    return value if value in ("unverified", "corroborated", "disputed") \
        else "unverified"


def _mark(state: str, lang: str) -> str:
    return {
        "unverified": "(!) " + ("Sin verificar" if lang == "es"
                              else "Unverified"),
        "disputed": "(!) " + ("Cuestionado" if lang == "es" else "Disputed"),
        "corroborated": "(OK) " + ("Corroborado por analista" if lang == "es"
                                else "Analyst corroborated"),
    }[state]


def _graph_drawing(snapshot: dict, lang: str):
    """Static circular layout of the evidence graph (bounded)."""
    data = graph_data(snapshot, max_nodes=_MAX_GRAPH_NODES)
    nodes, edges = data["nodes"], data["edges"]
    size = 170 * mm
    drawing = Drawing(size, size * 0.72)
    if not nodes:
        return drawing, data
    cx, cy = size / 2, size * 0.36
    radius = min(size, size * 0.72) / 2 - 16 * mm
    positions = {}
    for index, node in enumerate(nodes):
        angle = 2 * math.pi * index / max(1, len(nodes))
        ring = radius if len(nodes) > 1 else 0
        positions[node["id"]] = (cx + ring * math.cos(angle),
                                 cy + ring * math.sin(angle) * 0.82)
    for edge in edges:
        if edge["source"] in positions and edge["target"] in positions:
            x1, y1 = positions[edge["source"]]
            x2, y2 = positions[edge["target"]]
            drawing.add(Line(x1, y1, x2, y2,
                             strokeColor=colors.HexColor("#718096"),
                             strokeWidth=0.7))
    for node in nodes:
        x, y = positions[node["id"]]
        fill = colors.HexColor("#3081C0" if node["kind"] == "entity"
                               else "#E69A36")
        drawing.add(Circle(x, y, 4.2, fillColor=fill,
                           strokeColor=colors.white, strokeWidth=0.8))
        label = str(node["label"])
        label = label[:26] + "…" if len(label) > 27 else label
        drawing.add(String(x + 6, y - 2.5, label, fontName="Helvetica",
                           fontSize=6.2,
                           fillColor=colors.HexColor("#162737")))
    return drawing, data


def export_pdf(snapshot: dict, language: str = "es",
               tlp: str | None = None,
               generated_at: str | None = None) -> bytes:
    """Build the PDF case report from a ``Store.snapshot`` dict."""
    lang = "es" if language == "es" else "en"
    level = normalize_tlp(tlp)
    generated = generated_at or utc_now()
    st = styles()

    def tr(es, en):
        return es if lang == "es" else en

    case = snapshot.get("case") or {}
    findings = snapshot.get("findings") or []
    entities = snapshot.get("entities") or []
    links = snapshot.get("links") or []
    notes = snapshot.get("notes") or []
    attachments = snapshot.get("attachments") or []
    counts = Counter(_validation(row) for row in findings)
    severities = Counter(str(row.get("severity") or "info")
                         for row in findings)

    # --- Executive summary -------------------------------------------------
    summary = []
    if counts["unverified"] or counts["disputed"]:
        summary.append(warning_box(esc(tr(
            f"Atención: {counts['unverified']} de {len(findings)} hallazgos "
            f"están sin verificar y {counts['disputed']} están cuestionados. "
            "Están marcados con (!) y no deben tratarse como hechos "
            "confirmados.",
            f"Caution: {counts['unverified']} of {len(findings)} findings "
            f"are unverified and {counts['disputed']} are disputed. They "
            "are marked with (!) and must not be treated as confirmed "
            "facts.")), st))
        summary.append(Spacer(1, 3 * mm))
    if case.get("description"):
        summary.append(esc(case["description"]))
    summary.append(data_table(
        [tr("Concepto", "Item"), tr("Valor", "Value")],
        [[esc(name), esc(value)] for name, value in (
            (tr("Estado", "Status"), case.get("status") or "—"),
            (tr("Prioridad", "Priority"), case.get("priority") or "—"),
            (tr("Etiquetas", "Tags"),
             ", ".join(case.get("tags") or []) or "—"),
            (tr("Creado", "Created"), case.get("created_at") or "—"),
            (tr("Actualizado", "Updated"), case.get("updated_at") or "—"),
            (tr("Hallazgos", "Findings"), len(findings)),
            (tr("Sin verificar", "Unverified"), counts["unverified"]),
            (tr("Corroborados por analista", "Analyst corroborated"),
             counts["corroborated"]),
            (tr("Cuestionados", "Disputed"), counts["disputed"]),
            (tr("Entidades", "Entities"), len(entities)),
            (tr("Vínculos", "Links"), len(links)),
            (tr("Notas", "Notes"), len(notes)),
            (tr("Adjuntos de evidencia", "Evidence attachments"),
             len(attachments)),
            (tr("Severidades", "Severities"),
             ", ".join(f"{k}: {v}" for k, v in sorted(severities.items()))
             or "—"),
            (tr("Clasificación", "Classification"), level),
        )], [55 * mm, 115 * mm], st))
    summary.append(Paragraph(esc(tr(
        "Las observaciones y relaciones no constituyen atribución "
        "automática. La confianza y la validación son valoraciones del "
        "analista. " + tlp_guidance(level, lang),
        "Observations and relations do not constitute automatic "
        "attribution. Confidence and validation are analyst assessments. "
        + tlp_guidance(level, lang))), st["muted"]))

    # --- Findings ----------------------------------------------------------
    finding_rows = [[
        esc(row.get("title")), esc(_mark(_validation(row), lang)),
        esc(row.get("severity") or "—"), esc(row.get("confidence") or "—"),
        esc(row.get("event_at") or row.get("observed_at") or "—"),
        esc(row.get("source") or "—"),
    ] for row in findings]
    findings_section = [data_table(
        [tr("Hallazgo", "Finding"), tr("Verificación", "Verification"),
         tr("Severidad", "Severity"), tr("Confianza", "Confidence"),
         tr("Fecha", "Date"), tr("Fuente", "Source")],
        finding_rows, [52 * mm, 32 * mm, 20 * mm, 20 * mm, 24 * mm,
                       22 * mm], st,
        empty_text=esc(tr("Sin hallazgos.", "No findings.")))]
    for row in findings:
        findings_section.append(Paragraph(
            f"<b>{esc(row.get('title'))}</b> — "
            f"{esc(_mark(_validation(row), lang))}", st["subsection"]))
        if row.get("summary"):
            findings_section.append(esc(row["summary"]))
        findings_section.append(Paragraph(esc(
            f"{tr('Entidades', 'Entities')}: "
            f"{', '.join(row.get('entity_values') or []) or '—'} · "
            f"{tr('Procedencia', 'Provenance')}: "
            f"{row.get('producer') or '—'} · "
            f"{row.get('external_id') or row.get('id') or '—'}"),
            st["muted"]))

    # --- Entities and links -------------------------------------------------
    entity_rows = [[esc(row.get("type")), esc(row.get("value")),
                    esc(row.get("label") or "—")] for row in entities]
    entities_section = [
        data_table([tr("Tipo", "Type"), tr("Valor", "Value"),
                    tr("Etiqueta", "Label")],
                   entity_rows, [35 * mm, 85 * mm, 50 * mm], st,
                   empty_text=esc(tr("Sin entidades.", "No entities."))),
        Paragraph(tr("Vínculos (anotaciones del analista)",
                     "Links (analyst annotations)"), st["subsection"]),
    ]
    if links:
        entities_section.append(bullets(
            [esc(f"{row.get('source_value')} → {row.get('relation')} → "
                 f"{row.get('target_value')}") for row in links],
            st["body"]))
    else:
        entities_section.append(Paragraph(
            esc(tr("Sin vínculos.", "No links.")), st["muted"]))
    entities_section.append(Paragraph(esc(tr(
        "Un vínculo no demuestra causalidad ni atribución.",
        "A link does not prove causation or attribution.")), st["muted"]))

    # --- Timeline ------------------------------------------------------------
    entries = list(reversed(timeline(
        {**snapshot, "findings": findings, "notes": notes}))) \
        if findings or notes else []
    by_id = {row.get("id"): row for row in findings}
    timeline_rows = []
    for row in entries:
        finding = by_id.get(row["id"]) if row["type"] != "note" else None
        mark = (" " + _mark(_validation(finding), lang)
                if finding and _validation(finding) != "corroborated"
                else "")
        timeline_rows.append([esc(row["date"]), esc(row["type"]),
                              esc(str(row["title"]) + mark),
                              esc(row.get("source") or "—")])
    timeline_section = [data_table(
        [tr("Fecha", "Date"), tr("Tipo", "Type"),
         tr("Contenido", "Content"), tr("Procedencia", "Provenance")],
        timeline_rows, [38 * mm, 24 * mm, 78 * mm, 30 * mm], st,
        empty_text=esc(tr("Sin entradas.", "No entries.")))]

    # --- Graph ----------------------------------------------------------------
    drawing, graph = _graph_drawing(snapshot, lang)
    graph_section = [
        Paragraph(esc(tr(
            "Azul: entidad; naranja: hallazgo. Las conexiones no demuestran "
            "atribución. Imagen estática generada en local.",
            "Blue: entity; orange: finding. Connections do not establish "
            "attribution. Static image generated locally.")), st["muted"]),
        drawing,
    ]
    if graph["limited"]:
        graph_section.append(warning_box(esc(tr(
            f"Grafo truncado: se muestran {len(graph['nodes'])} de "
            f"{graph['total']} nodos en el PDF. El grafo interactivo de la "
            "aplicación muestra hasta 240.",
            f"Graph truncated: {len(graph['nodes'])} of {graph['total']} "
            "nodes are shown in the PDF. The interactive graph in the app "
            "shows up to 240.")), st))

    # --- ATT&CK -----------------------------------------------------------------
    techniques: dict[str, dict] = {}
    for row in entities:
        if row.get("type") == "technique":
            techniques.setdefault(str(row.get("value") or "").upper(),
                                  {"label": row.get("label") or "",
                                   "findings": []})
    for row in findings:
        for value in row.get("entity_values") or []:
            if _TECHNIQUE.match(str(value).strip()):
                entry = techniques.setdefault(
                    str(value).strip().upper(), {"label": "", "findings": []})
                entry["findings"].append(row)
    technique_rows = []
    for technique, entry in sorted(techniques.items()):
        states = {_validation(row) for row in entry["findings"]}
        mark = _mark("corroborated" if states == {"corroborated"}
                     else "disputed" if "disputed" in states
                     else "unverified", lang) if entry["findings"] \
            else _mark("unverified", lang)
        technique_rows.append([
            esc(technique), esc(entry["label"] or "—"), esc(mark),
            esc(", ".join(str(row.get("title"))[:60]
                          for row in entry["findings"]) or "—")])
    attack_section = [
        Paragraph(esc(tr(
            "Solo técnicas registradas como entidades de tipo technique o "
            "como ID exacto (Txxxx) en los valores de entidad de un "
            "hallazgo. No se infiere ninguna técnica ni atribución.",
            "Only techniques recorded as technique entities or as an exact "
            "ID (Txxxx) in a finding's entity values. No technique or "
            "attribution is inferred.")), st["muted"]),
        data_table([tr("Técnica", "Technique"), tr("Etiqueta", "Label"),
                    tr("Verificación", "Verification"),
                    tr("Hallazgos", "Findings")],
                   technique_rows, [28 * mm, 42 * mm, 38 * mm, 62 * mm], st,
                   empty_text=esc(tr("Sin técnicas registradas.",
                                     "No recorded techniques."))),
    ]

    # --- Evidence annex ----------------------------------------------------------
    annex = [Paragraph(tr("Adjuntos de evidencia y cadena de custodia",
                          "Evidence attachments and chain of custody"),
                       st["subsection"])]
    if not attachments:
        annex.append(Paragraph(esc(tr(
            "Este expediente no tiene adjuntos de evidencia.",
            "This case has no evidence attachments.")), st["muted"]))
    for row in attachments:
        annex.append(Paragraph(f"<b>{esc(row.get('filename'))}</b>",
                               st["body"]))
        annex.append(data_table(
            [tr("Campo", "Field"), tr("Valor", "Value")],
            [[esc(name), esc(value)] for name, value in (
                ("SHA-256", row.get("sha256") or "—"),
                (tr("Tamaño (bytes)", "Size (bytes)"),
                 row.get("size_bytes")),
                (tr("Tipo declarado", "Declared type"),
                 row.get("content_type") or "—"),
                (tr("Fuente", "Source"), row.get("source") or "—"),
                (tr("Recogido por", "Collected by"),
                 row.get("collected_by") or "—"),
                (tr("Recogido en", "Collected at"),
                 row.get("collected_at") or "—"),
                (tr("Hallazgo vinculado", "Linked finding"),
                 row.get("finding_id") or "—"),
            )], [45 * mm, 125 * mm], st))
        events = row.get("custody_events") or []
        annex.append(Paragraph(esc(tr(
            f"Registro de cadena de custodia ({len(events)})",
            f"Chain-of-custody log ({len(events)})")), st["small"]))
        if events:
            annex.append(bullets([esc(
                f"{event.get('created_at')} · {event.get('event_type')}"
                + (f" · {event['actor']}" if event.get("actor") else "")
                + f" · event_hash: {event.get('event_hash')}"
                + f" · prev_hash: {event.get('prev_hash')}")
                for event in events], st["small"]))
    annex.append(Paragraph(esc(tr(
        "El anexo incluye metadatos, SHA-256 y registro de custodia, pero "
        "no el contenido de los ficheros ni rutas locales. El hash permite "
        "comprobar que un fichero no ha cambiado desde que se añadió si el "
        "registro no ha sido alterado; no demuestra origen ni autenticidad.",
        "The annex includes metadata, SHA-256 and the custody log, but not "
        "file contents or local paths. The hash lets you check that a file "
        "has not changed since it was added if the log itself is "
        "unaltered; it does not prove origin or authenticity.")),
        st["muted"]))
    annex.append(Paragraph(tr("Evidencia y procedencia por hallazgo",
                              "Per-finding evidence and provenance"),
                           st["subsection"]))
    for row in findings:
        evidence = json.dumps(row.get("evidence") or {},
                              ensure_ascii=False, indent=2, default=str)
        truncated = len(evidence) > _MAX_EVIDENCE_CHARS
        if truncated:
            evidence = evidence[:_MAX_EVIDENCE_CHARS]
        annex.append(Paragraph(
            f"<b>{esc(row.get('title'))}</b> — "
            f"{esc(_mark(_validation(row), lang))}<br/>"
            f"{esc(tr('Fuente', 'Source'))}: {esc(row.get('source') or '—')}"
            f" · {esc(row.get('source_url') or '')}<br/>"
            f"{esc(tr('Procedencia', 'Provenance'))}: "
            f"{esc(row.get('producer') or '—')} · "
            f"{esc(row.get('external_id') or row.get('id') or '—')}",
            st["small"]))
        annex.append(Paragraph(esc(evidence).replace("\n", "<br/>")
                               .replace(" ", "&nbsp;"), st["code"]))
        if truncated:
            annex.append(Paragraph(esc(tr(
                f"Evidencia truncada a {_MAX_EVIDENCE_CHARS} caracteres en "
                "el PDF; el bundle JSON conserva el registro completo.",
                f"Evidence truncated to {_MAX_EVIDENCE_CHARS} characters "
                "in the PDF; the JSON bundle keeps the full record.")),
                st["muted"]))

    notes_section = []
    if notes:
        for row in notes:
            notes_section.append(Paragraph(
                f"{esc(row.get('created_at'))}<br/>{esc(row.get('body'))}",
                st["body"]))
    else:
        notes_section.append(Paragraph(
            esc(tr("Sin notas.", "No notes.")), st["muted"]))

    limitations = [bullets([esc(text) for text in (
        tr("Informe generado en local; no se ha descargado ninguna URL "
           "para generarlo.",
           "Report generated locally; no URL was downloaded to build it."),
        tr("Lo marcado (!) está sin verificar o cuestionado y no debe "
           "tratarse como hecho confirmado.",
           "Items marked (!) are unverified or disputed and must not be "
           "treated as confirmed facts."),
        tr("Sin atribución automática: entidades, vínculos y técnicas son "
           "observaciones y anotaciones del analista.",
           "No automatic attribution: entities, links and techniques are "
           "analyst observations and annotations."),
        tr("La clasificación TLP es una instrucción de compartición, no "
           "un control técnico: el fichero no va cifrado.",
           "The TLP classification is a sharing instruction, not a "
           "technical control: the file is not encrypted."),
    )], st["body"])]

    return build_report_pdf(
        tool="CaseHunter",
        title=str(case.get("title") or tr("Informe de caso", "Case report")),
        subtitle=tr("Informe de caso", "Case report"),
        subject=tr("Informe de caso CaseHunter", "CaseHunter case report"),
        language=lang, tlp=level, generated_at=generated,
        meta_rows=((tr("Estado", "Status"), case.get("status") or "—"),
                   (tr("Prioridad", "Priority"),
                    case.get("priority") or "—")),
        sections=(
            (tr("Resumen ejecutivo", "Executive summary"), summary),
            (tr("Hallazgos", "Findings"), findings_section),
            (tr("Entidades y vínculos", "Entities and links"),
             entities_section),
            (tr("Línea temporal", "Timeline"), timeline_section),
            (tr("Grafo de evidencia", "Evidence graph"), graph_section),
            (tr("Técnicas ATT&CK registradas",
                "Recorded ATT&CK techniques"), attack_section),
            (tr("Notas", "Notes"), notes_section),
            (tr("Anexo de evidencia", "Evidence annex"), annex),
            (tr("Limitaciones", "Limitations"), limitations),
        ))
