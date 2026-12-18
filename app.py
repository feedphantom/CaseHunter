"""CaseHunter: a local, offline-first case workspace."""

from __future__ import annotations

import csv
import json
import math
import sqlite3

import streamlit as st

from casehunter.cti_import import parse_cti_import
from casehunter.graph import render_graph
from casehunter.inbox import index_cases, process_inbox
from casehunter.interchange import (
    MAX_UPLOAD,
    export_bundle,
    export_csv,
    export_html,
    mapped_bundle,
    read_legacy,
    timeline,
)
from casehunter.navigator_misp_export import export_misp, export_navigator_layer
from casehunter.report_pdf import export_pdf
from casehunter.stix_export import export_stix
from casehunter.storage import (
    CONFIDENCES,
    ENTITY_TYPES,
    MANUAL_CUSTODY_EVENT_TYPES,
    MAX_ATTACHMENT_BYTES,
    PRIORITIES,
    SEVERITIES,
    STATUSES,
    TASK_STATUSES,
    VALIDATIONS,
    Store,
    data_path,
)
from casehunter.tlp import DEFAULT_TLP, TLP_LEVELS
from hunter_common import load_bundle, render_brand_footer, safe_web_url, setup_page, t, utc_now
from hunter_osint import render_enrichment
from ui_states import (EXPORT_SHORTCUT, empty_state, error_state,
                       render_ui_preferences, table_row_height)


def sync_workspace(store, *, reindex=True):
    """The local bridge is optional until the suite launcher installs it."""
    try:
        result = process_inbox(store)
        if reindex:
            index_cases(store)
        return result
    except ImportError:
        return {'delivered': 0, 'added': 0, 'skipped': 0, 'errors': []}
    except (ValueError, OSError, sqlite3.Error) as error:
        st.sidebar.warning(t('No se pudo sincronizar el inbox o índice local: ', 'Local inbox or index sync failed: ') + str(error))
        return {'delivered': 0, 'added': 0, 'skipped': 0, 'errors': []}


@st.fragment(run_every='5s')
def poll_inbox(store):
    result = sync_workspace(store, reindex=False)
    if result['delivered']:
        st.session_state['flash'] = t(f"Inbox: {result['added']} hallazgos nuevos, {result['skipped']} duplicados.", f"Inbox: {result['added']} new findings, {result['skipped']} duplicates.")
        st.rerun()
    if result['errors']:
        st.warning(t('Envíos retenidos con error: ', 'Deliveries retained with errors: ') + '; '.join(item['detail'] for item in result['errors']))


def label(value: str) -> str:
    values = {
        "open": ("Abierto", "Open"), "in_progress": ("En curso", "In progress"), "closed": ("Cerrado", "Closed"),
        "info": ("Informativo", "Informational"), "low": ("Bajo", "Low"), "medium": ("Medio", "Medium"), "high": ("Alto", "High"), "critical": ("Crítico", "Critical"),
        "unknown": ("Sin valorar", "Unassessed"), "unverified": ("Sin verificar", "Unverified"), "corroborated": ("Corroborado por analista", "Analyst corroborated"), "disputed": ("Cuestionado", "Disputed"),
        "domain": ("Dominio", "Domain"), "ip": ("Dirección IP", "IP address"), "organization": ("Organización", "Organization"), "actor": ("Actor", "Actor"), "url": ("URL", "URL"), "hash": ("Hash", "Hash"), "hash_md5": ("Hash MD5", "MD5 hash"), "hash_sha1": ("Hash SHA-1", "SHA-1 hash"), "hash_sha256": ("Hash SHA-256", "SHA-256 hash"), "registry_key": ("Clave de registro", "Registry key"), "mutex": ("Mutex", "Mutex"),
        "keyword": ("Palabra clave", "Keyword"), "cve": ("CVE", "CVE"), "product": ("Producto", "Product"), "technique": ("Técnica", "Technique"), "other": ("Otro", "Other"),
        "threat-actor": ("Actor de amenaza (etiqueta de fuente)", "Threat actor (source label)"), "malware": ("Malware (etiqueta de fuente)", "Malware (source label)"), "email": ("Correo electrónico", "Email"), "username": ("Nombre de usuario", "Username"),
        "event_at": ("Fecha del evento", "Event time"), "observed_at": ("Fecha de observación", "Observation time"), "note": ("Nota", "Note"),
        "entity": ("Entidad añadida", "Entity added"), "attachment": ("Adjunto de evidencia", "Evidence attachment"),
        "custody": ("Evento de custodia", "Custody event"), "task": ("Tarea creada", "Task created"),
        "task_due": ("Tarea vence", "Task due"), "task_done": ("Tarea completada", "Task completed"),
        "todo": ("Pendiente", "To do"), "doing": ("En curso", "Doing"),
        "blocked": ("Bloqueada", "Blocked"), "done": ("Hecha", "Done"),
        "added": ("Añadido al expediente", "Added to case"), "verified": ("Verificado (SHA-256 coincide)", "Verified (SHA-256 matches)"),
        "verification_failed": ("Verificación fallida", "Verification failed"), "accessed": ("Acceso", "Access"),
        "exported": ("Exportado / descargado", "Exported / downloaded"), "transferred": ("Transferencia", "Transfer"),
    }
    return t(*values[value]) if value in values else value


def fail(error):
    st.error(t("No se ha guardado el cambio. ", "The change was not saved. ") + str(error))


def done(message, case_id=None, reset=False):
    st.session_state["flash"] = message
    if case_id:
        st.session_state["pending_case"] = case_id
    if reset:
        st.session_state["selection_reset"] = True
    st.rerun()


def split_values(value):
    return list(dict.fromkeys(part.strip() for part in value.split(",") if part.strip()))


def finding_form(store, case_id):
    with st.expander(t("Añadir hallazgo manual", "Add a manual finding")):
        st.caption(t("Separa la evidencia, la severidad y tu valoración. No se realiza atribución ni validación automática.", "Keep evidence, severity and your assessment separate. No automatic attribution or validation is performed."))
        with st.form("manual_finding_" + case_id, clear_on_submit=True):
            title = st.text_input(t("Título del hallazgo", "Finding title"), max_chars=500)
            summary = st.text_area(t("Descripción / observación", "Description / observation"))
            left, right = st.columns(2)
            source = left.text_input(t("Nombre de la fuente", "Source name"))
            source_url = right.text_input(t("URL de la fuente (opcional, http/https)", "Source URL (optional, http/https)"))
            left, right = st.columns(2)
            observed = left.text_input(t("Observado en · ISO 8601 con zona horaria", "Observed at · ISO 8601 with timezone"), value=utc_now())
            event = right.text_input(t("Evento en · opcional, ISO 8601 con zona horaria", "Event at · optional, ISO 8601 with timezone"), placeholder="2026-01-15T10:00:00+00:00")
            a, b, c = st.columns(3)
            severity = a.selectbox(t("Severidad", "Severity"), SEVERITIES, format_func=label)
            confidence = b.selectbox(t("Confianza del analista", "Analyst confidence"), CONFIDENCES, format_func=label)
            validation = c.selectbox(t("Estado de validación", "Validation status"), VALIDATIONS, format_func=label)
            kind = st.text_input(t("Tipo de hallazgo", "Finding kind"), value="manual")
            entities = st.text_input(t("Valores de entidades, separados por punto y coma", "Entity values, separated by semicolons"))
            evidence_text = st.text_area(t("Evidencia estructurada · objeto JSON", "Structured evidence · JSON object"), value="{}", height=100)
            if st.form_submit_button(t("Guardar hallazgo", "Save finding"), type="primary"):
                try:
                    evidence = json.loads(evidence_text)
                    store.add_finding(case_id, title=title, summary=summary, source=source, source_url=source_url, observed_at=observed, event_at=event, entity_values=[x.strip() for x in entities.split(";") if x.strip()], severity=severity, confidence=confidence, validation=validation, kind=kind, evidence=evidence)
                    done(t("Hallazgo guardado.", "Finding saved."))
                except (ValueError, TypeError, sqlite3.Error) as error:
                    fail(error)


def findings_view(store, case_id):
    finding_form(store, case_id)
    a, b, c = st.columns([2, 1, 1])
    search = a.text_input(t("Buscar en hallazgos", "Search findings"), key="finding_search_" + case_id)
    severity = b.selectbox(t("Filtrar severidad", "Filter severity"), [""] + list(SEVERITIES), format_func=lambda value: label(value) if value else t("Todas", "All"))
    validation = c.selectbox(t("Filtrar validación", "Filter validation"), [""] + list(VALIDATIONS), format_func=lambda value: label(value) if value else t("Todos", "All"))
    rows = store.list_findings(case_id, search, severity, validation)
    st.caption(t(f"{len(rows)} hallazgos coincidentes", f"{len(rows)} matching findings"))
    if not rows:
        empty_state(filtered=True)
        return
    st.dataframe([{t("Título", "Title"): row["title"], t("Severidad", "Severity"): label(row["severity"]), t("Validación", "Validation"): label(row["validation"]), t("Procedencia", "Provenance"): row["producer"], "observed_at": row["observed_at"], "event_at": row["event_at"]} for row in rows], hide_index=True, width="stretch", row_height=table_row_height(), alt=t("Tabla de hallazgos del expediente", "Case findings table"))
    pages = math.ceil(len(rows) / 10)
    page = st.selectbox(t("Página de detalles", "Details page"), list(range(1, pages + 1)), key="finding_page_" + case_id)
    for row in rows[(page - 1) * 10:page * 10]:
        with st.expander(row["title"]):
            st.text(row["summary"])
            st.caption(t("Fuente", "Source") + ": " + row["source"])
            if safe_web_url(row["source_url"]):
                st.link_button(t("Abrir fuente", "Open source"), safe_web_url(row["source_url"]))
            st.text("event_at: " + (row["event_at"] or "—") + "\nobserved_at: " + row["observed_at"])
            st.text(t("Entidades: ", "Entities: ") + "; ".join(row["entity_values"]))
            st.caption(t("Procedencia: ", "Provenance: ") + row["producer"] + " · " + (row["external_id"] or row["id"]))
            if row["imported_at"]:
                st.caption(t("Importado en: ", "Imported at: ") + row["imported_at"])
            st.json(row["evidence"], expanded=False)
            with st.form("review_" + row["id"]):
                a, b = st.columns(2)
                confidence = a.selectbox(t("Confianza", "Confidence"), CONFIDENCES, index=CONFIDENCES.index(row["confidence"]), format_func=label)
                validation = b.selectbox(t("Validación", "Validation"), VALIDATIONS, index=VALIDATIONS.index(row["validation"]), format_func=label)
                if st.form_submit_button(t("Guardar valoración", "Save assessment")):
                    try:
                        store.update_finding_review(case_id, row["id"], confidence, validation)
                        done(t("Valoración guardada.", "Assessment saved."))
                    except (ValueError, sqlite3.Error) as error:
                        fail(error)


def evidence_view(store, case_id):
    st.caption(t(
        "Los ficheros se guardan localmente junto a la base de datos, sin cifrar, y nunca se ejecutan, se previsualizan ni se envían a ningún servicio. Al añadirlos se calcula su SHA-256 y se abre un registro de cadena de custodia encadenado por hash. El hash detecta cambios desde que se añadió el fichero si el registro no se ha alterado; no demuestra el origen ni la autenticidad del contenido. El actor de cada evento es texto que declaras tú: no hay cuentas ni firmas.",
        "Files are stored locally next to the database, unencrypted, and are never executed, previewed or sent to any service. Adding one records its SHA-256 and opens a hash-chained custody log. The hash detects changes since the file was added if the log itself is unaltered; it does not prove the origin or authenticity of the content. Each event's actor is text you declare: there are no accounts or signatures."))
    actor = st.text_input(t("Tu nombre para el registro de custodia", "Your name for the custody log"), key="evidence_actor_" + case_id, max_chars=500)
    findings = store.list_findings(case_id)
    finding_names = {"": t("Sin hallazgo vinculado", "No linked finding")}
    finding_names.update({row["id"]: row["title"] for row in findings})
    with st.expander(t("Añadir adjunto de evidencia", "Add evidence attachment")):
        with st.form("attachment_" + case_id, clear_on_submit=True):
            upload = st.file_uploader(t(f"Fichero de evidencia · máximo {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MiB", f"Evidence file · maximum {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MiB"), key="attachment_upload_" + case_id)
            description = st.text_area(t("Descripción", "Description"))
            a, b = st.columns(2)
            source = a.text_input(t("Fuente / origen declarado", "Declared source / origin"))
            collected_by = b.text_input(t("Recogido por", "Collected by"), value=actor)
            a, b = st.columns(2)
            collected_at = a.text_input(t("Recogido en · opcional, ISO 8601 con zona horaria", "Collected at · optional, ISO 8601 with timezone"), placeholder="2026-01-15T10:00:00+00:00")
            finding_id = b.selectbox(t("Hallazgo vinculado (opcional)", "Linked finding (optional)"), list(finding_names), format_func=finding_names.get)
            if st.form_submit_button(t("Guardar adjunto y registrar custodia", "Save attachment and open custody log"), type="primary"):
                try:
                    if upload is None:
                        raise ValueError(t("Selecciona un fichero.", "Select a file."))
                    store.add_attachment(case_id, upload.name, upload.getvalue(), description=description,
                                         source=source, collected_by=collected_by, collected_at=collected_at,
                                         finding_id=finding_id or None, content_type=upload.type or "")
                    done(t("Adjunto guardado con su SHA-256 y registro de custodia.", "Attachment saved with its SHA-256 and custody log."))
                except (ValueError, OSError, sqlite3.Error) as error:
                    fail(error)
    attachments = store.list_attachments(case_id)
    st.caption(t(f"{len(attachments)} adjuntos de evidencia", f"{len(attachments)} evidence attachments"))
    if not attachments:
        empty_state(t("Este expediente todavía no tiene adjuntos de evidencia.", "This case has no evidence attachments yet."))
        return
    st.dataframe([{t("Fichero", "File"): row["filename"], t("Bytes", "Bytes"): row["size_bytes"],
                   "SHA-256": row["sha256"][:16] + "…", t("Añadido", "Added"): row["created_at"]} for row in attachments],
                 hide_index=True, width="stretch")
    for row in attachments:
        with st.expander(row["filename"]):
            if row["description"]:
                st.text(row["description"])
            st.caption(t("Fuente declarada: ", "Declared source: ") + (row["source"] or "—")
                       + " · " + t("Recogido por: ", "Collected by: ") + (row["collected_by"] or "—")
                       + " · " + t("Recogido en: ", "Collected at: ") + (row["collected_at"] or "—"))
            st.caption(t("Añadido: ", "Added: ") + row["created_at"] + " · " + t("Tipo declarado: ", "Declared type: ") + row["content_type"]
                       + " · " + str(row["size_bytes"]) + " bytes")
            if row["finding_id"]:
                st.caption(t("Hallazgo vinculado: ", "Linked finding: ") + finding_names.get(row["finding_id"], row["finding_id"]))
            st.code("SHA-256: " + row["sha256"], language=None)
            a, b = st.columns(2)
            if a.button(t("Verificar SHA-256 y cadena de custodia", "Verify SHA-256 and custody chain"), key="verify_" + row["id"]):
                try:
                    result = store.verify_attachment(case_id, row["id"], actor)
                    if result["ok"] and result["chain_ok"]:
                        done(t("Verificación correcta: el fichero coincide con el SHA-256 registrado y la cadena de custodia es íntegra.", "Verification passed: the file matches the recorded SHA-256 and the custody chain is intact."))
                    else:
                        st.session_state["flash_error"] = t("Verificación fallida: ", "Verification failed: ") + (
                            t("el fichero almacenado no existe.", "the stored file is missing.") if result["missing"] else
                            t(f"SHA-256 actual {result['actual_sha256']}.", f"actual SHA-256 {result['actual_sha256']}.")) + (
                            "" if result["chain_ok"] else t(" La cadena de custodia tampoco verifica.", " The custody chain does not verify either."))
                        st.rerun()
                except (ValueError, OSError, sqlite3.Error) as error:
                    fail(error)
            # Only read the bytes when the analyst asks for the download,
            # so listing a case does not load every attachment into memory.
            if not b.toggle(t("Preparar descarga", "Prepare download"), key="prepare_" + row["id"]):
                content = None
            else:
                try:
                    content = store.read_attachment(case_id, row["id"])
                except (ValueError, OSError) as error:
                    content = None
                    b.error(t("No se puede descargar: ", "Cannot download: ") + str(error))
            if content is not None:
                def record_download(attachment_id=row["id"]):
                    # Runs on click; a failed log entry must not block the download.
                    try:
                        store.log_custody_event(case_id, attachment_id, "exported",
                                                st.session_state.get("evidence_actor_" + case_id, "").strip() or "unknown",
                                                "Downloaded from CaseHunter.")
                    except (ValueError, sqlite3.Error):
                        pass
                b.download_button(t("Descargar fichero (registra exportación)", "Download file (logs an export)"),
                                  content, file_name=row["filename"], mime="application/octet-stream",
                                  key="download_" + row["id"], on_click=record_download)
            events = store.list_custody_events(case_id, row["id"])
            st.markdown("**" + t("Registro de cadena de custodia", "Chain-of-custody log") + f" ({len(events)})**")
            for event in events:
                st.caption(event["created_at"] + " · " + label(event["event_type"])
                           + (" · " + event["actor"] if event["actor"] else ""))
                if event["note"]:
                    st.text(event["note"])
                st.caption("event_hash: " + event["event_hash"][:16] + "… · prev_hash: " + event["prev_hash"][:16] + "…")
            with st.form("custody_" + row["id"], clear_on_submit=True):
                a, b = st.columns(2)
                event_type = a.selectbox(t("Evento de custodia", "Custody event"), MANUAL_CUSTODY_EVENT_TYPES, format_func=label)
                event_actor = b.text_input(t("Actor (obligatorio)", "Actor (required)"), value=actor)
                note = st.text_area(t("Nota (obligatoria en transferencias: destinatario y motivo)", "Note (required for transfers: recipient and reason)"))
                if st.form_submit_button(t("Registrar evento de custodia", "Record custody event")):
                    try:
                        store.log_custody_event(case_id, row["id"], event_type, event_actor, note)
                        done(t("Evento de custodia registrado.", "Custody event recorded."))
                    except (ValueError, sqlite3.Error) as error:
                        fail(error)


def entities_view(store, case_id):
    st.caption(t("Un vínculo representa una anotación del analista; no demuestra causalidad ni atribución.", "A link is an analyst annotation; it does not prove causation or attribution."))
    with st.expander(t('Grafo interactivo de entidades, vínculos y hallazgos', 'Interactive graph of entities, links and findings'), expanded=True):
        import streamlit.components.v1 as components
        query = st.text_input(t('Buscar en todo el grafo (incluye vecinos directos)', 'Search the complete graph (includes direct neighbors)'), key='graph_query_' + case_id)
        components.html(render_graph(store.snapshot(case_id), st.session_state.get('ui_language', 'es'), query=query), height=680, scrolling=True)
    values = [row['value'] for row in store.list_entities(case_id)]
    values.extend(value for row in store.list_findings(case_id) for value in row['entity_values'])
    render_enrichment(values, key='case_osint_' + case_id, language=st.session_state.get('ui_language', 'es'), store=store, case_id=case_id)
    with st.form("entity_" + case_id, clear_on_submit=True):
        a, b, c = st.columns([1, 2, 2])
        entity_type = a.selectbox(t("Tipo de entidad", "Entity type"), ENTITY_TYPES, format_func=label)
        value = b.text_input(t("Valor", "Value"))
        entity_label = c.text_input(t("Etiqueta / contexto", "Label / context"))
        if st.form_submit_button(t("Añadir entidad", "Add entity")):
            try:
                store.add_entity(case_id, entity_type, value, entity_label)
                done(t("Entidad guardada; los duplicados se conservan una sola vez.", "Entity saved; duplicates are stored once."))
            except (ValueError, sqlite3.Error) as error:
                fail(error)
    entities = store.list_entities(case_id)
    if entities:
        st.dataframe([{t("Tipo", "Type"): label(row["type"]), t("Valor", "Value"): row["value"], t("Contexto", "Context"): row["label"]} for row in entities], hide_index=True, width="stretch")
    else:
        st.info(t("Añade las entidades relevantes para este expediente.", "Add the entities relevant to this case."))
    if len(entities) >= 2:
        names = {row["id"]: row["value"] + " (" + label(row["type"]) + ")" for row in entities}
        with st.form("link_" + case_id, clear_on_submit=True):
            a, b = st.columns(2)
            source = a.selectbox(t("Entidad de origen", "Source entity"), list(names), format_func=names.get)
            target = b.selectbox(t("Entidad de destino", "Target entity"), list(names), index=1, format_func=names.get)
            relation = st.text_input(t("Relación y justificación", "Relationship and rationale"))
            if st.form_submit_button(t("Guardar vínculo", "Save link")):
                try:
                    store.add_link(case_id, source, target, relation)
                    done(t("Vínculo guardado.", "Link saved."))
                except (ValueError, sqlite3.Error) as error:
                    fail(error)
    links = store.list_links(case_id)
    if links:
        st.dataframe([{t("Origen", "Source"): row["source_value"], t("Relación", "Relationship"): row["relation"], t("Destino", "Target"): row["target_value"]} for row in links], hide_index=True, width="stretch")


def notes_view(store, case_id):
    with st.form("note_" + case_id, clear_on_submit=True):
        body = st.text_area(t("Nueva nota del analista", "New analyst note"), height=140)
        if st.form_submit_button(t("Guardar nota fechada", "Save dated note"), type="primary"):
            try:
                store.add_note(case_id, body)
                done(t("Nota guardada.", "Note saved."))
            except (ValueError, sqlite3.Error) as error:
                fail(error)
    notes = store.list_notes(case_id)
    if not notes:
        st.info(t("Todavía no hay notas.", "There are no notes yet."))
    for row in notes:
        st.caption(row["created_at"])
        st.text(row["body"])
        st.divider()


def tasks_view(store, case_id):
    st.caption(t(
        "Checklist local del expediente: responsable (texto declarado, sin "
        "cuentas ni notificaciones), estado, prioridad y fecha de "
        "vencimiento. Las tareas aparecen también en la cronología.",
        "Local case checklist: assignee (declared text, no accounts or "
        "notifications), status, priority and due date. Tasks also appear "
        "on the timeline."))
    with st.form("new_task_" + case_id, clear_on_submit=True):
        title = st.text_input(t("Nueva tarea", "New task"), max_chars=500)
        a, b, c, d = st.columns(4)
        assignee = a.text_input(t("Responsable", "Assignee"), max_chars=200)
        status = b.selectbox(t("Estado", "Status"), TASK_STATUSES,
                             format_func=label)
        priority = c.selectbox(t("Prioridad", "Priority"), PRIORITIES,
                               index=1, format_func=label)
        due = d.date_input(t("Vencimiento (opcional)",
                             "Due date (optional)"), value=None)
        if st.form_submit_button(t("Añadir tarea", "Add task"),
                                 type="primary"):
            try:
                store.add_task(case_id, title, assignee, status, priority,
                               due.isoformat() if due else "")
                done(t("Tarea añadida.", "Task added."))
            except (ValueError, sqlite3.Error) as error:
                fail(error)
    tasks = store.list_tasks(case_id)
    if not tasks:
        st.info(t("Todavía no hay tareas en este expediente.",
                  "No tasks in this case yet."))
        return
    open_tasks = [row for row in tasks if row["status"] != "done"]
    a, b = st.columns(2)
    a.metric(t("Tareas abiertas", "Open tasks"), len(open_tasks))
    b.metric(t("Completadas", "Completed"), len(tasks) - len(open_tasks))
    st.dataframe(
        [{t("Tarea", "Task"): row["title"],
          t("Responsable", "Assignee"): row["assignee"] or "—",
          t("Estado", "Status"): label(row["status"]),
          t("Prioridad", "Priority"): label(row["priority"]),
          t("Vence", "Due"): row["due_date"] or "—",
          t("Completada", "Completed"): row["completed_at"] or "—"}
         for row in tasks],
        hide_index=True, width="stretch")
    by_id = {row["id"]: row for row in tasks}
    selected = st.selectbox(
        t("Editar tarea", "Edit task"), list(by_id),
        format_func=lambda value: by_id[value]["title"],
        key="task_selector_" + case_id)
    row = by_id[selected]
    with st.form("edit_task_" + selected):
        title = st.text_input(t("Título", "Title"), value=row["title"],
                              max_chars=500)
        a, b, c, d = st.columns(4)
        assignee = a.text_input(t("Responsable", "Assignee"),
                                value=row["assignee"], max_chars=200)
        status = b.selectbox(t("Estado", "Status"), TASK_STATUSES,
                             index=TASK_STATUSES.index(row["status"]),
                             format_func=label)
        priority = c.selectbox(t("Prioridad", "Priority"), PRIORITIES,
                               index=PRIORITIES.index(row["priority"]),
                               format_func=label)
        from datetime import date as _date
        due = d.date_input(
            t("Vencimiento (opcional)", "Due date (optional)"),
            value=_date.fromisoformat(row["due_date"])
            if row["due_date"] else None)
        if st.form_submit_button(t("Guardar tarea", "Save task"),
                                 type="primary"):
            try:
                store.update_task(case_id, selected, title=title,
                                  assignee=assignee, status=status,
                                  priority=priority,
                                  due_date=due.isoformat() if due else "")
                done(t("Tarea actualizada.", "Task updated."))
            except (ValueError, sqlite3.Error) as error:
                fail(error)
    if st.button(t("Eliminar tarea seleccionada",
                   "Delete selected task"), key="delete_task_" + case_id):
        try:
            store.delete_task(case_id, selected)
            done(t("Tarea eliminada.", "Task deleted."))
        except (ValueError, sqlite3.Error) as error:
            fail(error)


def import_view(store, case_id):
    st.caption(t("Nada se importa hasta pulsar el botón de confirmación. Los ficheros se leen localmente y no se descargan sus URLs.", "Nothing is imported until you press the confirmation button. Files are read locally and their URLs are not downloaded."))
    mode = st.radio(t("Formato de entrada", "Input format"), ["bundle", "cti", "legacy"], format_func=lambda value: "hunter.bundle/v1" if value == "bundle" else "STIX 2.1 / MISP" if value == "cti" else t("JSON/CSV de APTHunter, InfoHunter u otra fuente · mapeo explícito", "APTHunter, InfoHunter or other JSON/CSV · explicit mapping"))
    upload = st.file_uploader(t("Archivo JSON o CSV · máximo 10 MB", "JSON or CSV file · maximum 10 MB"), type=["json"] if mode in ("bundle", "cti") else ["json", "csv"], key="upload_" + mode + case_id)
    if upload is None:
        return
    raw = upload.getvalue()
    if len(raw) > MAX_UPLOAD:
        st.error(t("El archivo supera 10 MB.", "The file exceeds 10 MB."))
        return
    try:
        if mode == "bundle":
            bundle = load_bundle(raw)
        elif mode == "cti":
            st.info(t("STIX 2.1 y MISP de terceros entran siempre sin verificar y con confianza sin valorar, diga lo que diga el archivo (confianza STIX, to_ids o distribución MISP solo quedan como procedencia). Se redactan rutas locales y valores con pinta de credencial, no se descargan URLs ni se importan adjuntos MISP, y las relaciones STIX no se recrean como vínculos del expediente.", "Third-party STIX 2.1 and MISP always enter unverified with unassessed confidence, whatever the file claims (STIX confidence, MISP to_ids or distribution are kept only as provenance). Local paths and credential-looking values are redacted, URLs are not downloaded, MISP attachments are not imported, and STIX relationships are not recreated as case links."))
            imported = parse_cti_import(raw, upload.name)
            bundle = imported["bundle"]
            stats = imported["stats"]
            st.caption(t(f"Formato detectado: {imported['format']} · {stats['objects']} objetos/atributos · {stats['redactions']} redacciones · omitidos: {stats['skipped'] or 'ninguno'}", f"Detected format: {imported['format']} · {stats['objects']} objects/attributes · {stats['redactions']} redactions · skipped: {stats['skipped'] or 'none'}"))
            for warning in imported["warnings"]:
                st.warning(warning)
        else:
            st.info(t("No se presupone que los formatos anteriores de APTHunter o InfoHunter compartan un contrato. Selecciona las columnas y revisa la vista previa.", "Previous APTHunter or InfoHunter exports are not assumed to share a contract. Select columns and review the preview."))
            extension = upload.name.rsplit(".", 1)[-1].lower()
            record_key = ""
            if extension == "json":
                root = json.loads(raw.decode("utf-8-sig"))
                if isinstance(root, dict):
                    keys = [key for key, value in root.items() if isinstance(value, list)]
                    if not keys:
                        raise ValueError(t("El objeto JSON no tiene ninguna lista de registros.", "The JSON object has no record arrays."))
                    record_key = st.selectbox(t("Clave que contiene los registros", "Key containing records"), keys)
            rows = read_legacy(raw, extension, record_key)
            if not rows:
                st.info(t("El archivo no contiene registros.", "The file contains no records."))
                return
            columns = sorted({str(key) for row in rows for key in row})
            st.dataframe(rows[:10], hide_index=True, width="stretch")
            preset = st.selectbox(t("Plantilla de columnas (revisable)", "Column preset (reviewable)"), ["generic", "APTHunter", "InfoHunter"], format_func=lambda value: t("Genérica", "Generic") if value == "generic" else value)
            producer = st.text_input(t("Procedencia para esta importación", "Producer for this import"), value=preset if preset != "generic" else "legacy/" + upload.name.rsplit(".", 1)[0], max_chars=120, key="legacy_producer_" + preset + case_id + upload.name)
            st.caption(t("Título obligatorio. Entidades: valores separados por punto y coma. Severidad: info/low/medium/high/critical. Fechas ISO 8601 con zona horaria. Sin fecha de observación se utiliza la hora de importación; sin ID se calcula un hash del registro.", "Title is required. Entities: semicolon-separated values. Severity: info/low/medium/high/critical. Dates: ISO 8601 with timezone. Missing observation time uses import time; missing ID uses a hash of the record."))
            mapping = {}
            layout = st.columns(3)
            fields = [("title", t("Título *", "Title *")), ("summary", t("Descripción", "Summary")), ("source", t("Fuente", "Source")), ("source_url", "URL"), ("id", "ID"), ("observed_at", "observed_at"), ("event_at", "event_at"), ("severity", t("Severidad", "Severity")), ("entity_values", t("Entidades", "Entities")), ("kind", t("Tipo", "Kind"))]
            apt_columns = {"title": "Nombre", "id": "ID ATT&CK", "summary": "Descripción", "source_url": "MITRE"}
            for index, (field, name) in enumerate(fields):
                options = [""] + columns
                candidate = apt_columns.get(field, field) if preset == "APTHunter" else field
                mapping[field] = layout[index % 3].selectbox(name, options, index=options.index(candidate) if candidate in options else 0, key="map_" + preset + field + case_id + upload.name, format_func=lambda value: value or t("Sin columna", "No column"))
            if not mapping["title"]:
                st.info(t("Selecciona la columna de título para generar la previsualización.", "Select a title column to generate the preview."))
                return
            bundle = mapped_bundle(rows, mapping, producer)
        # Full CaseHunter validation is performed before the confirmation button appears.
        for finding in bundle["findings"]:
            store._finding({**finding, "confidence": "unknown", "validation": "unverified"})
        st.subheader(t("Previsualización", "Preview"))
        st.text(t("Procedencia: ", "Producer: ") + bundle["producer"])
        st.caption(t(f"{len(bundle['findings'])} hallazgos · {len(bundle.get('entities', []))} entidades", f"{len(bundle['findings'])} findings · {len(bundle.get('entities', []))} entities"))
        st.dataframe([{key: row.get(key, "") for key in ("id", "title", "source", "severity", "observed_at", "event_at")} for row in bundle["findings"][:50]], hide_index=True, width="stretch")
        with st.expander(t("Ver JSON normalizado (primeros 5 hallazgos)", "Show normalized JSON (first 5 findings)")):
            st.json({**bundle, "findings": bundle["findings"][:5]}, expanded=False)
        st.warning(t("La deduplicación usa procedencia + ID dentro de este expediente. Reimportar no sobrescribe la evidencia ni la valoración existente. Todos los nuevos hallazgos quedarán sin verificar y con confianza sin valorar.", "Deduplication uses producer + ID within this case. Reimporting does not overwrite existing evidence or assessments. All new findings will be unverified with unassessed confidence."))
        if st.button(t("Confirmar e importar en este expediente", "Confirm and import into this case"), type="primary", key="confirm_import_" + case_id):
            result = store.import_bundle(case_id, bundle)
            done(t(f"Importación completada: {result['added']} nuevos, {result['skipped']} duplicados omitidos.", f"Import complete: {result['added']} new, {result['skipped']} duplicates skipped."))
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, csv.Error, sqlite3.Error) as error:
        fail(error)


def main():
    setup_page("CaseHunter", t("Expedientes, evidencia y seguimiento de investigaciones en un espacio local.", "Cases, evidence and investigation tracking in a local workspace."), "🗂️")
    render_ui_preferences()
    try:
        store = Store()
    except (OSError, sqlite3.Error) as error:
        error_state(t("No se puede abrir el almacén local: ", "Cannot open local storage: ") + str(error))
        st.stop()
    result = sync_workspace(store)
    if result['delivered']:
        st.success(t(f"Inbox: {result['added']} hallazgos nuevos; {result['skipped']} duplicados omitidos.", f"Inbox: {result['added']} new findings; {result['skipped']} duplicates skipped."))
    if result['errors']:
        st.warning(t('Envíos retenidos con error: ', 'Deliveries retained with errors: ') + '; '.join(item['detail'] for item in result['errors']))
    poll_inbox(store)
    if message := st.session_state.pop("flash", ""):
        st.success(message)
    if message := st.session_state.pop("flash_error", ""):
        st.error(message)
    with st.sidebar.expander(t("Nuevo expediente", "New case")):
        with st.form("new_case", clear_on_submit=True):
            title = st.text_input(t("Título", "Title"), max_chars=300)
            description = st.text_area(t("Descripción inicial", "Initial description"))
            priority = st.selectbox(t("Prioridad inicial", "Initial priority"), PRIORITIES, index=1, format_func=label)
            tags = st.text_input(t("Etiquetas separadas por comas", "Comma-separated tags"))
            if st.form_submit_button(t("Crear expediente", "Create case"), type="primary"):
                try:
                    case_id = store.create_case(title, description, priority, split_values(tags))
                    done(t("Expediente creado.", "Case created."), case_id)
                except (ValueError, sqlite3.Error) as error:
                    fail(error)
    if st.sidebar.button(t("Crear demo con datos sintéticos", "Create a synthetic demo"), width="stretch"):
        try:
            done(t("Demo creada con datos exclusivamente sintéticos.", "Demo created with synthetic data only."), store.create_demo())
        except (ValueError, sqlite3.Error) as error:
            fail(error)
    cases = store.list_cases()
    if not cases:
        empty_state(t("Crea tu primer expediente en el panel lateral o explora una demo sintética.", "Create your first case in the sidebar or explore a synthetic demo."))
        st.caption(t("CaseHunter trabaja con archivos locales. No consulta fuentes externas al arrancar.", "CaseHunter works with local files. It does not query external sources at startup."))
        return
    by_id = {row["id"]: row for row in cases}
    requested_case = st.query_params.get('case_id', '')
    if requested_case and requested_case != st.session_state.get('last_case_query'):
        st.session_state['last_case_query'] = requested_case
        if requested_case in by_id:
            st.session_state['pending_case'] = requested_case
        else:
            st.warning(t('El expediente del enlace ya no existe.', 'The linked case no longer exists.'))
    if pending := st.session_state.pop("pending_case", None):
        st.session_state["case_selector"] = pending
    if st.session_state.pop("selection_reset", False) or st.session_state.get("case_selector") not in by_id:
        st.session_state["case_selector"] = cases[0]["id"]
    case_id = st.sidebar.selectbox(t("Expediente activo", "Active case"), list(by_id), key="case_selector", format_func=lambda value: by_id[value]["title"] + " · " + label(by_id[value]["status"]))
    st.sidebar.caption(t("Almacenamiento local", "Local storage"))
    st.sidebar.code(str(data_path()), language=None)
    case = by_id[case_id]
    snapshot = store.snapshot(case_id)
    a, b, c, d, e = st.columns(5)
    a.metric(t("Estado", "Status"), label(case["status"]))
    b.metric(t("Prioridad", "Priority"), label(case["priority"]))
    c.metric(t("Hallazgos", "Findings"), len(snapshot["findings"]))
    d.metric(t("Entidades", "Entities"), len(snapshot["entities"]))
    e.metric(t("Adjuntos", "Attachments"), len(snapshot.get("attachments") or []))
    st.subheader(case["title"])
    if "demo" in case["tags"]:
        st.info(t("DEMO: todos los datos de este expediente son sintéticos.", "DEMO: all data in this case is synthetic."))
    tabs = st.tabs([t("Expediente", "Case"), t("Hallazgos", "Findings"), t("Evidencia", "Evidence"), t("Entidades", "Entities"), t("Notas", "Notes"), t("Cronología", "Timeline"), t("Tareas", "Tasks"), t("Importar", "Import"), t("Exportar", "Export")])
    with tabs[0]:
        with st.form("edit_case_" + case_id):
            title = st.text_input(t("Título del expediente", "Case title"), value=case["title"], max_chars=300)
            description = st.text_area(t("Descripción del expediente", "Case description"), value=case["description"], height=150)
            a, b = st.columns(2)
            status = a.selectbox(t("Estado del expediente", "Case status"), STATUSES, index=STATUSES.index(case["status"]), format_func=label)
            priority = b.selectbox(t("Prioridad del expediente", "Case priority"), PRIORITIES, index=PRIORITIES.index(case["priority"]), format_func=label)
            tags = st.text_input(t("Etiquetas", "Tags"), value=", ".join(case["tags"]))
            if st.form_submit_button(t("Guardar expediente", "Save case"), type="primary"):
                try:
                    store.update_case(case_id, title, description, status, priority, split_values(tags))
                    done(t("Expediente actualizado.", "Case updated."))
                except (ValueError, sqlite3.Error) as error:
                    fail(error)
        st.caption(t("Creado: ", "Created: ") + case["created_at"] + " · " + t("Actualizado: ", "Updated: ") + case["updated_at"])
        if case["closed_at"]:
            st.caption(t("Cerrado: ", "Closed: ") + case["closed_at"])
        with st.expander(t("Eliminar expediente y su contenido", "Delete case and its contents")):
            st.warning(t("Esta acción elimina el expediente, sus hallazgos, adjuntos de evidencia y su registro de custodia, entidades, vínculos y notas. Exporta o copia antes cualquier contenido que necesites conservar.", "This deletes the case, its findings, evidence attachments and their custody log, entities, links and notes. Export or copy any content you need to keep first."))
            with st.form("delete_" + case_id):
                confirmation = st.text_input(t("Escribe el título exacto para confirmar", "Type the exact title to confirm"))
                if st.form_submit_button(t("Eliminar definitivamente", "Delete permanently")):
                    try:
                        store.delete_case(case_id, confirmation)
                        done(t("Expediente eliminado.", "Case deleted."), reset=True)
                    except (ValueError, sqlite3.Error) as error:
                        fail(error)
    with tabs[1]:
        findings_view(store, case_id)
    with tabs[2]:
        evidence_view(store, case_id)
    with tabs[3]:
        entities_view(store, case_id)
    with tabs[4]:
        notes_view(store, case_id)
    with tabs[5]:
        st.caption(t("Cronología unificada: hallazgos, entidades, notas, adjuntos y custodia, y tareas. event_at indica cuándo sucedió el evento; observed_at, cuándo se observó: se muestran por separado. El resto usa su fecha local de creación; el vencimiento de una tarea es una fecha, no una hora.", "Unified timeline: findings, entities, notes, attachments and custody, and tasks. event_at records when the event occurred; observed_at records when it was observed: they are shown separately. Everything else uses its local creation time; a task due date is a calendar date, not a time."))
        search = st.text_input(t("Buscar en la cronología", "Search timeline"), key="timeline_search_" + case_id)
        timeline_kinds = ["event_at", "observed_at", "entity", "note", "attachment", "custody", "task", "task_due", "task_done"]
        kinds = st.multiselect(t("Tipos de entrada", "Entry types"), timeline_kinds, default=timeline_kinds, format_func=label)
        events = [row for row in timeline(snapshot, search) if row["type"] in kinds]
        st.dataframe([{t("Fecha", "Date"): row["date"], t("Tipo", "Type"): label(row["type"]), t("Contenido", "Content"): row["title"], t("Procedencia", "Provenance"): row["source"]} for row in events], hide_index=True, width="stretch")
    with tabs[6]:
        tasks_view(store, case_id)
    with tabs[7]:
        import_view(store, case_id)
    with tabs[8]:
        st.caption(t("El informe PDF profesional (portada, índice, resumen ejecutivo, grafo, ATT&CK registrado y anexo de evidencia con hashes) y el HTML autónomo e imprimible no cargan recursos externos; incluye resumen, hallazgos, entidades, línea temporal y fuentes/procedencia, marcando con ⚠ lo sin verificar o cuestionado. El CSV neutraliza fórmulas. El bundle permite trasladar hallazgos y entidades entre las aplicaciones de la suite. La exportación STIX 2.1 genera un bundle para herramientas CTI: identidad, agrupación e informe del expediente, observables e indicadores (tipo «unknown», sin afirmar que sean maliciosos), notas y vínculos como relaciones «related-to»; lo sin verificar o cuestionado queda etiquetado como tal y no se incluye la evidencia en bruto, el contenido de adjuntos ni rutas locales. La capa ATT&CK Navigator incluye solo los ID de técnica registrados como entidades o mencionados en hallazgos (sin escanear texto libre ni evidencia), con score según la confianza del analista y marca ⚠ en lo no corroborado; asume el dominio enterprise-attack porque el expediente no registra dominio, versión ni tácticas de ATT&CK. El evento MISP se exporta sin publicar, con distribución «solo tu organización» y to_ids desactivado en todos los atributos: revísalo en MISP antes de publicarlo o usarlo para detección.", "The professional PDF report (cover, contents, executive summary, graph, recorded ATT&CK and evidence annex with hashes) and the standalone printable HTML load no external resources; it includes a summary, findings, entities, timeline and sources/provenance, marking unverified or disputed items with ⚠. CSV formulas are neutralized. The bundle transfers findings and entities between suite applications. The STIX 2.1 export builds a bundle for CTI tools: identity, case grouping and report, observables and indicators (type \"unknown\", with no claim that they are malicious), notes and links as \"related-to\" relationships; unverified or disputed items stay labeled as such, and raw evidence, attachment contents and local paths are not included. The ATT&CK Navigator layer includes only technique IDs recorded as entities or mentioned in findings (free text and evidence are not scanned), scored by analyst confidence with ⚠ marking what is not corroborated; it assumes the enterprise-attack domain because the case records no ATT&CK domain, version or tactics. The MISP event is exported unpublished, with distribution \"your organisation only\" and to_ids off on every attribute: review it in MISP before publishing or using it for detection."))
        lang_col, tlp_col = st.columns(2)
        language = lang_col.selectbox(t("Idioma del informe (HTML/PDF)", "Report language (HTML/PDF)"), ["es", "en"], index=0 if st.session_state.get("ui_language") == "es" else 1, format_func=lambda value: "Español" if value == "es" else "English")
        tlp = tlp_col.selectbox(t("Clasificación TLP de la exportación", "Export TLP classification"), TLP_LEVELS, index=TLP_LEVELS.index(DEFAULT_TLP), help=t("Se imprime en el PDF/HTML, en los metadatos del PDF y del bundle y como marking definition en STIX. Es una instrucción de compartición, no un control técnico: el fichero no va cifrado. El CSV no lleva marca TLP.", "Printed in the PDF/HTML, in PDF and bundle metadata and as a STIX marking definition. It is a sharing instruction, not a technical control: the file is not encrypted. CSV carries no TLP mark."))
        try:
            a, b, c, d = st.columns(4)
            a.download_button(t("Descargar informe PDF", "Download PDF report"), export_pdf(snapshot, language, tlp), file_name="casehunter-" + case_id[:8] + ".pdf", mime="application/pdf", width="stretch")
            b.download_button(t("Descargar informe HTML", "Download HTML report"), export_html(snapshot, language, tlp), file_name="casehunter-" + case_id[:8] + ".html", mime="text/html", width="stretch", shortcut=EXPORT_SHORTCUT)
            c.download_button(t("Descargar bundle JSON", "Download JSON bundle"), export_bundle(snapshot, tlp), file_name="casehunter-" + case_id[:8] + ".json", mime="application/json", width="stretch")
            d.download_button(t("Descargar hallazgos CSV", "Download findings CSV"), export_csv(snapshot), file_name="casehunter-" + case_id[:8] + ".csv", mime="text/csv", width="stretch")
            e, f, g = st.columns(3)
            e.download_button(t("Descargar STIX 2.1", "Download STIX 2.1"), export_stix(snapshot, tlp=tlp), file_name="casehunter-" + case_id[:8] + ".stix.json", mime="application/stix+json", width="stretch")
            f.download_button(t("Descargar capa ATT&CK Navigator", "Download ATT&CK Navigator layer"), export_navigator_layer(snapshot), file_name="casehunter-" + case_id[:8] + ".navigator.json", mime="application/json", width="stretch")
            g.download_button(t("Descargar evento MISP", "Download MISP event"), export_misp(snapshot), file_name="casehunter-" + case_id[:8] + ".misp.json", mime="application/json", width="stretch")
        except (ValueError, TypeError) as error:
            fail(error)
        st.info(t("Las notas, metadatos del expediente, vínculos y metadatos de adjuntos con su registro de custodia también se incluyen como extensiones en el JSON y en el informe HTML; el contenido de los ficheros adjuntos no se incluye en ninguna exportación. Al importar un bundle se incorporan hallazgos y entidades; no se fusionan expedientes, notas, vínculos ni adjuntos.", "Notes, case metadata, links and attachment metadata with its custody log are also included as JSON extensions and in the HTML report; attachment file contents are not included in any export. Bundle import adds findings and entities; it does not merge cases, notes, links or attachments."))


    render_brand_footer("CaseHunter")


if __name__ == "__main__":
    main()

