"""SQLite persistence. Every child access is scoped to its case."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from hunter_common import load_bundle, safe_web_url, utc_now

STATUSES = ("open", "in_progress", "closed")
PRIORITIES = ("low", "medium", "high", "critical")
SEVERITIES = ("info", "low", "medium", "high", "critical")
ENTITY_TYPES = ("domain", "ip", "organization", "actor", "threat-actor", "malware", "email", "username", "url", "hash", "hash_md5", "hash_sha1", "hash_sha256", "registry_key", "mutex", "keyword", "cve", "product", "technique", "other")
CONFIDENCES = ("unknown", "low", "medium", "high")
VALIDATIONS = ("unverified", "corroborated", "disputed")
TASK_STATUSES = ("todo", "doing", "blocked", "done")
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
# "added", "verified" and "verification_failed" are only written by the
# application itself; analysts may only record the manual event types.
CUSTODY_EVENT_TYPES = ("added", "verified", "verification_failed", "accessed", "exported", "transferred", "note")
MANUAL_CUSTODY_EVENT_TYPES = ("accessed", "exported", "transferred", "note")
_GENESIS_HASH = "0" * 64


def data_path() -> Path:
    base = os.environ.get("CASEHUNTER_DATA_DIR")
    return (Path(base).expanduser().resolve() if base else Path(__file__).resolve().parents[1] / "data") / "casehunter.db"


def _text(value: Any, name: str, required: bool = False, limit: int = 100000) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name}: expected text")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{name}: required")
    if len(value) > limit:
        raise ValueError(f"{name}: exceeds {limit} characters")
    return value


def _choice(value: str, options: tuple, name: str) -> str:
    if value not in options:
        raise ValueError(f"{name}: invalid value")
    return value


def _url(value: str) -> str:
    value = _text(value, "source_url")
    if value and not safe_web_url(value):
        raise ValueError("source_url: only valid http(s) URLs are allowed")
    return safe_web_url(value) if value else ""


def _timestamp(value: str, name: str, required: bool = False) -> str:
    from datetime import datetime
    value = _text(value, name, required, 100)
    if value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise ValueError()
        except ValueError:
            raise ValueError(f"{name}: use an ISO 8601 date with timezone") from None
    return value


def _due_date(value: Any) -> str:
    """Optional task due date: a plain YYYY-MM-DD calendar date."""
    from datetime import date
    value = _text(value or "", "due_date", limit=10)
    if value:
        try:
            parsed = date.fromisoformat(value)
        except ValueError:
            raise ValueError("due_date: use YYYY-MM-DD") from None
        if parsed.isoformat() != value:
            raise ValueError("due_date: use YYYY-MM-DD")
    return value


def _filename(value: Any) -> str:
    """Display name only: the stored file is named by attachment ID, so a
    hostile or accidental path in the original name can never escape the
    attachments folder."""
    value = _text(value, "filename", True, 1000).replace("\\", "/").rsplit("/", 1)[-1]
    value = "".join(char for char in value if char >= " " and char != "\x7f").strip(" .")
    if not value:
        raise ValueError("filename: required")
    return value[:255]


def _content_type(value: Any) -> str:
    value = _text(value or "", "content_type", limit=200).lower()
    return value if re.fullmatch(r"[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*", value) else "application/octet-stream"


def _event_hash(event: dict) -> str:
    canonical = json.dumps({key: event[key] for key in (
        "attachment_id", "case_id", "event_type", "actor", "note",
        "attachment_sha256", "prev_hash", "created_at")},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else data_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('open','in_progress','closed')),
                    priority TEXT NOT NULL CHECK(priority IN ('low','medium','high','critical')),
                    tags TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    closed_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS entities (
                    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    type TEXT NOT NULL, value TEXT NOT NULL, label TEXT NOT NULL,
                    created_at TEXT NOT NULL, UNIQUE(case_id, type, value)
                );
                CREATE TABLE IF NOT EXISTS entity_links (
                    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    source_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
                    target_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
                    relation TEXT NOT NULL, created_at TEXT NOT NULL,
                    UNIQUE(case_id, source_id, target_id, relation)
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    title TEXT NOT NULL, summary TEXT NOT NULL, source TEXT NOT NULL,
                    source_url TEXT NOT NULL, observed_at TEXT NOT NULL, event_at TEXT NOT NULL,
                    entity_values TEXT NOT NULL, severity TEXT NOT NULL, kind TEXT NOT NULL,
                    evidence TEXT NOT NULL, confidence TEXT NOT NULL, validation TEXT NOT NULL,
                    producer TEXT NOT NULL, external_id TEXT, imported_at TEXT NOT NULL,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS finding_import_key
                    ON findings(case_id, producer, external_id) WHERE external_id IS NOT NULL;
                CREATE TABLE IF NOT EXISTS notes (
                    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    body TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS finding_case ON findings(case_id);
                CREATE INDEX IF NOT EXISTS note_case ON notes(case_id);
                CREATE TABLE IF NOT EXISTS attachments (
                    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
                    filename TEXT NOT NULL, content_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL, sha256 TEXT NOT NULL,
                    description TEXT NOT NULL, source TEXT NOT NULL,
                    collected_by TEXT NOT NULL, collected_at TEXT NOT NULL,
                    stored_name TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS custody_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    attachment_id TEXT NOT NULL REFERENCES attachments(id) ON DELETE CASCADE,
                    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    event_type TEXT NOT NULL, actor TEXT NOT NULL, note TEXT NOT NULL,
                    attachment_sha256 TEXT NOT NULL, prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                    title TEXT NOT NULL, assignee TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('todo','doing','blocked','done')),
                    priority TEXT NOT NULL CHECK(priority IN ('low','medium','high','critical')),
                    due_date TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS task_case ON tasks(case_id);
                CREATE INDEX IF NOT EXISTS attachment_case ON attachments(case_id);
                CREATE INDEX IF NOT EXISTS custody_attachment ON custody_events(attachment_id, seq);
            """)

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(str(self.path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _case(conn, case_id):
        row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        if row is None:
            raise ValueError("Case not found")
        return row

    @staticmethod
    def _dict(row):
        if row is None:
            return None
        value = dict(row)
        for field in ("tags", "entity_values", "evidence"):
            if field in value:
                value[field] = json.loads(value[field])
        return value

    def create_case(self, title: str, description: str = "", priority: str = "medium", tags: list[str] | None = None) -> str:
        case_id, now = uuid.uuid4().hex, utc_now()
        title, description = _text(title, "title", True, 300), _text(description, "description")
        priority = _choice(priority, PRIORITIES, "priority")
        tags = [_text(tag, "tag", True, 100) for tag in (tags or [])]
        with self.connection() as conn:
            conn.execute("INSERT INTO cases VALUES(?,?,?,?,?,?,?,?,?)", (case_id, title, description, "open", priority, json.dumps(tags), now, now, ""))
        return case_id

    def list_cases(self) -> list[dict]:
        with self.connection() as conn:
            return [self._dict(row) for row in conn.execute("SELECT * FROM cases ORDER BY updated_at DESC,id")]

    def get_case(self, case_id: str) -> dict:
        with self.connection() as conn:
            return self._dict(self._case(conn, case_id))

    def update_case(self, case_id: str, title: str, description: str, status: str, priority: str, tags: list[str]):
        title, description = _text(title, "title", True, 300), _text(description, "description")
        _choice(status, STATUSES, "status")
        _choice(priority, PRIORITIES, "priority")
        tags = [_text(tag, "tag", True, 100) for tag in tags]
        with self.connection() as conn:
            current = self._case(conn, case_id)
            now = utc_now()
            closed = (current["closed_at"] or now) if status == "closed" else ""
            conn.execute("UPDATE cases SET title=?,description=?,status=?,priority=?,tags=?,updated_at=?,closed_at=? WHERE id=?", (title, description, status, priority, json.dumps(tags), now, closed, case_id))

    def delete_case(self, case_id: str, confirmation: str):
        with self.connection() as conn:
            row = self._case(conn, case_id)
            if confirmation != row["title"]:
                raise ValueError("Confirmation does not match the case title")
            stored = [item["stored_name"] for item in
                      conn.execute("SELECT stored_name FROM attachments WHERE case_id=?", (case_id,))]
            conn.execute("DELETE FROM cases WHERE id=?", (case_id,))
        # Attachment rows cascade with the case; remove their files too.
        for stored_name in stored:
            try:
                (self.attachments_dir / stored_name).unlink(missing_ok=True)
            except OSError:
                pass
        try:
            (self.attachments_dir / case_id).rmdir()
        except OSError:
            pass

    def add_note(self, case_id: str, body: str) -> str:
        note_id = uuid.uuid4().hex
        body = _text(body, "body", True)
        with self.connection() as conn:
            self._case(conn, case_id)
            conn.execute("INSERT INTO notes VALUES(?,?,?,?)", (note_id, case_id, body, utc_now()))
        return note_id

    def list_notes(self, case_id: str) -> list[dict]:
        with self.connection() as conn:
            self._case(conn, case_id)
            return [dict(row) for row in conn.execute("SELECT * FROM notes WHERE case_id=? ORDER BY created_at DESC,id", (case_id,))]

    def add_task(self, case_id: str, title: str, assignee: str = "",
                 status: str = "todo", priority: str = "medium",
                 due_date: str = "") -> str:
        """Add an analyst task to a case. Assignee is declared text only:
        there are no accounts, notifications or external assignments."""
        task_id, now = uuid.uuid4().hex, utc_now()
        title = _text(title, "task title", True, 500)
        assignee = _text(assignee, "assignee", limit=200)
        status = _choice(status, TASK_STATUSES, "task status")
        priority = _choice(priority, PRIORITIES, "task priority")
        due_date = _due_date(due_date)
        completed = now if status == "done" else ""
        with self.connection() as conn:
            self._case(conn, case_id)
            conn.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?)",
                         (task_id, case_id, title, assignee, status, priority,
                          due_date, now, now, completed))
        return task_id

    def list_tasks(self, case_id: str, status: str = "") -> list[dict]:
        if status:
            _choice(status, TASK_STATUSES, "task status")
        query = "SELECT * FROM tasks WHERE case_id=?"
        params: list = [case_id]
        if status:
            query += " AND status=?"
            params.append(status)
        # Open work first (earliest due date first), then completed.
        query += (" ORDER BY CASE status WHEN 'done' THEN 1 ELSE 0 END,"
                  " CASE due_date WHEN '' THEN 1 ELSE 0 END, due_date,"
                  " created_at, id")
        with self.connection() as conn:
            self._case(conn, case_id)
            return [dict(row) for row in conn.execute(query, params)]

    def update_task(self, case_id: str, task_id: str, *, title: str,
                    assignee: str = "", status: str = "todo",
                    priority: str = "medium", due_date: str = "") -> None:
        title = _text(title, "task title", True, 500)
        assignee = _text(assignee, "assignee", limit=200)
        status = _choice(status, TASK_STATUSES, "task status")
        priority = _choice(priority, PRIORITIES, "task priority")
        due_date = _due_date(due_date)
        now = utc_now()
        with self.connection() as conn:
            self._case(conn, case_id)
            row = conn.execute(
                "SELECT completed_at FROM tasks WHERE id=? AND case_id=?",
                (task_id, case_id)).fetchone()
            if row is None:
                raise ValueError("Task not found in this case")
            completed = (row["completed_at"] or now) if status == "done" else ""
            conn.execute(
                "UPDATE tasks SET title=?, assignee=?, status=?, priority=?,"
                " due_date=?, updated_at=?, completed_at=?"
                " WHERE id=? AND case_id=?",
                (title, assignee, status, priority, due_date, now, completed,
                 task_id, case_id))

    def delete_task(self, case_id: str, task_id: str) -> None:
        with self.connection() as conn:
            self._case(conn, case_id)
            cursor = conn.execute(
                "DELETE FROM tasks WHERE id=? AND case_id=?",
                (task_id, case_id))
            if cursor.rowcount != 1:
                raise ValueError("Task not found in this case")

    def add_entity(self, case_id: str, type: str, value: str, label: str = "") -> str:
        with self.connection() as conn:
            self._case(conn, case_id)
            return self._add_entity(conn, case_id, type, value, label)

    @staticmethod
    def _add_entity(conn, case_id: str, type: str, value: str, label: str = "") -> str:
        _choice(type, ENTITY_TYPES, "entity type")
        value, label = _text(value, "entity value", True, 2000), _text(label, "entity label", limit=500)
        if type == "url":
            value = _url(value)
        existing = conn.execute("SELECT id FROM entities WHERE case_id=? AND type=? AND value=?", (case_id, type, value)).fetchone()
        if existing:
            return existing["id"]
        entity_id = uuid.uuid4().hex
        conn.execute("INSERT INTO entities VALUES(?,?,?,?,?,?)", (entity_id, case_id, type, value, label, utc_now()))
        return entity_id

    def list_entities(self, case_id: str) -> list[dict]:
        with self.connection() as conn:
            self._case(conn, case_id)
            return [dict(row) for row in conn.execute("SELECT * FROM entities WHERE case_id=? ORDER BY type,value", (case_id,))]

    def add_link(self, case_id: str, source_id: str, target_id: str, relation: str) -> str:
        relation = _text(relation, "relation", True, 500)
        if source_id == target_id:
            raise ValueError("Choose two different entities")
        with self.connection() as conn:
            self._case(conn, case_id)
            for entity_id in (source_id, target_id):
                if not conn.execute("SELECT id FROM entities WHERE case_id=? AND id=?", (case_id, entity_id)).fetchone():
                    raise ValueError("Entity is not in this case")
            link_id = uuid.uuid4().hex
            conn.execute("INSERT INTO entity_links VALUES(?,?,?,?,?,?)", (link_id, case_id, source_id, target_id, relation, utc_now()))
            return link_id

    def list_links(self, case_id: str) -> list[dict]:
        with self.connection() as conn:
            self._case(conn, case_id)
            return [dict(row) for row in conn.execute("SELECT l.*,s.value AS source_value,t.value AS target_value FROM entity_links l JOIN entities s ON s.id=l.source_id JOIN entities t ON t.id=l.target_id WHERE l.case_id=? ORDER BY l.created_at", (case_id,))]

    @staticmethod
    def _finding(data: dict) -> dict:
        result = {
            "title": _text(data.get("title", ""), "title", True, 500),
            "summary": _text(data.get("summary", ""), "summary"),
            "source": _text(data.get("source", ""), "source", limit=1000),
            "source_url": _url(data.get("source_url", "")),
            "observed_at": _timestamp(data.get("observed_at") or utc_now(), "observed_at", True),
            "event_at": _timestamp(data.get("event_at", ""), "event_at"),
            "severity": _choice(data.get("severity", "info"), SEVERITIES, "severity"),
            "kind": _text(data.get("kind", "finding"), "kind", limit=200),
            "confidence": _choice(data.get("confidence", "unknown"), CONFIDENCES, "confidence"),
            "validation": _choice(data.get("validation", "unverified"), VALIDATIONS, "validation"),
        }
        entities = data.get("entity_values", [])
        if not isinstance(entities, list):
            raise ValueError("entity_values: expected a list")
        if len(entities) > 1000:
            raise ValueError("entity_values: maximum 1000 values")
        result["entity_values"] = [_text(value, "entity value", True, 2000) for value in entities]
        evidence = data.get("evidence", {})
        if not isinstance(evidence, dict):
            raise ValueError("evidence: expected an object")
        json.dumps(evidence, allow_nan=False)
        result["evidence"] = evidence
        return result

    @staticmethod
    def _insert_finding(conn, case_id, data, producer="CaseHunter", external_id=None, imported_at="") -> str:
        finding_id, now = uuid.uuid4().hex, utc_now()
        conn.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            finding_id, case_id, data["title"], data["summary"], data["source"], data["source_url"],
            data["observed_at"], data["event_at"], json.dumps(data["entity_values"], ensure_ascii=False),
            data["severity"], data["kind"], json.dumps(data["evidence"], ensure_ascii=False),
            data["confidence"], data["validation"], producer, external_id, imported_at, now, now,
        ))
        return finding_id

    def add_finding(self, case_id: str, **data) -> str:
        clean = self._finding(data)
        with self.connection() as conn:
            self._case(conn, case_id)
            return self._insert_finding(conn, case_id, clean)

    def update_finding_review(self, case_id: str, finding_id: str, confidence: str, validation: str):
        _choice(confidence, CONFIDENCES, "confidence")
        _choice(validation, VALIDATIONS, "validation")
        with self.connection() as conn:
            self._case(conn, case_id)
            result = conn.execute("UPDATE findings SET confidence=?,validation=?,updated_at=? WHERE case_id=? AND id=?", (confidence, validation, utc_now(), case_id, finding_id))
            if result.rowcount != 1:
                raise ValueError("Finding not found in this case")

    def list_findings(self, case_id: str, search: str = "", severity: str = "", validation: str = "") -> list[dict]:
        with self.connection() as conn:
            self._case(conn, case_id)
            rows = [self._dict(row) for row in conn.execute("SELECT * FROM findings WHERE case_id=? ORDER BY observed_at DESC,id", (case_id,))]
        needle = search.casefold().strip()
        return [row for row in rows if (not severity or row["severity"] == severity) and (not validation or row["validation"] == validation) and (not needle or needle in " ".join([row["title"], row["summary"], row["source"], row["producer"], *row["entity_values"]]).casefold())]

    def import_bundle(self, case_id: str, content: bytes | str | dict, *, allow_closed: bool = True) -> dict:
        # Validate before opening a write transaction. Never partially import a bundle.
        bundle = load_bundle(json.dumps(content, ensure_ascii=False) if isinstance(content, dict) else content)
        producer = _text(bundle["producer"], "producer", True, 500)
        clean = []
        for finding in bundle["findings"]:
            external_id = _text(finding.get("id", ""), "id", True, 500)
            # Review belongs to this case: an imported claim is always unverified initially.
            prepared = {**finding, "confidence": "unknown", "validation": "unverified"}
            clean.append((external_id, self._finding(prepared), finding))
        entities = bundle.get("entities", [])
        for entity in entities:
            _choice(entity.get("type"), ENTITY_TYPES, "entity type")
            _text(entity.get("value"), "entity value", True, 2000)
            _text(entity.get("label", ""), "entity label", limit=500)
            if entity["type"] == "url":
                _url(entity["value"])
        added = skipped = 0
        with self.connection() as conn:
            case = self._case(conn, case_id)
            if not allow_closed and case['status'] == 'closed':
                raise ValueError('Expediente cerrado / Case is closed; reopen before resending')
            for external_id, data, original in clean:
                if conn.execute("SELECT id FROM findings WHERE case_id=? AND producer=? AND external_id=?", (case_id, producer, external_id)).fetchone():
                    skipped += 1
                    continue
                # Preserve the source record and export metadata without overwriting source evidence.
                data["evidence"] = {**data["evidence"], "_casehunter_import": {
                    "producer": producer, "external_id": external_id,
                    "exported_at": bundle.get("exported_at", ""), "original_record": original,
                }}
                self._insert_finding(conn, case_id, data, producer, external_id, utc_now())
                added += 1
            for entity in entities:
                self._add_entity(conn, case_id, entity["type"], entity["value"], entity.get("label", ""))
        return {"added": added, "skipped": skipped}

    @property
    def attachments_dir(self) -> Path:
        """Evidence files live next to the database, never inside it."""
        return self.path.parent / "attachments"

    def _attachment_path(self, stored_name: str) -> Path:
        path = (self.attachments_dir / stored_name).resolve()
        if self.attachments_dir.resolve() not in path.parents:
            raise ValueError("Attachment path escapes the attachments folder")
        return path

    @staticmethod
    def _attachment(conn, case_id: str, attachment_id: str):
        row = conn.execute("SELECT * FROM attachments WHERE case_id=? AND id=?",
                           (case_id, attachment_id)).fetchone()
        if row is None:
            raise ValueError("Attachment not found in this case")
        return row

    def _append_custody(self, conn, attachment, event_type: str, actor: str, note: str) -> dict:
        previous = conn.execute(
            "SELECT event_hash FROM custody_events WHERE attachment_id=? ORDER BY seq DESC LIMIT 1",
            (attachment["id"],)).fetchone()
        event = {
            "id": uuid.uuid4().hex, "attachment_id": attachment["id"], "case_id": attachment["case_id"],
            "event_type": event_type, "actor": actor, "note": note,
            "attachment_sha256": attachment["sha256"],
            "prev_hash": previous["event_hash"] if previous else _GENESIS_HASH,
            "created_at": utc_now(),
        }
        event["event_hash"] = _event_hash(event)
        conn.execute(
            "INSERT INTO custody_events(id,attachment_id,case_id,event_type,actor,note,"
            "attachment_sha256,prev_hash,event_hash,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (event["id"], event["attachment_id"], event["case_id"], event_type, actor, note,
             event["attachment_sha256"], event["prev_hash"], event["event_hash"], event["created_at"]))
        return event

    def add_attachment(self, case_id: str, filename: str, content: bytes, *, description: str = "",
                       source: str = "", collected_by: str = "", collected_at: str = "",
                       finding_id: str | None = None, content_type: str = "") -> str:
        """Store one evidence file locally and open its custody log.

        The SHA-256 is computed over the exact bytes received. The file is
        never executed, previewed or sent anywhere by CaseHunter.
        """
        if not isinstance(content, (bytes, bytearray)):
            raise ValueError("content: expected bytes")
        if len(content) > MAX_ATTACHMENT_BYTES:
            raise ValueError(f"content: exceeds {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MiB")
        attachment = {
            "id": uuid.uuid4().hex, "case_id": case_id, "finding_id": finding_id or None,
            "filename": _filename(filename), "content_type": _content_type(content_type),
            "size_bytes": len(content), "sha256": hashlib.sha256(bytes(content)).hexdigest(),
            "description": _text(description, "description"), "source": _text(source, "source", limit=1000),
            "collected_by": _text(collected_by, "collected_by", limit=500),
            "collected_at": _timestamp(collected_at, "collected_at"),
            "stored_name": f"{case_id}/{uuid.uuid4().hex}.bin", "created_at": utc_now(),
        }
        # Validate case and finding scope before writing anything to disk.
        with self.connection() as conn:
            self._case(conn, case_id)
            if attachment["finding_id"] and not conn.execute(
                    "SELECT id FROM findings WHERE case_id=? AND id=?",
                    (case_id, attachment["finding_id"])).fetchone():
                raise ValueError("Finding not found in this case")
        path = self._attachment_path(attachment["stored_name"])
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name("." + path.name + ".tmp")
        try:
            with open(temporary, "wb") as handle:
                handle.write(bytes(content))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
            with self.connection() as conn:
                self._case(conn, case_id)
                conn.execute(
                    "INSERT INTO attachments VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (attachment["id"], case_id, attachment["finding_id"], attachment["filename"],
                     attachment["content_type"], attachment["size_bytes"], attachment["sha256"],
                     attachment["description"], attachment["source"], attachment["collected_by"],
                     attachment["collected_at"], attachment["stored_name"], attachment["created_at"]))
                self._append_custody(conn, attachment, "added", attachment["collected_by"],
                                     "Evidence file added to the case; SHA-256 recorded.")
        except BaseException:
            temporary.unlink(missing_ok=True)
            path.unlink(missing_ok=True)
            raise
        return attachment["id"]

    def list_attachments(self, case_id: str) -> list[dict]:
        with self.connection() as conn:
            self._case(conn, case_id)
            return [dict(row) for row in conn.execute(
                "SELECT * FROM attachments WHERE case_id=? ORDER BY created_at,id", (case_id,))]

    def get_attachment(self, case_id: str, attachment_id: str) -> dict:
        with self.connection() as conn:
            self._case(conn, case_id)
            return dict(self._attachment(conn, case_id, attachment_id))

    def list_custody_events(self, case_id: str, attachment_id: str) -> list[dict]:
        with self.connection() as conn:
            self._case(conn, case_id)
            self._attachment(conn, case_id, attachment_id)
            return [dict(row) for row in conn.execute(
                "SELECT * FROM custody_events WHERE case_id=? AND attachment_id=? ORDER BY seq",
                (case_id, attachment_id))]

    def log_custody_event(self, case_id: str, attachment_id: str, event_type: str,
                          actor: str, note: str = "") -> dict:
        """Record an analyst-declared custody event (access, export, transfer, note).

        The actor is free text: CaseHunter has no accounts, so this records
        who the analyst says acted, not an authenticated identity.
        """
        _choice(event_type, MANUAL_CUSTODY_EVENT_TYPES, "custody event type")
        actor = _text(actor, "actor", True, 500)
        note = _text(note, "note", event_type == "transferred", 5000)
        with self.connection() as conn:
            self._case(conn, case_id)
            attachment = self._attachment(conn, case_id, attachment_id)
            return self._append_custody(conn, attachment, event_type, actor, note)

    def _hash_stored_file(self, attachment) -> tuple[str, int] | None:
        path = self._attachment_path(attachment["stored_name"])
        if not path.is_file():
            return None
        digest, size = hashlib.sha256(), 0
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
                size += len(chunk)
        return digest.hexdigest(), size

    def verify_custody_chain(self, case_id: str, attachment_id: str) -> dict:
        """Recompute the hash chain. Tamper-evident, not tamper-proof: anyone
        who can rewrite the whole database could rebuild a consistent chain."""
        attachment = self.get_attachment(case_id, attachment_id)
        events = self.list_custody_events(case_id, attachment_id)
        previous = _GENESIS_HASH
        for event in events:
            if (event["prev_hash"] != previous
                    or event["attachment_sha256"] != attachment["sha256"]
                    or event["event_hash"] != _event_hash(event)):
                return {"ok": False, "events": len(events), "broken_at_seq": event["seq"]}
            previous = event["event_hash"]
        return {"ok": bool(events), "events": len(events), "broken_at_seq": None}

    def verify_attachment(self, case_id: str, attachment_id: str, actor: str = "") -> dict:
        """Re-hash the stored file, check the custody chain, and log the result."""
        attachment = self.get_attachment(case_id, attachment_id)
        found = self._hash_stored_file(attachment)
        actual_sha, actual_size = found if found else ("", 0)
        ok = found is not None and actual_sha == attachment["sha256"] and actual_size == attachment["size_bytes"]
        chain = self.verify_custody_chain(case_id, attachment_id)
        note = ("Stored file matches the recorded SHA-256." if ok else
                "Stored file is missing." if found is None else
                f"Stored file does NOT match: actual SHA-256 {actual_sha}, {actual_size} bytes.")
        if not chain["ok"]:
            note += " Custody chain check failed."
        with self.connection() as conn:
            row = self._attachment(conn, case_id, attachment_id)
            self._append_custody(conn, row, "verified" if ok and chain["ok"] else "verification_failed",
                                 _text(actor, "actor", limit=500), note)
        return {"ok": ok, "chain_ok": chain["ok"], "expected_sha256": attachment["sha256"],
                "actual_sha256": actual_sha, "expected_size": attachment["size_bytes"],
                "actual_size": actual_size, "missing": found is None}

    def read_attachment(self, case_id: str, attachment_id: str) -> bytes:
        """Return the exact stored bytes, refusing if they no longer match
        the recorded SHA-256. Reading does not log custody by itself; the
        interface records an explicit export event when downloading."""
        attachment = self.get_attachment(case_id, attachment_id)
        path = self._attachment_path(attachment["stored_name"])
        if not path.is_file():
            raise ValueError("Attachment file is missing from local storage")
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != attachment["sha256"]:
            raise ValueError("Attachment file does not match its recorded SHA-256; run verification")
        return content

    def snapshot(self, case_id: str) -> dict:
        attachments = [{**row, "custody_events": self.list_custody_events(case_id, row["id"])}
                       for row in self.list_attachments(case_id)]
        return {"case": self.get_case(case_id), "findings": self.list_findings(case_id), "entities": self.list_entities(case_id), "links": self.list_links(case_id), "notes": self.list_notes(case_id), "attachments": attachments, "tasks": self.list_tasks(case_id)}

    def create_demo(self) -> str:
        case_id = self.create_case("DEMO · Synthetic investigation", "Synthetic training data. No attribution or external lookup has been performed.", "low", ["demo", "synthetic"])
        domain = self.add_entity(case_id, "domain", "example.test", "Synthetic domain")
        actor = self.add_entity(case_id, "actor", "Training actor", "Fictional label, no attribution")
        self.add_link(case_id, actor, domain, "Synthetic example relation; not an attribution")
        finding_id = self.add_finding(case_id, title="Synthetic observation for training", summary="Fictional event to demonstrate the evidence workflow. Analyst validation is still required.", source="CaseHunter synthetic demo", source_url="https://example.com", observed_at=utc_now(), event_at="2026-01-15T10:00:00+00:00", entity_values=["example.test"], severity="info", confidence="low", validation="unverified", kind="demo", evidence={"synthetic": True, "sample": "An invented observation, not a real indicator"})
        self.add_attachment(
            case_id, "synthetic-evidence.txt",
            b"Synthetic evidence file for training. No real indicator, no attribution.\n",
            description="Fictional attachment demonstrating SHA-256 and the custody log.",
            source="CaseHunter synthetic demo", collected_by="demo", finding_id=finding_id,
            content_type="text/plain")
        self.add_note(case_id, "DEMO: This case contains synthetic data only. Review confidence and validation separately from severity.")
        self.add_task(case_id, "DEMO: review the synthetic finding",
                      assignee="demo analyst", status="todo",
                      priority="low")
        self.add_task(case_id, "DEMO: verify the synthetic attachment hash",
                      assignee="demo analyst", status="done",
                      priority="low")
        return case_id
