"""Durable suite inbox consumer; the bundle import remains transactional."""
from __future__ import annotations

import json
import sqlite3

from hunter_common import make_bundle


def _index_case(store, case, bridge):
    """Index all records in bounded batches, even when a case exceeds 10 MiB.

    The authoritative evidence stays in CaseHunter. Large evidence objects
    receive an explicit pointer in the search index instead of duplicating a
    multi-megabyte imported original on each UI run.
    """
    snapshot = store.snapshot(case['id'])
    batches, current, size = [], {'findings': [], 'notes': []}, 0
    for kind, records in [('findings', snapshot['findings']), ('notes', snapshot['notes'])]:
        for original in records:
            record = dict(original)
            if kind == 'findings' and len(json.dumps(record.get('evidence', {}), ensure_ascii=False).encode()) > 256 * 1024:
                record['evidence'] = {'_casehunter_search': 'Large evidence omitted from search index; open the associated CaseHunter case for the full evidence.', 'finding_id': record['id'], 'case_id': case['id']}
            record_size = len(json.dumps(record, ensure_ascii=False).encode())
            if size and size + record_size > 3 * 1024 * 1024:
                batches.append(current)
                current, size = {'findings': [], 'notes': []}, 0
            current[kind].append(record)
            size += record_size
    batches.append(current)
    count = 0
    for batch in batches:
        values={str(value).casefold() for item in batch['findings'] for value in item.get('entity_values',[])}
        related=[entity for entity in snapshot['entities'] if entity['value'].casefold() in values]
        bundle = make_bundle('CaseHunter', batch['findings'],related)
        bundle.update(case=case, notes=batch['notes'])
        count += bridge.index_bundle(bundle, case_id=case['id'], case_label=case['title'])
    for start in range(0,len(snapshot['entities']),100):
        count += bridge.index_bundle(make_bundle('CaseHunter',[],snapshot['entities'][start:start+100]),case_id=case['id'],case_label=case['title'])
    return count


def index_cases(store, bridge=None) -> int:
    if bridge is None:
        import hunter_bridge as bridge
    cases = store.list_cases()
    bridge.upsert_cases(cases)
    count = 0
    for case in cases:
        count += _index_case(store, case, bridge)
    return count


def process_inbox(store, bridge=None) -> dict:
    """Consume each pending delivery once, retaining invalid/deleted/closed errors.

    A crash between import and acknowledgement is safe: Store.import_bundle
    deduplicates by case, producer and external ID. Failed records are retained
    by the bridge and never reported as delivered.
    """
    if bridge is None:
        import hunter_bridge as bridge
    result = {'delivered': 0, 'added': 0, 'skipped': 0, 'errors': []}
    for delivery in bridge.pending_deliveries():
        try:
            case = store.get_case(delivery['case_id'])
            if case['status'] == 'closed':
                raise ValueError('Expediente cerrado / Case is closed; reopen before resending')
            imported = store.import_bundle(case['id'], delivery['bundle'], allow_closed=False)
            # Index before acknowledging. If indexing fails, retry is harmless.
            _index_case(store, case, bridge)
            bridge.mark_delivery(delivery['id'], status='delivered', detail=f"{imported['added']} added; {imported['skipped']} duplicates skipped")
            result['delivered'] += 1
            result['added'] += imported['added']
            result['skipped'] += imported['skipped']
        except (ValueError, KeyError, TypeError, OSError, sqlite3.Error) as error:
            detail = str(error)
            if detail == 'Case not found':
                detail = 'Expediente eliminado o inexistente / Case deleted or missing'
            bridge.mark_delivery(delivery['id'], status='error', detail=detail)
            result['errors'].append({'id': delivery['id'], 'detail': detail})
    return result
