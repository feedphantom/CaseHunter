import json
import tempfile
import unittest
import os
from pathlib import Path
from unittest.mock import patch

from casehunter.graph import graph_data, render_graph
from casehunter.inbox import index_cases, process_inbox
from casehunter.storage import Store
from hunter_common import make_bundle
from hunter_osint import lookup, lookup_bundle


class BridgeFixture:
    def __init__(self, deliveries):
        self.deliveries = deliveries
        self.indexed = []
        self.cases = []
        self.fail_ack = False

    def pending_deliveries(self):
        return [row for row in self.deliveries if row.get('status', 'pending') == 'pending']

    def mark_delivery(self, identifier, status='delivered', detail=''):
        if self.fail_ack and status == 'delivered':
            raise OSError('Simulated acknowledgement failure')
        next(row for row in self.deliveries if row['id'] == identifier).update(status=status, detail=detail)

    def index_bundle(self, bundle, **metadata):
        self.indexed.append((bundle, metadata))
        return len(bundle['findings'])

    def upsert_cases(self, cases):
        self.cases = cases


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / 'cases.db')
        self.case = self.store.create_case('Review')
        self.bundle = make_bundle('DetectionHunter', [{'id': 'dh-content-id', 'title': 'A local observation', 'entity_values': ['1.1.1.1'], 'evidence': {'matched_field': 'destination_ip', 'event': {'index': 1}}, 'observed_at': '2026-01-01T10:00:00+00:00'}])

    def test_queue_is_idempotent_and_preserves_original_evidence(self):
        bridge = BridgeFixture([{'id': 'one', 'case_id': self.case, 'bundle': self.bundle}, {'id': 'two', 'case_id': self.case, 'bundle': self.bundle}])
        result = process_inbox(self.store, bridge)
        self.assertEqual((result['delivered'], result['added'], result['skipped']), (2, 1, 1))
        self.assertEqual(process_inbox(self.store, bridge)['delivered'], 0)
        finding = self.store.list_findings(self.case)[0]
        self.assertEqual(finding['external_id'], 'dh-content-id')
        self.assertEqual(finding['evidence']['event'], {'index': 1})
        self.assertEqual(finding['confidence'], 'unknown')
        self.assertEqual(bridge.indexed[0][1]['case_id'], self.case)

    def test_closed_missing_and_invalid_deliveries_are_retained_as_errors(self):
        self.store.update_case(self.case, 'Review', '', 'closed', 'medium', [])
        invalid = {**self.bundle, 'findings': [*self.bundle['findings'], {'id': 'bad', 'title': ''}]}
        open_case = self.store.create_case('Open')
        bridge = BridgeFixture([{'id': 'closed', 'case_id': self.case, 'bundle': self.bundle}, {'id': 'missing', 'case_id': 'deleted', 'bundle': self.bundle}, {'id': 'invalid', 'case_id': open_case, 'bundle': invalid}])
        result = process_inbox(self.store, bridge)
        self.assertEqual(len(result['errors']), 3)
        self.assertTrue(all(row['status'] == 'error' and row['detail'] for row in bridge.deliveries))
        self.assertEqual(self.store.list_findings(open_case), [])
        self.assertEqual(self.store.list_findings(self.case), [])

    def test_retry_after_commit_before_ack_does_not_duplicate(self):
        bridge = BridgeFixture([{'id': 'retry', 'case_id': self.case, 'bundle': self.bundle}])
        bridge.fail_ack = True
        self.assertEqual(len(process_inbox(self.store, bridge)['errors']), 1)
        bridge.fail_ack = False
        bridge.deliveries[0]['status'] = 'pending'
        result = process_inbox(self.store, bridge)
        self.assertEqual((result['added'], result['skipped']), (0, 1))

    def test_all_cases_are_published_with_metadata_and_findings(self):
        self.store.import_bundle(self.case, self.bundle)
        other = self.store.create_case('Empty')
        bridge = BridgeFixture([])
        index_cases(self.store, bridge)
        self.assertEqual({row['id'] for row in bridge.cases}, {self.case, other})
        self.assertEqual(len(bridge.indexed), 2)
        self.assertTrue(all(bundle['case']['id'] == meta['case_id'] for bundle, meta in bridge.indexed))

    def test_osint_bundle_roundtrip_preserves_content_identity_and_context(self):
        finding = lookup('ripe', '1.1.1.1', fetch=lambda url: (200, {'status': 'ok', 'data': {'prefix': '1.1.1.0/24', 'asns': ['13335']}}))
        bundle = lookup_bundle(finding)
        self.assertEqual(self.store.import_bundle(self.case, bundle)['added'], 1)
        self.assertEqual(self.store.import_bundle(self.case, json.dumps(bundle))['skipped'], 1)
        saved = self.store.list_findings(self.case)[0]
        self.assertEqual(saved['external_id'], finding['id'])
        self.assertEqual(saved['evidence']['context']['asns'], ['13335'])

    def test_real_bridge_delivery_and_case_search_association(self):
        import hunter_bridge as bridge
        with patch.dict(os.environ, {'HUNTER_SUITE_DIR': str(Path(self.temp.name) / 'suite')}):
            index_cases(self.store)
            identifier = bridge.queue_bundle(self.bundle, self.case)
            self.assertEqual(process_inbox(self.store)['added'], 1)
            self.assertEqual(next(row for row in bridge.deliveries() if row['id'] == identifier)['status'], 'delivered')
            hits = bridge.search_index('A local observation')
            self.assertTrue(any(row['case_id'] == self.case for row in hits))
            self.store.delete_case(self.case, 'Review')
            index_cases(self.store)
            self.assertEqual(bridge.list_cases(), [])
            self.assertFalse(any(row['case_id'] == self.case for row in bridge.search_index('A local observation')))

    def test_apt_info_entity_types_import_without_inferred_attribution(self):
        entities = [{'type': kind, 'value': value} for kind, value in [('threat-actor', 'Source actor label'), ('malware', 'Source malware label'), ('domain', 'example.test'), ('email', 'analyst@example.test'), ('username', 'sample-user')]]
        bundle = make_bundle('InfoHunter', self.bundle['findings'], entities)
        self.store.import_bundle(self.case, bundle)
        self.assertEqual({row['type'] for row in self.store.list_entities(self.case)}, {row['type'] for row in entities})
        self.assertEqual(self.store.list_findings(self.case)[0]['validation'], 'unverified')

    def test_reversehunter_entity_types_import(self):
        # ReverseHunter static triage emits these entity types; rejecting any
        # one of them rejects the whole bundle (suite demo step 6).
        entities = [{'type': kind, 'value': value} for kind, value in [
            ('hash_md5', 'da803867f1e3f8983e3049c29190bbcc'),
            ('hash_sha1', '0d468234ecb46f42f09cd193050ff17b012d752d'),
            ('hash_sha256', '6ef063c578295f35389c726da9ef474a6a3458d8903de6f8bd650a0eba8f7033'),
            ('registry_key', r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Demo'),
            ('mutex', r'Global\ReverseHunterDemoMutex')]]
        bundle = make_bundle('ReverseHunter', self.bundle['findings'], entities)
        result = self.store.import_bundle(self.case, bundle)
        self.assertEqual(result['added'], len(self.bundle['findings']))
        self.assertEqual({row['type'] for row in self.store.list_entities(self.case)},
                         {row['type'] for row in entities})
        self.assertEqual(self.store.list_findings(self.case)[0]['validation'], 'unverified')

    def test_large_evidence_is_preserved_in_case_with_explicit_index_pointer(self):
        self.store.add_finding(self.case, title='Large source evidence', evidence={'raw': 'x' * (300 * 1024)})
        bridge = BridgeFixture([])
        index_cases(self.store, bridge)
        self.assertIn('_casehunter_search', bridge.indexed[0][0]['findings'][0]['evidence'])
        self.assertEqual(len(self.store.list_findings(self.case)[0]['evidence']['raw']), 300 * 1024)

    def test_graph_escapes_all_untrusted_content_and_retains_detail(self):
        value = '</script><img src=x onerror=alert(1)>\u2028'
        entity = self.store.add_entity(self.case, 'other', value, '" quoted')
        self.store.add_finding(self.case, title=value, entity_values=[value], source='Hostile <source>', confidence='low', evidence={'raw': value})
        snapshot = self.store.snapshot(self.case)
        data = graph_data(snapshot)
        self.assertEqual(len(data['edges']), 1)
        self.assertEqual(data['nodes'][1]['detail']['evidence']['raw'], value)
        rendered = render_graph(snapshot)
        self.assertNotIn('<img src=x', rendered)
        self.assertIn('\\u003c/script\\u003e', rendered)
        self.assertIn('connect-src \'none\'', rendered)
        self.assertIn('.textContent=', rendered)
        self.assertNotIn('innerHTML', rendered)
        self.assertTrue(graph_data(snapshot, max_nodes=1)['limited'])


if __name__ == '__main__':
    unittest.main()
