import json
import re
import tempfile
import unittest
import uuid
from pathlib import Path

from casehunter.stix_export import export_stix
from casehunter.storage import Store

EXPORTED_AT = "2026-01-20T12:00:00+00:00"
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
SCO_TYPES = {"domain-name", "ipv4-addr", "ipv6-addr", "url", "email-addr",
             "user-account", "file", "software"}


def objects_by_type(bundle):
    result = {}
    for obj in bundle["objects"]:
        result.setdefault(obj["type"], []).append(obj)
    return result


class StixExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "test.db")
        self.case = self.store.create_case(
            "Synthetic STIX case", "Fictional case for STIX tests.",
            tags=["synthetic"])
        for entity_type, value in [
                ("domain", "example.test"), ("ip", "192.0.2.42"),
                ("ip", "2001:db8::1"), ("hash", "a" * 64),
                ("url", "https://example.test/path?token=synthetic-secret"),
                ("email", "user@example.test"), ("username", "synthetic-user"),
                ("organization", "Example Org"), ("actor", "Training actor"),
                ("threat-actor", "Synthetic Group"), ("malware", "SyntheticMalware"),
                ("technique", "T1059.001"), ("cve", "CVE-2026-12345"),
                ("product", "Example Product"), ("keyword", "synthetic-keyword"),
                ("domain", "not a domain")]:
            self.store.add_entity(self.case, entity_type, value, "Synthetic label")
        entities = {row["value"]: row["id"]
                    for row in self.store.list_entities(self.case)}
        self.store.add_link(self.case, entities["Training actor"],
                            entities["example.test"],
                            "Synthetic example relation; not an attribution")
        self.store.add_finding(
            self.case, title="Unverified synthetic observation",
            summary="Seen at C:\\Users\\analyst\\evidence.txt with token=synthetic-secret",
            source="Synthetic source", source_url="https://example.com/report",
            observed_at="2026-01-15T10:00:00+00:00",
            event_at="2026-01-14T10:00:00+00:00",
            entity_values=["example.test", "192.0.2.42"],
            severity="high", confidence="low", validation="unverified",
            evidence={"api_key": "evidence-secret", "synthetic": True})
        self.store.add_finding(
            self.case, title="Corroborated synthetic observation",
            summary="Fictional.", observed_at="2026-01-16T10:00:00+00:00",
            entity_values=["203.0.113.7"], severity="medium",
            confidence="high", validation="corroborated")
        self.store.add_finding(
            self.case, title="Disputed synthetic claim", summary="Fictional.",
            observed_at="2026-01-16T11:00:00+00:00", validation="disputed")
        self.store.add_note(self.case, "Synthetic analyst note.")
        self.store.add_attachment(
            self.case, "synthetic-evidence.txt", b"synthetic bytes",
            description="Fictional attachment.", source="Synthetic source",
            collected_by="demo", content_type="text/plain")
        self.raw = export_stix(self.store.snapshot(self.case),
                               exported_at=EXPORTED_AT)
        self.bundle = json.loads(self.raw)
        self.by_type = objects_by_type(self.bundle)

    def test_bundle_structure_and_references(self):
        self.assertEqual(self.bundle["type"], "bundle")
        self.assertTrue(self.bundle["id"].startswith("bundle--"))
        ids = [obj["id"] for obj in self.bundle["objects"]]
        self.assertEqual(len(ids), len(set(ids)))
        for obj in self.bundle["objects"]:
            self.assertEqual(obj["spec_version"], "2.1", obj)
            self.assertTrue(obj["id"].startswith(obj["type"] + "--"), obj)
            if obj["type"] not in SCO_TYPES:
                self.assertRegex(obj["created"], TIMESTAMP)
                self.assertRegex(obj["modified"], TIMESTAMP)
                self.assertLessEqual(obj["created"], obj["modified"])
            for key in ("object_refs",):
                for ref in obj.get(key, []):
                    self.assertIn(ref, ids)
            for key in ("source_ref", "target_ref", "created_by_ref"):
                if obj.get(key):
                    self.assertIn(obj[key], ids)
        for required in ("identity", "grouping", "report", "indicator",
                         "observed-data", "note", "relationship",
                         "domain-name", "ipv4-addr", "ipv6-addr", "url",
                         "email-addr", "user-account", "file", "software",
                         "threat-actor", "malware", "attack-pattern",
                         "vulnerability"):
            self.assertIn(required, self.by_type)
        grouping = self.by_type["grouping"][0]
        report = self.by_type["report"][0]
        self.assertEqual(report["published"], "2026-01-20T12:00:00.000Z")
        self.assertIn("contains-unverified-findings", grouping["labels"])
        content_ids = set(ids) - {grouping["id"], report["id"],
                                  self.by_type["identity"][0]["id"],
                                  self.by_type["marking-definition"][0]["id"]}
        self.assertEqual(set(grouping["object_refs"]), content_ids)
        self.assertEqual(set(report["object_refs"]), content_ids)

    def test_deterministic_ids(self):
        again = json.loads(export_stix(self.store.snapshot(self.case),
                                       exported_at=EXPORTED_AT))
        self.assertEqual([obj["id"] for obj in again["objects"]],
                         [obj["id"] for obj in self.bundle["objects"]])
        # SCO ids follow the STIX 2.1 UUIDv5 contributing-properties rule.
        namespace = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
        domain = self.by_type["domain-name"][0]
        expected = "domain-name--" + str(uuid.uuid5(
            namespace, json.dumps({"value": "example.test"}, sort_keys=True,
                                  separators=(",", ":"))))
        self.assertEqual(domain["id"], expected)

    def test_unverified_marking_and_no_attribution(self):
        notes = {obj.get("abstract"): obj for obj in self.by_type["note"]}
        unverified = notes["Unverified synthetic observation"]
        self.assertIn("unverified", unverified["labels"])
        self.assertIn("severity-high", unverified["labels"])
        self.assertEqual(unverified["confidence"], 30)
        self.assertIn("not corroborated", unverified["content"])
        corroborated = notes["Corroborated synthetic observation"]
        self.assertIn("corroborated", corroborated["labels"])
        self.assertEqual(corroborated["confidence"], 90)
        disputed = notes["Disputed synthetic claim"]
        self.assertIn("disputed", disputed["labels"])
        self.assertNotIn("confidence", disputed)
        for indicator in self.by_type["indicator"]:
            self.assertEqual(indicator["indicator_types"], ["unknown"])
            self.assertEqual(indicator["pattern_type"], "stix")
            self.assertRegex(indicator["valid_from"], TIMESTAMP)
        relationship_types = {obj["relationship_type"]
                              for obj in self.by_type["relationship"]}
        self.assertEqual(relationship_types, {"related-to"})
        self.assertNotIn(b"attributed-to", self.raw)
        self.assertNotIn(b"malicious-activity", self.raw)
        threat_actor = self.by_type["threat-actor"][0]
        self.assertIn("source-label", threat_actor["labels"])
        self.assertIn("unverified", threat_actor["labels"])

    def test_no_local_paths_secrets_or_raw_evidence(self):
        for leaked in (b"synthetic-secret", b"evidence-secret",
                       b"C:\\\\Users", b"stored_name", b"synthetic bytes",
                       str(Path(self.temp.name)).encode()):
            self.assertNotIn(leaked, self.raw)
        url = self.by_type["url"][0]["value"]
        self.assertEqual(url, "https://example.test/path?token=redacted")
        attachment_notes = [obj for obj in self.by_type["note"]
                            if "evidence-attachment" in obj.get("labels", [])]
        self.assertEqual(len(attachment_notes), 1)
        self.assertIn("SHA-256:", attachment_notes[0]["content"])
        self.assertIn("custody log itself is not exported",
                      attachment_notes[0]["content"])

    def test_entity_mapping_details(self):
        attack = self.by_type["attack-pattern"][0]
        self.assertEqual(attack["external_references"][0]["external_id"],
                         "T1059.001")
        self.assertEqual(attack["external_references"][0]["url"],
                         "https://attack.mitre.org/techniques/T1059/001/")
        vulnerability = self.by_type["vulnerability"][0]
        self.assertEqual(vulnerability["name"], "CVE-2026-12345")
        patterns = {obj["pattern"] for obj in self.by_type["indicator"]}
        self.assertIn("[domain-name:value = 'example.test']", patterns)
        self.assertIn("[ipv4-addr:value = '192.0.2.42']", patterns)
        self.assertIn("[file:hashes.'SHA-256' = '" + "a" * 64 + "']", patterns)
        # An invalid domain value is kept as a note, not forced into an SCO.
        contents = [obj["content"] for obj in self.by_type["note"]]
        self.assertTrue(any("not a domain" in content for content in contents))

    def test_empty_case_still_valid_shape(self):
        empty = self.store.create_case("Empty synthetic case")
        bundle = json.loads(export_stix(self.store.snapshot(empty),
                                        exported_at=EXPORTED_AT))
        by_type = objects_by_type(bundle)
        self.assertEqual(set(by_type), {"identity", "grouping", "report",
                                       "marking-definition"})
        identity_id = by_type["identity"][0]["id"]
        self.assertEqual(by_type["grouping"][0]["object_refs"], [identity_id])
        self.assertEqual(by_type["report"][0]["object_refs"], [identity_id])


if __name__ == "__main__":
    unittest.main()
