import json
import re
import tempfile
import unittest
import uuid
from pathlib import Path

from casehunter.navigator_misp_export import (
    export_misp,
    export_navigator_layer,
)
from casehunter.storage import Store

EXPORTED_AT = "2026-01-20T12:00:00+00:00"
TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class NavigatorMispExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "test.db")
        self.case = self.store.create_case(
            "Synthetic CTI case", "Fictional case for export tests.",
            tags=["synthetic"])
        for entity_type, value in [
                ("domain", "example.test"), ("ip", "192.0.2.42"),
                ("url", "https://example.test/path?token=synthetic-secret"),
                ("email", "user@example.test"),
                ("hash_sha256", "a" * 64), ("hash_md5", "b" * 32),
                ("registry_key", r"HKCU\Software\Synthetic"),
                ("mutex", "SyntheticMutex"),
                ("cve", "CVE-2026-12345"),
                ("technique", "T1059.001"), ("technique", "T1071.001"),
                ("technique", "PowerShell"),
                ("threat-actor", "Synthetic Group"),
                ("malware", "SyntheticMalware"),
                ("username", "synthetic-user"),
                ("domain", "not a domain")]:
            self.store.add_entity(self.case, entity_type, value,
                                  "Synthetic label")
        entities = {row["value"]: row["id"]
                    for row in self.store.list_entities(self.case)}
        self.store.add_link(self.case, entities["Synthetic Group"],
                            entities["example.test"],
                            "Synthetic example relation; not an attribution")
        self.store.add_finding(
            self.case, title="Unverified synthetic observation",
            summary="Seen at C:\\Users\\analyst\\evidence.txt with "
                    "token=synthetic-secret",
            source="Synthetic source",
            source_url="https://example.com/report?token=synthetic-secret",
            observed_at="2026-01-15T10:00:00+00:00",
            entity_values=["example.test", "T1059.001"],
            severity="high", confidence="low", validation="unverified",
            evidence={"api_key": "evidence-secret", "synthetic": True})
        self.store.add_finding(
            self.case, title="Corroborated synthetic observation",
            summary="Fictional.", observed_at="2026-01-16T10:00:00+00:00",
            entity_values=["T1059.001", "203.0.113.7"],
            severity="medium", confidence="high",
            validation="corroborated")
        # Technique mentioned only by a finding, never recorded as entity.
        self.store.add_finding(
            self.case, title="Finding-only technique",
            summary="Fictional.", observed_at="2026-01-16T11:00:00+00:00",
            entity_values=["T1105"], confidence="medium",
            validation="unverified")
        # Disputed-only technique: must be marked and stay unscored even
        # though the disputed finding claims high confidence.
        self.store.add_finding(
            self.case, title="Disputed synthetic claim", summary="Fictional.",
            observed_at="2026-01-16T12:00:00+00:00",
            entity_values=["T1027"], confidence="high",
            validation="disputed")
        self.store.add_attachment(
            self.case, "synthetic-evidence.txt", b"synthetic bytes",
            description="Fictional attachment.", source="Synthetic source",
            collected_by="demo", content_type="text/plain")
        snapshot = self.store.snapshot(self.case)
        self.layer_raw = export_navigator_layer(snapshot,
                                                exported_at=EXPORTED_AT)
        self.layer = json.loads(self.layer_raw)
        self.misp_raw = export_misp(snapshot, exported_at=EXPORTED_AT)
        self.event = json.loads(self.misp_raw)["Event"]

    # --- Navigator ---------------------------------------------------------

    def test_navigator_layer_structure(self):
        layer = self.layer
        self.assertEqual(layer["versions"], {"navigator": "4.9.0",
                                             "layer": "4.5"})
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertIn("Synthetic CTI case", layer["name"])
        self.assertEqual(layer["gradient"]["minValue"], 0)
        self.assertEqual(layer["gradient"]["maxValue"], 100)
        self.assertTrue(layer["legendItems"])
        ids = [entry["techniqueID"] for entry in layer["techniques"]]
        # Entity techniques plus finding-only mentions; the technique
        # entity without an ID is counted in the description, not placed.
        self.assertEqual(ids, ["T1027", "T1059.001", "T1071.001", "T1105"])
        self.assertIn("1 technique entity without a technique ID",
                      layer["description"])
        self.assertIn("enterprise-attack", layer["description"])
        for entry in layer["techniques"]:
            self.assertRegex(entry["techniqueID"], TECHNIQUE_ID)
            self.assertTrue(entry["enabled"])
            self.assertNotIn("tactic", entry)
            self.assertTrue(entry["comment"])
            self.assertTrue(all(set(item) == {"name", "value"}
                                for item in entry["metadata"]))
            self.assertEqual(entry["links"][0]["url"],
                             "https://attack.mitre.org/techniques/"
                             + entry["techniqueID"].replace(".", "/") + "/")

    def test_navigator_scores_and_unverified_marking(self):
        by_id = {entry["techniqueID"]: entry
                 for entry in self.layer["techniques"]}
        # Highest non-disputed analyst confidence: high -> 90.
        mixed = by_id["T1059.001"]
        self.assertEqual(mixed["score"], 90)
        self.assertIn("⚠ NOT CORROBORATED", mixed["comment"])
        self.assertIn("mixed", mixed["comment"])
        self.assertIn("Unverified synthetic observation", mixed["comment"])
        self.assertIn("Corroborated synthetic observation",
                      mixed["comment"])
        self.assertIn("does not attribute", mixed["comment"])
        metadata = {item["name"]: item["value"]
                    for item in mixed["metadata"]}
        self.assertEqual(metadata["finding_count"], "2")
        self.assertEqual(metadata["entity_recorded"], "yes")
        # Finding-only technique, medium confidence -> 60, unverified.
        finding_only = by_id["T1105"]
        self.assertEqual(finding_only["score"], 60)
        self.assertIn("⚠ NOT CORROBORATED", finding_only["comment"])
        metadata = {item["name"]: item["value"]
                    for item in finding_only["metadata"]}
        self.assertEqual(metadata["entity_recorded"], "no")
        # Entity-only technique: unverified and unscored, never invented.
        entity_only = by_id["T1071.001"]
        self.assertNotIn("score", entity_only)
        self.assertIn("⚠ NOT CORROBORATED", entity_only["comment"])
        self.assertIn("recorded as a technique entity",
                      entity_only["comment"])
        # Disputed-only: marked disputed, disputed confidence excluded.
        disputed = by_id["T1027"]
        self.assertNotIn("score", disputed)
        self.assertIn("Validation: disputed", disputed["comment"])

    # --- MISP --------------------------------------------------------------

    def test_misp_event_structure(self):
        event = self.event
        uuid.UUID(event["uuid"])  # parses as a UUID
        self.assertFalse(event["published"])
        self.assertEqual(event["distribution"], "0")
        self.assertEqual(event["sharing_group_id"], "0")
        self.assertEqual(event["threat_level_id"], "4")  # undefined
        self.assertEqual(event["analysis"], "0")  # case still open
        self.assertRegex(event["date"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(event["publish_timestamp"], "0")
        self.assertIn("Synthetic CTI case", event["info"])
        self.assertEqual(int(event["attribute_count"]),
                         len(event["Attribute"]))
        tag_names = [tag["name"] for tag in event["Tag"]]
        self.assertIn("casehunter", tag_names)
        self.assertIn("casehunter:contains-not-corroborated-findings",
                      tag_names)
        self.assertIn("synthetic", tag_names)
        for attribute in event["Attribute"]:
            uuid.UUID(attribute["uuid"])
            self.assertTrue(attribute["category"])
            self.assertTrue(attribute["type"])
            self.assertTrue(attribute["value"])
            # Nothing is actionable on export.
            self.assertIs(attribute["to_ids"], False)
            self.assertEqual(attribute["distribution"], "5")
            self.assertIs(attribute["deleted"], False)
        # Deterministic ids: re-exporting the unchanged case is stable.
        again = json.loads(export_misp(self.store.snapshot(self.case),
                                       exported_at=EXPORTED_AT))["Event"]
        self.assertEqual(again["uuid"], event["uuid"])
        self.assertEqual([item["uuid"] for item in again["Attribute"]],
                         [item["uuid"] for item in event["Attribute"]])

    def test_misp_attribute_mapping_and_honesty(self):
        by_value = {}
        for attribute in self.event["Attribute"]:
            by_value.setdefault(attribute["value"], []).append(attribute)

        def only(value):
            self.assertIn(value, by_value)
            return by_value[value][0]

        domain = only("example.test")
        self.assertEqual((domain["category"], domain["type"]),
                         ("Network activity", "domain"))
        self.assertIn("Validation: unverified", domain["comment"])
        self.assertIn("analyst confidence: low", domain["comment"])
        self.assertEqual((only("192.0.2.42")["category"],
                          only("192.0.2.42")["type"]),
                         ("Network activity", "ip-dst"))
        self.assertIn("does not record IP direction",
                      only("192.0.2.42")["comment"])
        # Finding-only IP mention is included too.
        self.assertIn("203.0.113.7", by_value)
        url = only("https://example.test/path?token=redacted")
        self.assertEqual(url["type"], "url")
        self.assertEqual(only("a" * 64)["type"], "sha256")
        self.assertEqual(only("a" * 64)["category"], "Artifacts dropped")
        self.assertEqual(only("b" * 32)["type"], "md5")
        self.assertEqual(only(r"HKCU\Software\Synthetic")["type"], "regkey")
        self.assertEqual(only("SyntheticMutex")["type"], "mutex")
        cve = only("CVE-2026-12345")
        self.assertEqual((cve["category"], cve["type"]),
                         ("External analysis", "vulnerability"))
        technique = only("MITRE ATT&CK technique T1059.001")
        self.assertEqual((technique["category"], technique["type"]),
                         ("Other", "text"))
        self.assertIn("not a MISP galaxy cluster", technique["comment"])
        # Source labels never land in MISP's Attribution category.
        actor = only("Threat actor (source label, not verified "
                     "attribution): Synthetic Group")
        self.assertEqual(actor["category"], "Other")
        self.assertNotIn("Attribution",
                         {item["category"]
                          for item in self.event["Attribute"]})
        self.assertIn("Malware (source label, not verified): "
                      "SyntheticMalware", by_value)
        # Invalid domain value is kept as text, not forced into a type.
        self.assertIn("domain: not a domain", by_value)
        # Findings travel as marked context comments; links as references.
        comments = [item["value"] for item in self.event["Attribute"]
                    if item["type"] == "comment"]
        self.assertTrue(any("⚠ NOT CORROBORATED" in value
                            and "Unverified synthetic observation" in value
                            for value in comments))
        self.assertTrue(any("Analyst link:" in value
                            and "does not prove" in value
                            for value in comments))
        link = only("https://example.com/report?token=redacted")
        self.assertEqual((link["category"], link["type"]),
                         ("Internal reference", "link"))

    # --- Redaction and empty cases ------------------------------------------

    def test_no_local_paths_secrets_or_raw_evidence(self):
        for raw in (self.layer_raw, self.misp_raw):
            for leaked in (b"synthetic-secret", b"evidence-secret",
                           b"C:\\\\Users", b"stored_name",
                           b"synthetic bytes",
                           str(Path(self.temp.name)).encode()):
                self.assertNotIn(leaked, raw)
        # The Navigator layer never names the source-labelled actor.
        self.assertNotIn(b"Synthetic Group", self.layer_raw)
        self.assertNotIn(b"SyntheticMalware", self.layer_raw)

    def test_empty_case_still_valid_shape(self):
        empty = self.store.create_case("Empty synthetic case")
        snapshot = self.store.snapshot(empty)
        layer = json.loads(export_navigator_layer(
            snapshot, exported_at=EXPORTED_AT))
        self.assertEqual(layer["techniques"], [])
        self.assertIn("no technique IDs", layer["description"])
        event = json.loads(export_misp(snapshot,
                                       exported_at=EXPORTED_AT))["Event"]
        self.assertEqual(event["attribute_count"], "1")
        self.assertEqual(event["Attribute"][0]["type"], "comment")
        self.assertIn("Empty synthetic case",
                      event["Attribute"][0]["value"])


if __name__ == "__main__":
    unittest.main()
