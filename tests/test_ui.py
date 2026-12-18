import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from casehunter.storage import Store


class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = patch.dict(os.environ, {"CASEHUNTER_DATA_DIR": self.temp.name, "HUNTER_SUITE_DIR": str(Path(self.temp.name) / 'suite')})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py")).run(timeout=30)

    def assert_clean(self):
        self.assertEqual(len(self.app.exception), 0, [item.message for item in self.app.exception])

    def test_empty_startup_and_synthetic_demo_in_both_languages(self):
        self.assert_clean()
        next(button for button in self.app.button if button.label == "Crear demo con datos sintéticos").click().run(timeout=30)
        self.assert_clean()
        self.assertEqual(self.app.metric[2].value, "1")
        self.assertEqual(self.app.metric[3].value, "2")
        self.assertEqual(len(self.app.tabs), 8)
        self.assertEqual(self.app.metric[4].value, "1")
        downloads = [button.label for button in self.app.download_button]
        self.assertIn("Descargar capa ATT&CK Navigator", downloads)
        self.assertIn("Descargar evento MISP", downloads)
        self.app.selectbox(key="ui_language").select("en").run(timeout=30)
        downloads = [button.label for button in self.app.download_button]
        self.assertIn("Download ATT&CK Navigator layer", downloads)
        self.assertIn("Download MISP event", downloads)
        self.assert_clean()
        self.assertEqual(self.app.tabs[1].label, "Findings")
        self.assertEqual(self.app.tabs[2].label, "Evidence")
        self.assertTrue(any("synthetic" in item.value.lower() for item in self.app.info))

    def test_new_case_validation_and_persisted_note(self):
        next(button for button in self.app.button if button.label == "Crear expediente").click().run(timeout=30)
        self.assert_clean()
        self.assertTrue(self.app.error)
        next(field for field in self.app.text_input if field.label == "Título").input("UI investigation")
        next(button for button in self.app.button if button.label == "Crear expediente").click().run(timeout=30)
        self.assert_clean()
        next(field for field in self.app.text_area if field.label == "Nueva nota del analista").input("A dated analyst note")
        next(button for button in self.app.button if button.label == "Guardar nota fechada").click().run(timeout=30)
        self.assert_clean()
        self.assertTrue(any(item.value == "A dated analyst note" for item in self.app.text))

    def test_evidence_tab_verifies_seeded_attachment_and_rejects_empty_upload(self):
        store = Store()
        case = store.create_case("UI evidence")
        attachment_id = store.add_attachment(case, "synthetic-ui.txt", b"ui synthetic bytes",
                                             collected_by="synthetic analyst")
        self.app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py")).run(timeout=30)
        self.assert_clean()
        self.assertEqual(self.app.metric[4].value, "1")
        # Submitting the upload form without a file saves nothing.
        next(button for button in self.app.button
             if button.label == "Guardar adjunto y registrar custodia").click().run(timeout=30)
        self.assert_clean()
        self.assertTrue(self.app.error)
        self.assertEqual(len(store.list_attachments(case)), 1)
        next(button for button in self.app.button
             if button.label.startswith("Verificar SHA-256")).click().run(timeout=30)
        self.assert_clean()
        self.assertTrue(any("Verificación correcta" in item.value for item in self.app.success))
        self.assertEqual([event["event_type"] for event in store.list_custody_events(case, attachment_id)],
                         ["added", "verified"])


if __name__ == "__main__":
    unittest.main()
