import tempfile
import unittest

from fastapi.testclient import TestClient

from app.main import create_app
from app.models import AppSetting
from app.security import hash_api_key, verify_api_key


class IngestionTests(unittest.TestCase):
    def setUp(self):
        self.database_file = tempfile.NamedTemporaryFile(suffix=".db")
        self.database_url = f"sqlite:///{self.database_file.name}"
        self.app = create_app(self.database_url)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.session_factory = self.app.state.session_factory
        with self.session_factory.begin() as db:
            db.add(AppSetting(key="ingest_api_key_hash", value=hash_api_key("test-key")))

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.database_file.close()

    def test_suricata_event_is_normalized_and_deduplicated(self):
        payload = {
            "timestamp": "2025-01-02T03:04:05Z",
            "event_type": "alert",
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "proto": "TCP",
            "alert": {"signature": "ET SCAN test signature", "severity": 1},
        }
        first = self.client.post("/api/v1/ingest/suricata", json=payload, headers={"X-API-Key": "test-key"})
        second = self.client.post("/api/v1/ingest/suricata", json=payload, headers={"X-API-Key": "test-key"})
        self.assertEqual(first.status_code, 202)
        self.assertTrue(first.json()["created"])
        self.assertFalse(second.json()["created"])

    def test_ingestion_rejects_missing_or_invalid_key(self):
        payload = {"event_type": "alert", "alert": {"signature": "sample", "severity": 2}}
        self.assertEqual(self.client.post("/api/v1/ingest/suricata", json=payload).status_code, 401)
        self.assertEqual(
            self.client.post("/api/v1/ingest/suricata", json=payload, headers={"X-API-Key": "wrong"}).status_code,
            401,
        )

    def test_dashboard_and_static_assets_load(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/static/dashboard.js").status_code, 200)

    def test_api_key_uses_salted_scrypt_hash(self):
        with self.session_factory() as db:
            saved_hash = db.get(AppSetting, "ingest_api_key_hash").value
        self.assertTrue(saved_hash.startswith("scrypt$"))
        self.assertNotIn("test-key", saved_hash)
        self.assertTrue(verify_api_key("test-key", saved_hash))
        self.assertFalse(verify_api_key("incorrect", saved_hash))

    def test_suricata_signature_generates_alert_and_dashboard_is_protected(self):
        payload = {
            "timestamp": "2025-01-02T03:04:05Z",
            "event_type": "alert",
            "src_ip": "192.0.2.10",
            "alert": {"signature": "ET SCAN test signature", "severity": 2},
        }
        self.client.post("/api/v1/ingest/suricata", json=payload, headers={"X-API-Key": "test-key"})
        self.assertEqual(self.client.get("/api/v1/dashboard").status_code, 401)
        dashboard = self.client.get("/api/v1/dashboard", headers={"X-API-Key": "test-key"})
        self.assertEqual(dashboard.json()["total_events"], 1)
        self.assertEqual(dashboard.json()["total_alerts"], 1)

    def test_authentication_rule_waits_for_five_events(self):
        headers = {"X-API-Key": "test-key"}
        for attempt in range(4):
            response = self.client.post(
                "/api/v1/ingest/events",
                headers=headers,
                json={
                    "timestamp": f"2025-01-02T03:04:0{attempt}Z",
                    "category": "authentication_failure",
                    "source_ip": "192.0.2.55",
                },
            )
            self.assertEqual(response.status_code, 202)
        self.assertEqual(self.client.get("/api/v1/alerts", headers=headers).json(), [])
        self.client.post(
            "/api/v1/ingest/events",
            headers=headers,
            json={
                "timestamp": "2025-01-02T03:04:05Z",
                "category": "authentication_failure",
                "source_ip": "192.0.2.55",
            },
        )
        alerts = self.client.get("/api/v1/alerts", headers=headers).json()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "AUTH-001")


if __name__ == "__main__":
    unittest.main()
