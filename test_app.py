"""Automated Test Suite for AI-Based Phishing Detection System.

Covers message & URL detection, edge cases, Unicode, oversized payloads,
model loading failures, database persistence across restarts, search/filtering,
and CSV & PDF exports.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

# Isolate test database before importing app
_TEST_DIR = tempfile.mkdtemp()
_TEST_DB = os.path.join(_TEST_DIR, "test_history.db")
os.environ["HISTORY_DB_PATH"] = _TEST_DB
os.environ["RATELIMIT_ENABLED"] = "false"
os.environ["SECRET_KEY"] = "test-secret-key-for-unit-tests"

from app import app, init_storage, message_detector, url_detector
from detector.message_detector import MessageDetector
from detector.url_detector import URLDetector
from models import db


class PhishingDetectionTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_storage()

    def setUp(self):
        self.client = app.test_client()
        self.client.testing = True

    def test_01_models_loaded_and_health(self):
        """Verify ML models are loaded and /api/health reports healthy."""
        self.assertTrue(message_detector.model_loaded)
        self.assertTrue(url_detector.model_loaded)
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertEqual(data["status"], "healthy")
        self.assertEqual(data["components"]["database_backend"], "sqlite")
        self.assertTrue(data["components"]["history_db_available"])

    def test_02_phishing_and_legitimate_email(self):
        """Test phishing email and legitimate email classification + explainability."""
        phish = self.client.post(
            "/api/analyze/message",
            data=json.dumps({
                "mode": "email",
                "subject": "URGENT: Your PayPal account has been suspended",
                "text": "Click here immediately to confirm your password and restore access: http://paypal-verify-account.xyz/login",
            }),
            content_type="application/json",
        )
        self.assertEqual(phish.status_code, 200)
        pdata = json.loads(phish.data)
        self.assertIn(pdata["verdict"], ("Likely Phishing", "Suspicious"))
        self.assertGreaterEqual(pdata["risk_score"], 30)
        self.assertTrue(pdata["explanation"])
        self.assertGreater(len(pdata["indicators"]), 0)

        safe = self.client.post(
            "/api/analyze/message",
            data=json.dumps({
                "mode": "email",
                "subject": "Weekly Engineering Team Notes",
                "text": "Hi team, please find attached the meeting notes from yesterday's sync. Safe travels to those attending the conference.",
            }),
            content_type="application/json",
        )
        self.assertEqual(safe.status_code, 200)
        sdata = json.loads(safe.data)
        self.assertEqual(sdata["verdict"], "Safe")
        self.assertEqual(sdata["risk_level"], "Low")
        self.assertLess(sdata["risk_score"], 30)

    def test_03_sms_smishing_and_legitimate_sms(self):
        """Test SMS smishing vs legitimate SMS (including benign OTP notice)."""
        smish = self.client.post(
            "/api/analyze/message",
            data=json.dumps({
                "mode": "sms",
                "text": "USPS: Your package could not be delivered due to unpaid customs fee of $2.99. Pay now: http://bit.ly/3x8AbCd",
            }),
            content_type="application/json",
        )
        self.assertEqual(smish.status_code, 200)
        self.assertIn(json.loads(smish.data)["verdict"], ("Likely Phishing", "Suspicious"))

        legit_sms = self.client.post(
            "/api/analyze/message",
            data=json.dumps({
                "mode": "sms",
                "text": "Your Google verification code is 512904. Do not share this code with anyone.",
            }),
            content_type="application/json",
        )
        self.assertEqual(legit_sms.status_code, 200)
        self.assertEqual(json.loads(legit_sms.data)["verdict"], "Safe")

    def test_04_general_suspicious_text(self):
        """Test general text scam detection (crypto/prize/CEO)."""
        res = self.client.post(
            "/api/analyze/message",
            data=json.dumps({
                "mode": "text",
                "text": "Congratulations! You won $50,000 in the lottery. Send your bank details and wire transfer fee to claim your prize now.",
            }),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn(data["verdict"], ("Likely Phishing", "Suspicious"))

    def test_05_url_detection_variants(self):
        """Test safe URLs, malicious IP/brand/punycode URLs, and invalid URLs."""
        safe = self.client.post(
            "/api/analyze/url",
            data=json.dumps({"url": "https://en.wikipedia.org/wiki/Phishing"}),
            content_type="application/json",
        )
        self.assertEqual(safe.status_code, 200)
        self.assertEqual(json.loads(safe.data)["verdict"], "Safe")

        ip_url = self.client.post(
            "/api/analyze/url",
            data=json.dumps({"url": "http://192.168.1.100/chase-online-login/verify.html"}),
            content_type="application/json",
        )
        self.assertEqual(ip_url.status_code, 200)
        ip_data = json.loads(ip_url.data)
        self.assertEqual(ip_data["verdict"], "Likely Phishing")
        self.assertTrue(any("IP" in i["category"] for i in ip_data["indicators"]))

        puny_url = self.client.post(
            "/api/analyze/url",
            data=json.dumps({"url": "https://xn--pple-43d.com/login?redirect=http://evil.xyz"}),
            content_type="application/json",
        )
        self.assertEqual(puny_url.status_code, 200)
        puny_data = json.loads(puny_url.data)
        self.assertIn(puny_data["verdict"], ("Likely Phishing", "Suspicious"))
        self.assertTrue(any("Homograph" in i["category"] for i in puny_data["indicators"]))

        invalid_url = self.client.post(
            "/api/analyze/url",
            data=json.dumps({"url": "://"}),
            content_type="application/json",
        )
        self.assertEqual(invalid_url.status_code, 200)
        self.assertEqual(json.loads(invalid_url.data)["verdict"], "Invalid")

    def test_06_edge_cases_unicode_and_errors(self):
        """Test empty inputs, oversized inputs, Unicode, unusual chars, and API errors."""
        self.assertEqual(
            self.client.post("/api/analyze/message", data=json.dumps({"mode": "sms", "text": "   "}), content_type="application/json").status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/api/analyze/message", data=json.dumps({"mode": "invalid", "text": "hi"}), content_type="application/json").status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/api/analyze/message", data="not-json", content_type="text/plain").status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/api/analyze/message", data=json.dumps({"mode": "text", "text": "A" * 20001}), content_type="application/json").status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/api/analyze/url", data=json.dumps({"url": ""}), content_type="application/json").status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/api/analyze/url", data=json.dumps({"url": "https://example.com/" + "a" * 2000}), content_type="application/json").status_code,
            400,
        )
        uni = self.client.post(
            "/api/analyze/message",
            data=json.dumps({"mode": "text", "text": "Héllo! Verification \u200b urgent account check 😊"}),
            content_type="application/json",
        )
        self.assertEqual(uni.status_code, 200)

    def test_07_model_loading_failure_fallback(self):
        """Verify detectors fall back cleanly to heuristic mode when model files are missing."""
        msg_fb = MessageDetector(model_path="/nonexistent/m.pkl", vectorizer_path="/nonexistent/v.pkl")
        self.assertFalse(msg_fb.model_loaded)
        res_m = msg_fb.analyze("URGENT: Verify your password immediately at http://bit.ly/abc", mode="email")
        self.assertIn(res_m["verdict"], ("Likely Phishing", "Suspicious"))

        url_fb = URLDetector(model_path="/nonexistent/u.pkl")
        self.assertFalse(url_fb.model_loaded)
        res_u = url_fb.analyze("http://192.168.1.50/paypal/login")
        self.assertEqual(res_u["verdict"], "Likely Phishing")

    def test_08_history_filtering_exports_and_persistence(self):
        """Test scan history persistence, filtering, deletion, CSV/PDF export, and restart survival."""
        self.assertEqual(self.client.post("/api/history/clear").status_code, 200)

        r1 = self.client.post(
            "/api/analyze/message",
            data=json.dumps({"mode": "sms", "text": "USPS: Pay $2.99 customs fee at http://tinyurl.com/abc"}),
            content_type="application/json",
        )
        uuid1 = json.loads(r1.data)["scan_uuid"]
        self.assertIsNotNone(uuid1)

        r2 = self.client.post(
            "/api/analyze/url",
            data=json.dumps({"url": "https://docs.python.org/3/"}),
            content_type="application/json",
        )
        uuid2 = json.loads(r2.data)["scan_uuid"]

        h_all = json.loads(self.client.get("/api/history").data)
        self.assertEqual(h_all["total"], 2)

        h_url = json.loads(self.client.get("/api/history?mode=URL").data)
        self.assertEqual(h_url["total"], 1)
        self.assertEqual(h_url["history"][0]["scan_uuid"], uuid2)

        an = json.loads(self.client.get("/api/analytics").data)
        self.assertEqual(an["total_scans"], 2)
        self.assertEqual(an["url_scans"], 1)

        csv_res = self.client.get("/api/history/export/csv")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("text/csv", csv_res.content_type)
        self.assertIn(uuid1, csv_res.data.decode("utf-8"))

        pdf_res = self.client.get(f"/api/history/{uuid1}/pdf")
        self.assertEqual(pdf_res.status_code, 200)
        self.assertTrue(pdf_res.data.startswith(b"%PDF"))

        # Simulate restart / session disposal & verify records remain in DB
        with app.app_context():
            db.session.remove()
            db.engine.dispose()

        after_restart = json.loads(self.client.get("/api/history").data)
        self.assertEqual(after_restart["total"], 2)

        # Individual delete & clear history
        self.assertEqual(self.client.delete(f"/api/history/{uuid1}").status_code, 200)
        self.assertEqual(json.loads(self.client.get("/api/history").data)["total"], 1)
        self.assertEqual(self.client.post("/api/history/clear").status_code, 200)
        self.assertEqual(json.loads(self.client.get("/api/history").data)["total"], 0)


if __name__ == "__main__":
    unittest.main()
