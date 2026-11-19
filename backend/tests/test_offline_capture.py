import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from analysis.aggregator import aggregate
from analysis.cvss_scorer import score_finding
from analysis.offline_capture import MAX_BYTES, analyze


class OfflineCaptureTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.registry = Path(folder.name) / "registry.json"
        self.host = "fixture.example"
        self.entry = {"host": self.host, "modes": ["quick"]}
        self.registry.write_text(json.dumps({"targets": [self.entry]}))
        self.record = {"host": self.host, "observed_at": "2025-05-15T12:00:00Z"}
        for name in ("socket.getaddrinfo", "socket.socket", "subprocess.Popen"):
            self.enterContext(patch(name, side_effect=AssertionError("Unexpected network or subprocess")))

    def run_capture(self, **sections):
        return analyze(json.dumps({**self.record, **sections}).encode(), self.host, self.registry)

    def tls(self, **options):
        return {"protocol": "TLSv1.3", "not_before": "2025-05-01T00:00:00Z",
                "not_after": "2025-06-01T00:00:00Z", **options}

    def test_valid_observation_is_empty_not_comprehensive_tls_verdict(self):
        self.assertEqual(self.run_capture(tls=self.tls())["module_results"][0]["findings"], [])

    def test_expired_and_legacy_protocol_are_distinct(self):
        result = self.run_capture(tls=self.tls(protocol="TLSv1.1", not_after="2025-05-10T00:00:00Z"))
        findings = result["module_results"][0]["findings"]
        self.assertEqual([f["type"] for f in findings], ["tls11_enabled", "cert_expired"])
        self.assertTrue(all(f["confidence"] == "unverified" for f in findings))

    def test_dates_compare_instants_and_include_endpoint(self):
        self.record["observed_at"] = "2025-06-01T02:00:00+02:00"
        self.assertFalse(self.run_capture(tls=self.tls())["module_results"][0]["findings"])
        self.record["observed_at"] = "2025-04-01T00:00:00Z"
        self.assertEqual(self.run_capture(tls=self.tls())["module_results"][0]["findings"][0]["type"], "cert_not_yet_valid")

    def test_ambiguous_or_incomplete_tls_rejected(self):
        for tls in ({}, self.tls(protocol="unknown"), self.tls(not_after="2025-01-01T00:00:00Z"),
                    self.tls(not_before="2025-05-01")):
            with self.subTest(tls=tls), self.assertRaises(ValueError):
                self.run_capture(tls=tls)

    def test_fingerprints_allowlisted_advertisements_only(self):
        result = self.run_capture(headers={"Server": "nginx/1.0 private-marker", "Set-Cookie": "private-marker",
                                           "X-Powered-By": "PHP/8.3"})
        findings = result["module_results"][0]["findings"]
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(score_finding(f)["cvss_score"] == 0 for f in findings))
        self.assertNotIn("private-marker", json.dumps(result))

    def test_unrecognized_product_does_not_create_finding(self):
        self.assertFalse(self.run_capture(headers={"Server": "nginxlookalike"})["module_results"][0]["findings"])

    def test_invalid_headers_reject_entire_capture(self):
        for headers in ({"Server": "nginx\r\nInjected: x"}, {"server": "x", "Server": "y"}, {"server": []},
                        {"server name": "Caddy"}, {"Server": "Caddy\x00untrusted"}):
            with self.subTest(headers=headers), self.assertRaises(ValueError):
                self.run_capture(headers=headers, tls=self.tls())

    def test_input_limit_and_duplicate_keys(self):
        for raw in (b"x" * (MAX_BYTES + 1), b'{"host":"fixture.example","host":"fixture.example"}'):
            with self.assertRaises(ValueError):
                analyze(raw, self.host, self.registry)

    def test_unapproved_or_revoked_scope_returns_no_results(self):
        with self.assertRaises(PermissionError):
            self.run_capture(host="other.example", tls=self.tls())
        for entry in ({**self.entry, "revoked": True}, {**self.entry, "modes": ["full"]}):
            self.registry.write_text(json.dumps({"targets": [entry]}))
            with self.assertRaises(PermissionError):
                self.run_capture(headers={})

    def test_final_approval_rechecked(self):
        with patch("analysis.offline_capture.can_start_scan", side_effect=[True, False]), self.assertRaises(PermissionError):
            self.run_capture(tls=self.tls())

    def test_serialized_evidence_round_trip_and_report_aggregation(self):
        raw = json.dumps({**self.record, "tls": self.tls(protocol="TLSv1"), "headers": {"Server": "Caddy"}}).encode()
        output = json.loads(json.dumps(analyze(raw, self.host, self.registry)))
        self.assertEqual(output["sha256"], hashlib.sha256(raw).hexdigest())
        merged = aggregate(output["module_results"])
        self.assertEqual({f["module"] for f in merged["findings"]}, {"ssl_tls", "tech_fingerprint"})
        self.assertEqual(merged["total"], 2)
