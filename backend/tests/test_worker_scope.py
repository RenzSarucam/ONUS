import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch, call

from tasks.dispatch import dispatch_scan
from tasks.celery_app import app  # Boot before per-test admission settings are patched.


class WorkerScopeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        registry = self.registry = Path(tmp.name) / "targets.json"
        self.host = "juiceshop.test"
        registry.write_text(json.dumps({"targets": [{"host": self.host, "modes": ["quick"]}]}))
        self.enterContext(patch("target_policy.TARGET_FILE", registry))
        self.enterContext(patch.dict(os.environ, ONUS_LOCAL_LAB_JUICESHOP="1"))
        self.scan = SimpleNamespace(domain=self.host, authorized=True, credentialed=False, scan_type="quick", status="running")
        db = MagicMock()
        db.query.return_value.filter.return_value.first.return_value = self.scan
        self.enterContext(patch("database.SessionLocal", return_value=db))
        self.enterContext(patch("tasks.dispatch.settings.REQUIRE_AUTH", False))
        self.enterContext(patch("tasks.dispatch.settings.REQUIRE_DOMAIN_VERIFICATION", False))
        self.enterContext(patch("tasks.dispatch.settings.SCANNER_BACKEND", "local"))
        self.enterContext(patch("tasks.auth_store.get_scan_auth", return_value=None))
        self.dns = self.enterContext(patch("net_guard.assert_public_host"))
        self.tool = self.enterContext(patch("tasks.dispatch._pure_fn")).return_value
        self.tool.return_value = {"status": "success"}

    def assert_denied(self, module="headers", host=None):
        result = dispatch_scan(module, "test-id", host or self.host)
        self.assertEqual(result["status"], "failed")
        self.dns.assert_not_called()
        self.tool.assert_not_called()

    def test_unapproved_job_target(self):
        self.scan.domain = "outside.invalid"
        self.assert_denied(host=self.scan.domain)

    def test_mismatched_job_target(self):
        self.scan.domain = "different.invalid"
        self.assert_denied()

    def test_cancelled(self):
        self.scan.status = "cancelled"
        self.assert_denied()

    def test_revoked_or_invalid_registry(self):
        for contents in ("{}", "{", '{"targets":null}'):
            with self.subTest(contents=contents):
                self.registry.write_text(contents)
                self.assert_denied()

    def test_missing_consent(self):
        self.scan.authorized = False
        self.assert_denied()

    def test_hosted_scan_without_owner(self):
        self.scan.user_id = None
        with patch("tasks.dispatch.settings.REQUIRE_AUTH", True):
            self.assert_denied()

    def test_full_mode_on_quick_only_registry_entry(self):
        self.scan.scan_type = "full"
        self.assert_denied()

    def test_credentials_require_explicit_approval(self):
        self.scan.domain = "fixture.example"
        self.scan.scan_type = "full"
        self.registry.write_text(json.dumps({"targets": [{"host": self.scan.domain, "modes": ["full"]}]}))
        with patch("tasks.auth_store.get_scan_auth", return_value={"login_url": "https://fixture.example/login"}):
            self.assert_denied("webscan", self.scan.domain)

    def test_active_module_in_quick(self):
        self.assert_denied("enumeration")

    def test_lab_disabled(self):
        with patch.dict(os.environ, ONUS_LOCAL_LAB_JUICESHOP="0"):
            self.assert_denied()

    def test_uncontained_quick_subprocess_is_skipped(self):
        self.assertEqual(dispatch_scan("tech_fingerprint", "test-id", self.host)["status"], "skipped")
        self.tool.assert_not_called()

    def test_legacy_or_credentialed_job_is_refused(self):
        for intent in (None, True):
            self.scan.credentialed = intent
            self.assert_denied()

    def test_only_guarded_headers_reaches_transport_admission(self):
        from tasks.base_task import SCAN_MODULE_IDS
        self.scan.domain = "fixture.example"
        self.scan.scan_type = "full"
        self.registry.write_text(json.dumps({"targets": [{"host": self.scan.domain, "modes": ["full"]}]}))
        for module in SCAN_MODULE_IDS:
            with self.subTest(module=module):
                self.tool.reset_mock()
                self.dns.reset_mock()
                result = dispatch_scan(module, "test-id", self.scan.domain)
                if module == "headers":
                    self.assertEqual(result["status"], "success")
                    self.tool.assert_called_once()
                else:
                    self.assertEqual(result["status"], "skipped")
                    self.tool.assert_not_called()
                    self.dns.assert_not_called()

    def test_registry_expiry_and_revocation_stop_dispatch(self):
        for fields in ({"expires_at": "2001-01-01T00:00:00Z"}, {"expires_at": None},
                       {"expires_at": "2999-01-01"}, {"revoked": True}, {"revoked": "false"}):
            with self.subTest(fields=fields):
                self.registry.write_text(json.dumps({"targets": [
                    {"host": self.host, "modes": ["quick"], **fields}
                ]}))
                self.assert_denied()


    def test_restricted_task_entrypoints_store_skips_without_network_or_tools(self):
        import importlib
        self.scan.domain = "fixture.example"
        self.scan.scan_type = "full"
        self.registry.write_text(json.dumps({"targets": [{"host": self.scan.domain, "modes": ["full"]}]}))
        for module in ("recon", "ssl_tls", "tech_fingerprint", "owasp", "nuclei", "enumeration", "webscan"):
            adapter = importlib.import_module("tasks." + ("nuclei_scan" if module == "nuclei" else module))
            with self.subTest(module=module), patch.object(adapter, "update_module_status") as status, patch(
                "subprocess.Popen"
            ) as process, patch("socket.getaddrinfo") as resolve, patch("socket.socket") as sock:
                result = getattr(adapter, "run_" + module).run("fixture-job", self.scan.domain)
                self.assertEqual(result["status"], "skipped")
                self.assertEqual(result["findings"], [])
                self.assertEqual(status.call_args_list, [
                    call("fixture-job", module, "running", domain=self.scan.domain),
                    call("fixture-job", module, "skipped", domain=self.scan.domain),
                ])
                self.tool.assert_not_called()
                process.assert_not_called()
                resolve.assert_not_called()
                sock.assert_not_called()
