"""Exercise acceptance topology validation using only docker compose config."""
import copy
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_acceptance import IMAGES, ROOT, SECRET_NAMES, topology


@unittest.skipUnless(shutil.which("docker"), "requires host Docker Compose CLI for configuration rendering")
class TopologyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = os.environ.copy()
        cls.project = "onus-acceptance-render"
        env.update(ONUS_ACCEPTANCE_PROJECT=cls.project, ONUS_ACCEPTANCE_EMAIL="operator@fixture.invalid")
        for key in SECRET_NAMES:
            env["ONUS_ACCEPTANCE_" + key] = secrets.token_hex(32)
        for key in IMAGES:
            env[f"ONUS_ACCEPTANCE_{key}_IMAGE"] = f"fixture-{key.lower()}:render-only"
        cls.config = json.loads(subprocess.check_output(
            ["docker", "compose", "--env-file", os.devnull, "-p", cls.project, "-f",
             str(ROOT / "compose.acceptance.yaml"), "--profile", "lab", "config", "--format", "json"], env=env))

    def test_rendered_deny_all_profile(self):
        topology(self.config, self.project)
        self.assertEqual(self.config["services"]["migrate"]["tmpfs"], ["/tmp:size=192m,mode=1777"])

    def test_reject_external_volume(self):
        config = copy.deepcopy(self.config)
        config["volumes"]["pgdata"]["external"] = True
        with self.assertRaises(ValueError):
            topology(config, self.project)

    def test_reject_lab_to_database(self):
        config = copy.deepcopy(self.config)
        config["services"]["juice-shop"]["networks"]["database"] = {}
        with self.assertRaises(ValueError):
            topology(config, self.project)

    def test_reject_worker_privileges(self):
        config = copy.deepcopy(self.config)
        config["services"]["worker"]["user"] = "0:0"
        with self.assertRaises(ValueError):
            topology(config, self.project)

    def test_reject_non_loopback_port(self):
        config = copy.deepcopy(self.config)
        config["services"]["ingress"]["ports"][0]["host_ip"] = "0.0.0.0"
        with self.assertRaises(ValueError):
            topology(config, self.project)
