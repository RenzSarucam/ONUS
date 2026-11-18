"""Exercise the network-free acceptance fixtures. Services and browser login have separate entry points."""
from pathlib import Path
import os
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def main():
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "backend"), env.get("PYTHONPATH", "")])
    tests = ["backend/tests/test_offline_capture.py", "backend/tests/test_memory_tls.py",
             "backend/tests/test_aggregation_evidence.py", "backend/tests/test_cvss_scorer.py",
             "backend/tests/test_evidence_attachment.py", "scripts/fixtures/test_evidence_store.py",
             "scripts/tests/test_acceptance_topology.py", "scripts/tests/test_runtime_inventory.py"]
    for command in ([sys.executable, "-m", "pytest", "-q", *tests],
                    ["node", "--test", "frontend/tests/scan-target.test.mjs",
                     "scripts/fixtures/browser-offline.test.mjs"],
                    ["node", "--check", "scripts/fixtures/browser-login.mjs"]):
        subprocess.run(command, env=env, cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
