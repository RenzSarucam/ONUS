"""The fixture deliberately sets a public observation cookie, not a session."""
import importlib.util
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
spec = importlib.util.spec_from_file_location('cookie_contract_harness',
    Path(__file__).resolve().parents[1] / 'test_original_full_runtime.py')
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)


def test_public_fixture_cookie_requires_context_instead_of_session_vulnerability():
    findings = {'findings': [
        {'type': 'missing_csp'}, {'type': 'server_version_exposed'},
        {'type': 'cookie_httponly_review', 'severity': 'Informational', 'cvss_score': 0,
         'details': {'cookie_context': {'name': 'fixture_observation',
                                      'purpose_hint': 'unknown', 'purpose_confirmed': False}}},
    ], 'module_execution': []}
    result = harness.evidence_checks({}, findings, {'headers'}, {})
    assert not any('cookie' in error.lower() for error in result['errors'])
    findings['findings'][-1]['cvss_score'] = 5.4
    result = harness.evidence_checks({}, findings, {'headers'}, {})
    assert any('cookie' in error.lower() for error in result['errors'])
