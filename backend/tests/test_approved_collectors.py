"""Feature availability is separate from mandatory per-job permission."""
import pytest


def test_general_bounded_web_is_explicit_full_only(monkeypatch):
    from tasks.bounded_web import enabled
    monkeypatch.setenv("ONUS_APPROVED_HTTP", "1")
    assert enabled("fixture.example", "full")
    assert not enabled("fixture.example", "quick")
    monkeypatch.delenv("ONUS_APPROVED_HTTP")
    assert not enabled("fixture.example", "full")


def test_shared_headers_technology_supports_approved_general_profiles(monkeypatch):
    from tasks.shared_technology import enabled
    monkeypatch.setenv("ONUS_SHARED_TECH", "1")
    monkeypatch.setenv("ONUS_APPROVED_HTTP", "1")
    assert enabled("fixture.example", "quick")
    assert enabled("fixture.example", "full")
    assert not enabled("fixture.example", "invalid")


def test_general_tls_uses_validated_public_numeric_peer(monkeypatch):
    import socket
    from tasks.tls_collector import destination
    monkeypatch.setenv("ONUS_APPROVED_TLS", "1")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 0))])
    assert destination("fixture.example") == "1.1.1.1"


def test_general_tls_does_not_make_private_fixture_exception(monkeypatch):
    import socket
    from tasks.tls_collector import destination
    monkeypatch.setenv("ONUS_APPROVED_TLS", "1")
    monkeypatch.delenv("ONUS_TLS_FIXTURE", raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))])
    with pytest.raises((PermissionError, ValueError)):
        destination("tls-fixture.test")


def test_general_owasp_checks_use_generic_paths_and_disclose_partial_coverage():
    from analysis.contained_web_checks import owasp
    paths = []
    def fetch(path):
        paths.append(path)
        return {"status": 200, "headers": {"content-security-policy": "default-src 'self'"}, "body": b"{}"}
    result = owasp("fixture.example", fetch, profile="approved_public")
    assert result["status"] == "partial"
    assert len(paths) == 5
    assert not any(path.startswith("/rest/") for path in paths)
    assert "Full OWASP Top 10 coverage" in result["not_assessed"]
