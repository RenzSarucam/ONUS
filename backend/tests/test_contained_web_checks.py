import json

import pytest

from analysis.contained_web_checks import owasp, recon


def response(body=b"", status=200, headers=None):
    return {"status": status, "headers": headers or {}, "body": body}


class Fetch:
    def __init__(self, replies):
        self.replies = replies
        self.paths = []

    def __call__(self, path):
        self.paths.append(path)
        reply = self.replies.get(path, response())
        if isinstance(reply, Exception):
            raise reply
        return reply


BASELINE = "/rest/products/search?q=onus_control"
QUOTE = "/rest/products/search?q=%27"
REFLECTION = "/?onus_probe=ONUS_PROBE_MARKER"
IDENTITY = "/rest/user/whoami"


def test_recon_records_dns_and_at_most_ten_paths_without_following():
    body = ("User-agent: *\nDisallow: https://other.test/private\n"
            "Disallow: //other.test/private\nDisallow: /%2fother.test/private\n"
            "Disallow: /\\other.test/private\n" +
            "\n".join(f"Disallow: /declared-{n}" for n in range(20))).encode()
    fetch = Fetch({"/robots.txt": response(body)})
    result = recon("juiceshop.test", fetch, ["172.20.0.8"])
    assert result["status"] == "success"
    assert fetch.paths == ["/robots.txt"]
    assert len(result["declared_disallow_paths"]) == 10
    assert result["declared_disallow_paths"][0] == "/declared-0"
    assert "172.20.0.8" in result["findings"][0]["evidence"]
    assert all(f["severity"] == "Informational" for f in result["findings"])
    assert "other.test" not in json.dumps(result)


def test_owasp_sql_error_is_disclosure_not_confirmed_injection():
    fetch = Fetch({"/": response(headers={"content-security-policy": "default-src 'self'"}),
                   BASELINE: response(b'{"data":[]}'),
                   QUOTE: response(b'SQLITE_ERROR: near secret@example.test', 500),
                   REFLECTION: response(b"ONUS_PROBE_MARKER"),
                   IDENTITY: response(b'{"user":{"id":7,"email":"secret@example.test"}}')})
    result = owasp("juiceshop.test", fetch)
    assert result["status"] == "partial" and result["not_assessed"]
    assert fetch.paths == ["/", BASELINE, QUOTE, REFLECTION, IDENTITY]
    by_type = {f["type"]: f for f in result["findings"]}
    assert by_type["error_disclosure"]["severity"] == "Medium"
    assert "injection" not in by_type["error_disclosure"]["title"].lower()
    assert by_type["inert_marker_reflection"]["confidence"] == "unverified"
    assert by_type["inert_marker_reflection"]["severity"] == "Informational"
    assert by_type["anonymous_identity_observation"]["confidence"] == "unverified"
    assert "secret@example.test" not in json.dumps(result)


@pytest.mark.parametrize("identity", [b'{"user":{}}', b'{"user":null}', b'<!doctype html>SPA',
                                      b'{"user":{"id":null}}', b'{"user":{"id":""}}'])
def test_empty_identity_or_spa_and_shared_sql_errors_do_not_report_vulnerabilities(identity):
    fetch = Fetch({BASELINE: response(b"SQLITE_ERROR"), QUOTE: response(b"SQLITE_ERROR"),
                   IDENTITY: response(identity)})
    result = owasp("juiceshop.test", fetch)
    assert [f["type"] for f in result["findings"]] == ["missing_csp"]
    assert result["findings"][0]["evidence"] == "No CSP set - XSS mitigation policy absent"


@pytest.mark.parametrize("domain", ["example.com", "juiceshop.test.evil.test", "JUICESHOP.TEST", "juiceshop.test/"])
def test_owasp_rejects_other_domains_before_fetch(domain):
    fetch = Fetch({})
    result = owasp(domain, fetch)
    assert result["status"] == "failed" and fetch.paths == []


@pytest.mark.parametrize("reply", [TimeoutError("secret"), ValueError("secret"),
                                   response(b"x" * 262145), response(status=302),
                                   {"status": 200, "headers": {}, "body": "bad type"}])
def test_no_false_success_when_first_owasp_request_unavailable(reply):
    fetch = Fetch({"/": reply})
    result = owasp("juiceshop.test", fetch)
    assert result["status"] in ("timeout", "failed", "partial")
    assert result["status"] != "success"
    assert "secret" not in json.dumps(result)
    assert len(fetch.paths) <= 5


def test_late_timeout_preserves_partial_coverage_and_stops_requests():
    fetch = Fetch({BASELINE: TimeoutError("private failure details")})
    result = owasp("juiceshop.test", fetch)
    assert result["status"] == "partial"
    assert result["findings"][0]["type"] == "missing_csp"
    assert fetch.paths == ["/", BASELINE]
    assert "private failure details" not in json.dumps(result)
    assert result["error"]


@pytest.mark.parametrize("addresses", [[], ["not-an-address"], ["172.20.0.8"] * 17, "172.20.0.8"])
def test_recon_rejects_unbounded_or_invalid_dns_without_requests(addresses):
    fetch = Fetch({})
    assert recon("juiceshop.test", fetch, addresses)["status"] == "failed"
    assert fetch.paths == []


def test_recon_timeout_preserves_dns_and_does_not_leak_error():
    fetch = Fetch({"/robots.txt": TimeoutError("secret")})
    result = recon("juiceshop.test", fetch, ["172.20.0.8"])
    assert result["status"] == "partial"
    assert result["finding_count"] == 1
    assert fetch.paths == ["/robots.txt"] and "secret" not in json.dumps(result)


def test_failed_control_does_not_claim_sql_comparison_or_success():
    fetch = Fetch({path: response(b"SQLITE_ERROR", 500)
                   for path in ["/", BASELINE, QUOTE, REFLECTION, IDENTITY]})
    result = owasp("juiceshop.test", fetch)
    assert result["status"] == "failed" and result["findings"] == []
    assert "Database error disclosure indicator" not in result["assessed"]
    assert "Database error disclosure indicator" in result["not_assessed"]


def test_soft_time_limit_reports_timeout_without_error_details():
    class SoftTimeLimitExceeded(Exception):
        pass

    fetch = Fetch({"/": SoftTimeLimitExceeded("secret")})
    result = owasp("juiceshop.test", fetch)
    assert result["status"] == "timeout" and result["findings"] == []
    assert "secret" not in json.dumps(result)
